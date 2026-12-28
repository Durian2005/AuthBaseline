# -*- coding: utf-8 -*-
"""P1 边界与竞态回归探针（代码审查 M2 / M3 / M7）。

M2 验证码并发
  · 发码冷却原子化：N 个并发发码同一 (用户名, 用途) 只有一个成功、只发一封信、只落一条记录；
  · 正确码并发核销：同一个正确码并发提交多次，只有一个请求成功建号，其余不 500；
  · 错误码并发计次：并发猜码时 Attempts 严格停在 5（旧的读后无条件写会丢更新），
    到顶即作废；核销/作废后冷却占位被释放，允许立即重新发码。

M3 审计 shard 白名单
  · shard=Users 等非审计集合必须 400 INVALID_SHARD（并留 AUDIT_QUERY 失败审计）；
  · 格式非法 / 不存在的 AuditLogs_* 分片同样 400；旧入口 /api/auth/logs 同样受保护；
  · 真实存在的分片照常查询（返回条目的 shard 全部匹配）。

M7 字段长度边界
  · 用户名 64 通过 / 65 拒绝（400 INVALID_FIELD，统一 ApiResponse 信封）；
  · 超长 otpCode / newPassword / email / register username 一律 400 INVALID_FIELD；
  · 请求体超过 1 MiB 上限被 Kestrel 拒绝（413 或 400）。

用法：
  python tools/p1_boundary_probe.py <exe路径> <端口> [测试库名] [--keep]

⚠️ 库名必须含 `Probe`（走 _probe_common 守卫），绝不触碰真实库。
⚠️ 邮件走 Console 发件器（写日志，不真实投递），验证码从后端日志读取。
"""
import base64
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request

from _probe_common import (ProbeDb, chain_login_via, confirm_token_via, http_call,
                           otp_challenge, otp_code, require_backend_ready,
                           resolve_probe_db, start_backend, stop_backend)

EXE = sys.argv[1]
PORT = int(sys.argv[2])
DB = resolve_probe_db("AuthBaselineP1BoundaryProbe")
BASE = "http://127.0.0.1:%d" % PORT
KEEP = "--keep" in sys.argv

ADMIN_PW = "Admin123"
AUDITOR = "p1auditor"
AUDITOR_PW = "Auditpass12345"
LOG_NAME = "p1_boundary_%d.log" % PORT
# 控制台发件器除了打 stdout（重定向时有缓冲）还会同步落盘 email-codes.log 到 exe 同目录
EMAIL_LOG = os.path.join(os.path.dirname(os.path.abspath(EXE)), "email-codes.log")

probe_db = ProbeDb(DB)
PASSED, FAILED = [], []
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check(name, cond, detail=""):
    (PASSED if cond else FAILED).append(name)
    print("  [%s] %s%s" % ("OK  " if cond else "FAIL", name, ("  — " + str(detail)) if detail else ""))


def call(method, path, body=None, ticket=None, timeout=90):
    return http_call(BASE, method, path, body=body, ticket=ticket, timeout=timeout)


def raw_call(method, path, raw_body, headers=None, timeout=90):
    """发送原始字节（用于超过 1 MiB 的请求体测试）。"""
    req = urllib.request.Request(BASE + path, data=raw_body, method=method)
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")[:200]
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")[:200]
    except Exception as e:  # noqa: BLE001
        return 0, repr(e)


def fire_parallel(fns, timeout=90):
    n = len(fns)
    barrier = threading.Barrier(n)
    out = [None] * n

    def worker(i, fn):
        try:
            barrier.wait(timeout=timeout)
            out[i] = fn()
        except Exception as e:  # noqa: BLE001
            out[i] = (0, {"err": repr(e)})

    ts = [threading.Thread(target=worker, args=(i, fn)) for i, fn in enumerate(fns)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=timeout)
    return out


def code_of(resp):
    if isinstance(resp, tuple) and len(resp) == 2 and isinstance(resp[1], dict):
        return resp[1].get("code")
    return None


def status_of(resp):
    return resp[0] if isinstance(resp, tuple) and len(resp) == 2 else 0


# ---------- 控制台发件器的落盘日志（email-codes.log） ----------
def log_lines():
    try:
        with open(EMAIL_LOG, "r", encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except OSError:
        return []


def send_count(email):
    """该收件邮箱在发件日志里累计出现了几次（= 真实发送过几封信）。"""
    pat = re.compile(r"收件邮箱=" + re.escape(email) + r"\s+验证码=\d{6}")
    return sum(1 for line in log_lines() if pat.search(line))


def codes_for(email):
    pat = re.compile(r"收件邮箱=" + re.escape(email) + r"\s+验证码=(\d{6})")
    out = []
    for line in log_lines():
        m = pat.search(line)
        if m:
            out.append(m.group(1))
    return out


def wait_code(email, prev_count, timeout=6.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        c = codes_for(email)
        if len(c) > prev_count:
            return c[-1]
        time.sleep(0.15)
    return None


# ---------- 审计直读 ----------
def shards():
    return [n for n in probe_db.list_collection_names() if n.startswith("AuditLogs")]


def max_seq():
    best = 0
    for n in shards():
        d = probe_db[n].find_one(sort=[("seq", -1)])
        if d and (d.get("seq") or 0) > best:
            best = d["seq"]
    return best


def audit_docs_after(seq, action=None, target=None):
    q = {"seq": {"$gt": seq}}
    if action:
        q["action"] = action
    if target:
        q["target"] = target
    out = []
    for n in shards():
        out.extend(probe_db[n].find(q))
    return out


def main():
    print("exe    :", EXE)
    print("端口   :", PORT)
    print("测试库 :", DB)

    if probe_db.drop_if_exists():
        print("（已清理上次残留的测试库）")

    proc = start_backend(EXE, PORT, DB, log_name=LOG_NAME, extra_env={
        "AUTHBASELINE_REQUIRE_HTTPS": "false",
        "AUTHBASELINE_FACEID_ENGINE": "stub",
        "AUTHBASELINE_FACEID_STUB_IDENTITY": "p1probe",
        "AUTHBASELINE_FACEID_STUB_BEHAVIOR": "ok",
        "AUTHBASELINE_EMAIL_PROVIDER": "Console",
    })
    try:
        require_backend_ready(BASE, proc, timeout_s=90)

        print("\n[0] 准备：admin 登录 + 创建审计管理员")
        st, b = chain_login_via(call, "admin", ADMIN_PW)
        admin_tk = (b.get("data") or {}).get("ticket") if st == 200 else None
        check("admin 登录成功", st == 200 and bool(admin_tk), "HTTP %s / %s" % (st, b.get("code")))
        if not admin_tk:
            return 2

        tok = confirm_token_via(call, admin_tk, "admin", ADMIN_PW, "create-account", AUDITOR)
        st, b = call("POST", "/api/auth/create-account", {
            "username": AUDITOR, "password": AUDITOR_PW, "role": "AuditAdmin", "confirmToken": tok
        }, ticket=admin_tk)
        check("创建审计管理员", st == 200 and b.get("code") == "OK", "HTTP %s / %s" % (st, b.get("code")))
        st, b = chain_login_via(call, AUDITOR, AUDITOR_PW)
        audit_tk = (b.get("data") or {}).get("ticket") if st == 200 else None
        check("审计管理员登录", st == 200 and bool(audit_tk), "HTTP %s / %s" % (st, b.get("code")))

        # ============================================================
        # M2-1：并发发码只允许一个成功
        # ============================================================
        print("\n[M2-1] 并发发码冷却原子化（8 个请求同一用户名/用途）")
        email1 = "m2race@example.com"
        send_body = {"purpose": "REGISTER", "username": "m2race", "email": email1}
        base1 = send_count(email1)
        base1_codes = len(codes_for(email1))
        res = fire_parallel([lambda: call("POST", "/api/auth/send-email-code", send_body) for _ in range(8)])
        ok_n = sum(1 for r in res if status_of(r) == 200 and code_of(r) == "OK")
        cd_n = sum(1 for r in res if status_of(r) == 429 and code_of(r) == "RESEND_TOO_SOON")
        check("M2-1 恰好 1 个发码成功", ok_n == 1, "200/OK=%d，状态分布=%s" % (
            ok_n, [(status_of(r), code_of(r)) for r in res]))
        check("M2-1 其余 7 个都是 429 RESEND_TOO_SOON", cd_n == 7,
              "RESEND_TOO_SOON=%d / 其它=%s" % (cd_n, [(status_of(r), code_of(r)) for r in res if code_of(r) not in ("OK", "RESEND_TOO_SOON")]))
        check("M2-1 EmailCodes 只有 1 条记录", probe_db["EmailCodes"].count_documents({"username": "m2race"}) == 1,
              "n=%d" % probe_db["EmailCodes"].count_documents({"username": "m2race"}))
        check("M2-1 冷却占位只有 1 条", probe_db["EmailCodeGates"].count_documents({"_id": {"$regex": "^m2race\\x1f"}}) == 1,
              "n=%d" % probe_db["EmailCodeGates"].count_documents({"_id": {"$regex": "^m2race\\x1f"}}))
        check("M2-1 控制台发件器恰好新增 1 封信", send_count(email1) - base1 == 1,
              "delta=%d" % (send_count(email1) - base1))
        code1 = wait_code(email1, base1_codes)
        check("M2-1 从发件日志取到 6 位验证码", bool(code1 and re.fullmatch(r"\d{6}", code1)), str(code1))

        # ============================================================
        # M2-2：并发提交同一个正确验证码，只能成功一次
        # ============================================================
        print("\n[M2-2] 并发核销正确码（6 个并发注册请求）")
        if code1:
            reg_body = lambda: call("POST", "/api/auth/register", {
                "username": "m2race", "password": "M2pass12345", "email": email1, "code": code1})
            res2 = fire_parallel([reg_body for _ in range(6)])
            success = [r for r in res2 if status_of(r) == 200 and code_of(r) == "OK"]
            bad5 = [r for r in res2 if status_of(r) >= 500 or status_of(r) == 0]
            check("M2-2 恰好 1 个注册成功（验证码只被核销一次）", len(success) == 1,
                  "响应=%s" % [(status_of(r), code_of(r)) for r in res2])
            check("M2-2 其余请求 4xx 而非 5xx", len(bad5) == 0,
                  "5xx/0=%s" % [(status_of(r), code_of(r)) for r in bad5])
            check("M2-2 库里只有 1 个该用户", probe_db["Users"].count_documents({"username": "m2race"}) == 1,
                  "n=%d" % probe_db["Users"].count_documents({"username": "m2race"}))
            rec = probe_db["EmailCodes"].find_one({"username": "m2race"}) or {}
            check("M2-2 验证码记录已置 consumedAt", rec.get("consumedAt") is not None,
                  "consumedAt=%s" % rec.get("consumedAt"))
        else:
            check("M2-2 跳过（未取到验证码）", False)

        # ============================================================
        # M2-3：并发错误码计数严格停在 5 次
        # ============================================================
        print("\n[M2-3] 并发错误验证码：attempts 严格封顶 5")
        email2 = "m2guess@example.com"
        base2_codes = len(codes_for(email2))
        st, b = call("POST", "/api/auth/send-email-code",
                     {"purpose": "REGISTER", "username": "m2guess", "email": email2})
        check("M2-3 发码成功", st == 200 and code_of((st, b)) == "OK", "HTTP %s / %s" % (st, b.get("code")))
        code2 = wait_code(email2, base2_codes)
        check("M2-3 取到验证码", bool(code2), str(code2))
        wrong = "000000" if code2 != "000000" else "111111"
        res3 = fire_parallel([lambda: call("POST", "/api/auth/register", {
            "username": "m2guess", "password": "M2pass12345", "email": email2, "code": wrong})
            for _ in range(8)])
        rec2 = probe_db["EmailCodes"].find_one({"username": "m2guess"}) or {}
        mismatch_n = sum(1 for r in res3 if status_of(r) == 400 and code_of(r) == "CODE_MISMATCH")
        ok_n3 = sum(1 for r in res3 if status_of(r) == 200)
        bad5_3 = [r for r in res3 if status_of(r) >= 500 or status_of(r) == 0]
        check("M2-3 attempts 严格等于 5（无丢更新、不超上限）", rec2.get("attempts") == 5,
              "attempts=%s" % rec2.get("attempts"))
        check("M2-3 到顶即作废（consumedAt 已置）", rec2.get("consumedAt") is not None,
              "consumedAt=%s" % rec2.get("consumedAt"))
        check("M2-3 恰好 4 个请求得到“还剩机会”的 CODE_MISMATCH", mismatch_n == 4,
              "CODE_MISMATCH=%d 响应=%s" % (mismatch_n, [(status_of(r), code_of(r)) for r in res3]))
        check("M2-3 没有请求成功 / 没有 5xx", ok_n3 == 0 and not bad5_3,
              "ok=%d bad=%s" % (ok_n3, [(status_of(r), code_of(r)) for r in bad5_3]))
        # 核实核销/作废后占位释放：同用户名立即重发应该成功（不再 RESEND_TOO_SOON）
        st, b = call("POST", "/api/auth/send-email-code",
                     {"purpose": "REGISTER", "username": "m2guess", "email": email2})
        check("M2-3 作废后立即重发被放行（200 OK）", st == 200 and b.get("code") == "OK",
              "HTTP %s / %s" % (st, b.get("code")))

        # ============================================================
        # M3：审计 shard 白名单
        # ============================================================
        print("\n[M3] 审计查询 shard 白名单")
        if not audit_tk:
            check("M3 跳过（无审计票据）", False)
        else:
            mark = max_seq()
            st, b = call("GET", "/api/audit/logs?shard=Users&includeArchived=false&pageSize=5", ticket=audit_tk)
            check("M3 shard=Users ⇒ 400 INVALID_SHARD", st == 400 and b.get("code") == "INVALID_SHARD",
                  "HTTP %s / %s" % (st, b.get("code")))
            docs = audit_docs_after(mark, "AUDIT_QUERY", "Users")
            check("M3 非法 shard 留 AUDIT_QUERY 失败审计（reason=INVALID_SHARD）",
                  any(d.get("result") == "失败" and d.get("reasonCode") == "INVALID_SHARD" for d in docs),
                  "n=%d" % len(docs))

            for bad in ("AuditLogs_9999", "AuditLogs_199901", "auditlogs_202612", "AuditChainHeads"):
                st, b = call("GET", "/api/audit/logs?shard=%s&includeArchived=false" % bad, ticket=audit_tk)
                check("M3 shard=%s ⇒ 400 INVALID_SHARD" % bad,
                      st == 400 and b.get("code") == "INVALID_SHARD", "HTTP %s / %s" % (st, b.get("code")))

            st, b = call("GET", "/api/auth/logs?shard=Users&includeArchived=false", ticket=audit_tk)
            check("M3 旧入口 /api/auth/logs 同样拒绝 shard=Users",
                  st == 400 and b.get("code") == "INVALID_SHARD", "HTTP %s / %s" % (st, b.get("code")))

            st, b = call("GET", "/api/audit/shards", ticket=audit_tk)
            shard_list = (b.get("data") or []) if isinstance(b, dict) else []
            names = [x.get("shard") for x in shard_list if isinstance(x, dict)]
            check("M3 分片清单可取得", st == 200 and len(names) >= 1, "names=%s" % names[:5])
            if names:
                good = names[0]
                st, b = call("GET", "/api/audit/logs?shard=%s&includeArchived=false&pageSize=5" % good, ticket=audit_tk)
                items = ((b.get("data") or {}).get("items") or []) if isinstance(b, dict) else []
                check("M3 真实分片 %s 正常查询" % good,
                      st == 200 and b.get("code") == "OK" and all(x.get("shard") == good for x in items),
                      "HTTP %s / n=%d" % (st, len(items)))

        # ============================================================
        # M7：字段长度上限
        # ============================================================
        print("\n[M7] 请求字段长度上限与统一 400 信封")
        st, b = call("POST", "/api/auth/login/challenge", {"username": "u" * 64})
        check("M7 用户名 64 字符仍被接受（challenge 200）", st == 200 and b.get("code") == "OK",
              "HTTP %s / %s" % (st, b.get("code")))
        st, b = call("POST", "/api/auth/login/challenge", {"username": "u" * 65})
        check("M7 用户名 65 字符 ⇒ 400 INVALID_FIELD", st == 400 and b.get("code") == "INVALID_FIELD",
              "HTTP %s / %s" % (st, b.get("code")))

        st, b = call("POST", "/api/auth/login", {
            "username": "m7probe", "otpCode": "A" * 200, "challengeToken": "x"})
        check("M7 超长 otpCode（200 字符）⇒ 400 INVALID_FIELD", st == 400 and b.get("code") == "INVALID_FIELD",
              "HTTP %s / %s" % (st, b.get("code")))

        st, b = call("POST", "/api/auth/change-password", {
            "username": "m7probe", "oldOtpCode": "x", "oldChallengeToken": "y", "newPassword": "A" * 300})
        check("M7 超长 newPassword（300 字符）⇒ 400 INVALID_FIELD", st == 400 and b.get("code") == "INVALID_FIELD",
              "HTTP %s / %s" % (st, b.get("code")))

        st, b = call("POST", "/api/auth/send-email-code", {
            "purpose": "REGISTER", "username": "m7probe", "email": "a" * 260 + "@example.com"})
        check("M7 超长 email ⇒ 400 INVALID_FIELD", st == 400 and b.get("code") == "INVALID_FIELD",
              "HTTP %s / %s" % (st, b.get("code")))

        st, b = call("POST", "/api/auth/register", {
            "username": "u" * 65, "password": "M2pass12345", "email": "m7probe@example.com", "code": "123456"})
        check("M7 注册用户名 65 字符 ⇒ 400 INVALID_FIELD", st == 400 and b.get("code") == "INVALID_FIELD",
              "HTTP %s / %s" % (st, b.get("code")))

        big = json.dumps({"username": "x" * (1024 * 1024 + 1024), "otpCode": "x", "challengeToken": "x"}).encode()
        st_raw, body_raw = raw_call("POST", "/api/auth/login", big)
        check("M7 超过 1 MiB 请求体被拒（413/400，非 500）", st_raw in (400, 413),
              "HTTP %s / %s" % (st_raw, body_raw[:120]))
    finally:
        stop_backend(proc)
        if not KEEP:
            time.sleep(0.5)
            probe_db.drop()

    print("\n" + "=" * 60)
    print("通过 %d / 失败 %d" % (len(PASSED), len(FAILED)))
    if FAILED:
        print("失败项：")
        for name in FAILED:
            print("  -", name)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
