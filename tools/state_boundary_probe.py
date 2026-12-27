# -*- coding: utf-8 -*-
"""状态边界与审计来源回归探针（代码审查 P0 第 2 项：H3 / M4 / M1）。

三组彼此独立、但都是「安全判断被绕过或边界缺失」的问题：

  H3  审计来源 IP 可被伪造
      `AuditWriter.ClientIp()` 过去无条件采信 `X-Forwarded-For` 的首段。
      本机 sidecar 场景并没有代理，任何调用方加一个头就能决定写进审计（并入哈希链）
      的来源 IP。修复后默认忽略转发头，只有配置 `Audit:TrustedProxies` 且直连方
      在白名单内时才采信；转发头内容还必须能解析成 IP。

  M4  FaceId 登录在锁定已过期时不会自动恢复
      `/api/faceid/login` 过去判到 `Status == Locked` 就只按 `verdict.Locked` 分流，
      到期后仍走锁定拒绝，用户永远停在「账号已锁定，请 0 秒后再试」。
      修复后与口令登录一致：到期即 CAS 自动解锁并继续登录；未到期 / 重试耗尽 fail-closed。

  M1  改密缺少状态闸门、成功后不清失败计数
      `change-password` 过去不判 Pending / Disabled / Locked：被冻结或锁定中的账号
      只要还能算出一格链值就能重建链改密；成功也不清 `failedLoginAttempts`，
      剩 2 次失败记录时改完密再错一次立刻被锁。
      修复后：待审核 / 冻结直接 403，锁定期内 423，锁定已到期放行并在成功后清计数解锁。

用法：
  python tools/state_boundary_probe.py <exe路径> <端口> [测试库名] [--keep]

⚠️ 库名必须含 `Probe`（走 _probe_common 守卫），绝不触碰真实库。
⚠️ 会起带**假引擎**（AUTHBASELINE_FACEID_ENGINE=stub）的后端，无需摄像头。
"""
import base64
import datetime
import json
import sys
import time
import urllib.error
import urllib.request

from _probe_common import (ProbeDb, chain_login_via, confirm_token_via, otp_challenge,
                           otp_code, require_backend_ready, resolve_probe_db,
                           start_backend, stop_backend)

EXE = sys.argv[1]
PORT = int(sys.argv[2])
DB = resolve_probe_db("AuthBaselineStateBoundaryProbe")
BASE = "http://127.0.0.1:%d" % PORT
KEEP = "--keep" in sys.argv

ADMIN_PW = "Admin123"
OLD_PW = "Oldpass12345"
NEW_PW = "Newpass12345"
FACE_USER = "stateface"
FACE_PW = "Stateface123"
WRONG_CODE = base64.b64encode(b"\x00" * 32).decode("ascii")

probe_db = ProbeDb(DB)
PASSED, FAILED = [], []

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check(name, cond, detail=""):
    (PASSED if cond else FAILED).append(name)
    print("  [%s] %s%s" % ("OK  " if cond else "FAIL", name, ("  — " + str(detail)) if detail else ""))


def call(method, path, body=None, ticket=None, headers=None, timeout=90):
    """与 http_call 同口径，仅多一个自定义请求头参数（H3 需要伪造 X-Forwarded-For）。"""
    req = urllib.request.Request(BASE + path, method=method)
    req.add_header("Content-Type", "application/json")
    if ticket:
        req.add_header("Authorization", "Bearer " + ticket)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    data = json.dumps(body).encode() if body is not None else None
    try:
        with _OPENER.open(req, data, timeout=timeout) as r:
            text = r.read().decode("utf-8", "replace")
            try:
                return r.status, (json.loads(text) if text else {})
            except ValueError:
                return r.status, text
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")
        try:
            return e.code, (json.loads(text) if text else {})
        except ValueError:
            return e.code, text
    except Exception as e:  # noqa: BLE001
        return 0, {"err": str(e)}


def create_user(admin_tk, username, password=OLD_PW):
    token = confirm_token_via(call, admin_tk, "admin", ADMIN_PW, "create-account", username)
    st, body = call("POST", "/api/auth/create-account",
                    {"username": username, "password": password, "role": "User",
                     "confirmToken": token}, ticket=admin_tk)
    if st != 200:
        print("  !! 建号失败 %s：HTTP %s / %s" % (username, st, body))
    return st, body


def login(username, password):
    return chain_login_via(call, username, password)


def wrong_login(username):
    """一次「挑战有效、链值错」的登录（计入失败窗口）。"""
    st, ch = otp_challenge(BASE, username)
    if st != 200 or not ch.get("r"):
        raise RuntimeError("challenge failed for %s: %s %s" % (username, st, ch))
    return call("POST", "/api/auth/login",
                {"username": username, "otpCode": WRONG_CODE,
                 "challengeToken": ch["challengeToken"]})


def change_pw(username, old_pw, new_pw):
    """取挑战 + 本机算旧口令的一格 + 调用改密（该端点匿名）。"""
    st, ch = otp_challenge(BASE, username)
    if st != 200 or not ch.get("r"):
        return st, {"err": "challenge failed", "challenge": ch}
    return call("POST", "/api/auth/change-password", {
        "username": username,
        "oldOtpCode": otp_code(old_pw, ch["r"], ch["k"], ch["iterations"]),
        "oldChallengeToken": ch["challengeToken"],
        "newPassword": new_pw,
    })


def udoc(username):
    return probe_db["Users"].find_one({"username": username}) or {}


def set_user(username, set_fields=None, unset_fields=None):
    upd = {}
    if set_fields:
        upd["$set"] = set_fields
    if unset_fields:
        upd["$unset"] = {k: 1 for k in unset_fields}
    probe_db["Users"].update_one({"username": username}, upd)


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def shards():
    return [n for n in probe_db.list_collection_names() if n.startswith("AuditLogs_")]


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
    docs = []
    for n in shards():
        docs.extend(probe_db[n].find(q))
    docs.sort(key=lambda d: d.get("seq") or 0)
    return docs


def start(extra=None):
    env = {
        "AUTHBASELINE_REQUIRE_HTTPS": "false",
        "AUTHBASELINE_FACEID_ENGINE": "stub",
        "AUTHBASELINE_FACEID_STUB_IDENTITY": FACE_USER,
        "AUTHBASELINE_FACEID_STUB_BEHAVIOR": "ok",
        "AUTHBASELINE_EMAIL_PROVIDER": "Console",
    }
    if extra:
        env.update(extra)
    proc = start_backend(EXE, PORT, DB, log_name="state_boundary_%d.log" % PORT, extra_env=env)
    require_backend_ready(BASE, proc, timeout_s=90)
    return proc


def main():
    print("exe    :", EXE)
    print("端口   :", PORT)
    print("测试库 :", DB)

    if probe_db.drop_if_exists():
        print("（已清理上次残留的测试库）")

    proc = start()
    try:
        print("\n[0] 管理员登录（全新库自动播种 admin）")
        st, b = login("admin", ADMIN_PW)
        admin_tk = (b.get("data") or {}).get("ticket") if st == 200 else None
        check("admin 登录成功", st == 200 and bool(admin_tk), "HTTP %s / %s" % (st, b.get("code")))
        if not admin_tk:
            return 2

        # ============================================================
        # M1：改密状态闸门 + 成功后清失败计数
        # ============================================================
        print("\n[M1] 改密状态闸门（Pending / Disabled / Locked）与成功后清计数")
        for u in ("cpfail2", "cpdisabled", "cppending", "cplocked", "cpexpired"):
            st_c, b_c = create_user(admin_tk, u)
            check("M1 准备账号 %s（Enabled）" % u,
                  st_c == 200 and udoc(u).get("status") == "Enabled",
                  "HTTP %s / %s / status=%s" % (st_c, b_c.get("code"), udoc(u).get("status")))

        # 1) 已累计 2 次失败 → 改密成功必须清零
        for _ in range(2):
            st_l, _ = wrong_login("cpfail2")
        doc = udoc("cpfail2")
        check("M1 前置：2 次错误登录后 failedLoginAttempts == 2",
              doc.get("failedLoginAttempts") == 2, "failed=%s" % doc.get("failedLoginAttempts"))

        st_cp, b_cp = change_pw("cpfail2", OLD_PW, NEW_PW)
        check("M1 启用账号改密成功（HTTP 200 / OK）",
              st_cp == 200 and b_cp.get("code") == "OK", "HTTP %s / %s" % (st_cp, b_cp.get("code")))
        doc = udoc("cpfail2")
        check("M1 改密成功清空失败计数与锁定锚点",
              doc.get("failedLoginAttempts") == 0 and doc.get("lockoutEnd") is None,
              "failed=%s lockoutEnd=%s" % (doc.get("failedLoginAttempts"), doc.get("lockoutEnd")))
        st_l, b_l = login("cpfail2", NEW_PW)
        check("M1 改密后新口令可登录", st_l == 200 and bool((b_l.get("data") or {}).get("ticket")),
              "HTTP %s / %s" % (st_l, b_l.get("code")))

        # 2) Disabled：403 ACCOUNT_DISABLED，留审计，且链未被消耗
        set_user("cpdisabled", {"status": "Disabled"})
        mark = max_seq()
        st_cp, b_cp = change_pw("cpdisabled", OLD_PW, NEW_PW)
        check("M1 冻结账号改密 ⇒ 403 ACCOUNT_DISABLED",
              st_cp == 403 and b_cp.get("code") == "ACCOUNT_DISABLED", "HTTP %s / %s" % (st_cp, b_cp.get("code")))
        docs = audit_docs_after(mark, "CHANGE_PASSWORD_FAILED", "cpdisabled")
        check("M1 冻结拒绝留审计（CHANGE_PASSWORD_FAILED / ACCOUNT_DISABLED）",
              any(d.get("reasonCode") == "ACCOUNT_DISABLED" for d in docs), "n=%d" % len(docs))
        set_user("cpdisabled", {"status": "Enabled"})
        st_l, b_l = login("cpdisabled", OLD_PW)
        check("M1 被拒的改密未消耗旧链（恢复启用后旧口令仍可登录）",
              st_l == 200 and bool((b_l.get("data") or {}).get("ticket")), "HTTP %s / %s" % (st_l, b_l.get("code")))

        # 3) Pending：403 PENDING_APPROVAL，留审计，且链未被消耗
        set_user("cppending", {"status": "Pending"})
        mark = max_seq()
        st_cp, b_cp = change_pw("cppending", OLD_PW, NEW_PW)
        check("M1 待审核账号改密 ⇒ 403 PENDING_APPROVAL",
              st_cp == 403 and b_cp.get("code") == "PENDING_APPROVAL", "HTTP %s / %s" % (st_cp, b_cp.get("code")))
        docs = audit_docs_after(mark, "CHANGE_PASSWORD_FAILED", "cppending")
        check("M1 待审核拒绝留审计（CHANGE_PASSWORD_FAILED / PENDING_APPROVAL）",
              any(d.get("reasonCode") == "PENDING_APPROVAL" for d in docs), "n=%d" % len(docs))
        set_user("cppending", {"status": "Enabled"})
        st_l, b_l = login("cppending", OLD_PW)
        check("M1 被拒的改密未消耗旧链（恢复启用后旧口令仍可登录）",
              st_l == 200 and bool((b_l.get("data") or {}).get("ticket")), "HTTP %s / %s" % (st_l, b_l.get("code")))

        # 4) Locked（未到期）：423 ACCOUNT_LOCKED，留审计，且链未被消耗
        set_user("cplocked", {"status": "Locked",
                              "lockoutEnd": utcnow() + datetime.timedelta(seconds=180),
                              "failedLoginAttempts": 3},
                 ["lockoutWallAt", "lockoutUptimeAt"])
        mark = max_seq()
        st_cp, b_cp = change_pw("cplocked", OLD_PW, NEW_PW)
        check("M1 锁定期内改密 ⇒ 423 ACCOUNT_LOCKED",
              st_cp == 423 and b_cp.get("code") == "ACCOUNT_LOCKED", "HTTP %s / %s" % (st_cp, b_cp.get("code")))
        docs = audit_docs_after(mark, "CHANGE_PASSWORD_FAILED", "cplocked")
        check("M1 锁定期拒绝留审计（CHANGE_PASSWORD_FAILED / ACCOUNT_LOCKED）",
              any(d.get("reasonCode") == "ACCOUNT_LOCKED" for d in docs), "n=%d" % len(docs))
        set_user("cplocked", {"status": "Enabled", "lockoutEnd": None, "failedLoginAttempts": 0})
        st_l, b_l = login("cplocked", OLD_PW)
        check("M1 被拒的改密未消耗旧链（解锁后旧口令仍可登录）",
              st_l == 200 and bool((b_l.get("data") or {}).get("ticket")), "HTTP %s / %s" % (st_l, b_l.get("code")))

        # 5) Locked（已到期）：放行并在成功后清计数 / 解锁
        set_user("cpexpired", {"status": "Locked",
                               "lockoutEnd": utcnow() - datetime.timedelta(seconds=60),
                               "failedLoginAttempts": 3},
                 ["lockoutWallAt", "lockoutUptimeAt"])
        st_cp, b_cp = change_pw("cpexpired", OLD_PW, NEW_PW)
        check("M1 锁定已到期改密放行（HTTP 200 / OK）",
              st_cp == 200 and b_cp.get("code") == "OK", "HTTP %s / %s" % (st_cp, b_cp.get("code")))
        doc = udoc("cpexpired")
        check("M1 到期改密成功后恢复 Enabled 且清计数 / lockoutEnd",
              doc.get("status") == "Enabled" and doc.get("failedLoginAttempts") == 0
              and doc.get("lockoutEnd") is None,
              "status=%s failed=%s lockoutEnd=%s" % (doc.get("status"), doc.get("failedLoginAttempts"),
                                                     doc.get("lockoutEnd")))
        st_l, b_l = login("cpexpired", NEW_PW)
        check("M1 到期改密后新口令可登录", st_l == 200 and bool((b_l.get("data") or {}).get("ticket")),
              "HTTP %s / %s" % (st_l, b_l.get("code")))

        # ============================================================
        # M4：FaceId 登录的锁定到期自动恢复
        # ============================================================
        print("\n[M4] FaceId 登录：锁定未到期拒绝 / 到期自动恢复 / 待审核拒绝")
        st_c, b_c = create_user(admin_tk, FACE_USER, FACE_PW)
        check("M4 准备人脸账号并登录", st_c == 200, "HTTP %s / %s" % (st_c, b_c.get("code")))
        st_l, b_l = login(FACE_USER, FACE_PW)
        face_tk = (b_l.get("data") or {}).get("ticket") if st_l == 200 else None
        check("M4 人脸账号口令登录（准备录入模板）", st_l == 200 and bool(face_tk),
              "HTTP %s / %s" % (st_l, b_l.get("code")))
        confirm = confirm_token_via(call, face_tk, FACE_USER, FACE_PW, "faceid-enroll", FACE_USER)
        st_e, b_e = call("POST", "/api/faceid/enroll", {"confirmToken": confirm}, ticket=face_tk)
        check("M4 录入人脸模板成功", st_e == 200 and b_e.get("code") == "OK",
              "HTTP %s / %s" % (st_e, b_e.get("code")))

        # 未到期：仍然必须拒绝，且不改状态
        set_user(FACE_USER, {"status": "Locked",
                             "lockoutEnd": utcnow() + datetime.timedelta(seconds=180),
                             "failedLoginAttempts": 3},
                 ["lockoutWallAt", "lockoutUptimeAt"])
        st_f, b_f = call("POST", "/api/faceid/login", {"username": FACE_USER})
        check("M4 锁定期内人脸登录 ⇒ 401 ACCOUNT_LOCKED",
              st_f == 401 and b_f.get("code") == "ACCOUNT_LOCKED", "HTTP %s / %s" % (st_f, b_f.get("code")))
        check("M4 锁定期内不改动账号状态（仍为 Locked）",
              udoc(FACE_USER).get("status") == "Locked", "status=%s" % udoc(FACE_USER).get("status"))

        # 已到期：自动恢复 Enabled 并完成登录（旧实现会永远回「请 0 秒后再试」）
        set_user(FACE_USER, {"status": "Locked",
                             "lockoutEnd": utcnow() - datetime.timedelta(seconds=60),
                             "failedLoginAttempts": 3},
                 ["lockoutWallAt", "lockoutUptimeAt"])
        st_f, b_f = call("POST", "/api/faceid/login", {"username": FACE_USER})
        face_ticket = (b_f.get("data") or {}).get("ticket") if isinstance(b_f, dict) else None
        check("M4 锁定已到期人脸登录成功并签票（HTTP 200 / OK）",
              st_f == 200 and b_f.get("code") == "OK" and bool(face_ticket),
              "HTTP %s / %s" % (st_f, b_f.get("code")))
        doc = udoc(FACE_USER)
        check("M4 到期自动恢复 Enabled 且清计数 / lockoutEnd",
              doc.get("status") == "Enabled" and doc.get("failedLoginAttempts") == 0
              and doc.get("lockoutEnd") is None,
              "status=%s failed=%s lockoutEnd=%s" % (doc.get("status"), doc.get("failedLoginAttempts"),
                                                     doc.get("lockoutEnd")))
        st_s, _ = call("GET", "/api/faceid/status", ticket=face_ticket)
        check("M4 自动恢复签出的票据可用（status 200）", st_s == 200, str(st_s))

        # 待审核：与人脸登录的状态闸门一致，回 403 PENDING_APPROVAL
        set_user(FACE_USER, {"status": "Pending"})
        st_p, b_p = call("POST", "/api/faceid/login", {"username": FACE_USER})
        check("M4 待审核账号人脸登录 ⇒ 403 PENDING_APPROVAL",
              st_p == 403 and b_p.get("code") == "PENDING_APPROVAL", "HTTP %s / %s" % (st_p, b_p.get("code")))
        set_user(FACE_USER, {"status": "Enabled"})

        # ============================================================
        # H3：审计来源 IP 默认不采信 X-Forwarded-For
        # ============================================================
        print("\n[H3] 审计来源 IP：默认忽略 X-Forwarded-For（防伪造）")
        spoof = {"X-Forwarded-For": "203.0.113.9"}
        mark = max_seq()
        st_x, b_x = call("POST", "/api/auth/login",
                         {"username": "xff_ghost", "otpCode": "x", "challengeToken": "y"},
                         headers=spoof)
        docs = audit_docs_after(mark, "LOGIN_FAILED", "xff_ghost")
        check("H3 携带伪造 XFF 的登录失败请求仍写审计",
              st_x == 401 and len(docs) == 1, "HTTP %s / n=%d" % (st_x, len(docs)))
        if docs:
            check("H3 审计 sourceIp 取直连地址（127.0.0.1），不是伪造的 203.0.113.9",
                  docs[-1].get("sourceIp") == "127.0.0.1", "sourceIp=%s" % docs[-1].get("sourceIp"))
        mark = max_seq()
        call("POST", "/api/auth/login",
             {"username": "xff_ghost2", "otpCode": "x", "challengeToken": "y"},
             headers={"X-Forwarded-For": "198.51.100.7, 10.0.0.1"})
        docs = audit_docs_after(mark, "LOGIN_FAILED", "xff_ghost2")
        check("H3 多段伪造 XFF 同样被忽略（sourceIp 仍为 127.0.0.1）",
              len(docs) == 1 and docs[-1].get("sourceIp") == "127.0.0.1",
              "n=%d sourceIp=%s" % (len(docs), docs[-1].get("sourceIp") if docs else None))

        # 可信代理配置：直连方在白名单内才采信转发头，且内容必须能解析成 IP
        print("\n[H3] 配置 Audit:TrustedProxies 后才采信转发头（且校验 IP 格式）")
        stop_backend(proc)
        time.sleep(1.0)
        proc = start({"Audit__TrustedProxies__0": "127.0.0.1"})

        mark = max_seq()
        call("POST", "/api/auth/login",
             {"username": "xff_trusted", "otpCode": "x", "challengeToken": "y"},
             headers={"X-Forwarded-For": "203.0.113.9"})
        docs = audit_docs_after(mark, "LOGIN_FAILED", "xff_trusted")
        check("H3 可信代理下采信 XFF 首段（sourceIp == 203.0.113.9）",
              len(docs) == 1 and docs[-1].get("sourceIp") == "203.0.113.9",
              "n=%d sourceIp=%s" % (len(docs), docs[-1].get("sourceIp") if docs else None))

        mark = max_seq()
        call("POST", "/api/auth/login",
             {"username": "xff_badheader", "otpCode": "x", "challengeToken": "y"},
             headers={"X-Forwarded-For": "not-an-ip"})
        docs = audit_docs_after(mark, "LOGIN_FAILED", "xff_badheader")
        check("H3 转发头不是合法 IP ⇒ 回退直连地址（127.0.0.1）",
              len(docs) == 1 and docs[-1].get("sourceIp") == "127.0.0.1",
              "n=%d sourceIp=%s" % (len(docs), docs[-1].get("sourceIp") if docs else None))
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
