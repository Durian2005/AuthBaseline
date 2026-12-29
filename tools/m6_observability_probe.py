# -*- coding: utf-8 -*-
"""M6 / M9 可观测性与前端会话恢复回归探针。

M6 全局异常兜底
  · 未处理异常（这里用「Users.status 被写成数字」触发 BSON 反序列化失败）必须返回
    500 + 统一 ApiResponse 信封（code=INTERNAL_ERROR、data.traceId、X-Trace-Id 头），
    而不是旧行为里的「500 且 body 为空」；
  · 错误响应仍带 CORS 头（跨源桌面端才读得到 500 提示，验证中间件在 UseCors 之后）；
  · server-errors.log 落盘且记下同一个 traceId（stdout 在桌面端不可靠）；
  · 一次异常不会拖垮进程：随后 /api/health 仍 200。

M6 审计写入失败可观测
  · /api/health 正常时 status=ok、auditWriteFailures=0；
  · 把 AuditChainHeads.seq 改成字符串使写入必失败后：业务接口照常按原状态码返回
    （旁路不阻断），/api/health 变 status=degraded、auditWriteFailures 递增、
    lastAuditFailureAt 非空；audit-failures.log 落盘含 action 与 error。

M9 前端会话恢复
  · 前端 session.js 的恢复路径（刷新页面/重开窗口）对 refreshAuditData /
    refreshAdminData 都挂了 catch，不再产生未处理的 Promise 拒绝。

用法：
  python tools/m6_observability_probe.py <exe路径> <端口> [测试库名] [--keep]

⚠️ 库名必须含 `Probe`（走 _probe_common 守卫），绝不触碰真实库。
⚠️ 日志目录通过 AUTHBASELINE_LOG_DIR 指到临时目录，不污染真实 %LOCALAPPDATA%。
"""
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request

from _probe_common import (ProbeDb, http_call, require_backend_ready,
                           resolve_probe_db, start_backend, stop_backend)

EXE = sys.argv[1]
PORT = int(sys.argv[2])
DB = resolve_probe_db("AuthBaselineM6ObservabilityProbe")
BASE = "http://127.0.0.1:%d" % PORT
KEEP = "--keep" in sys.argv
LOG_NAME = "m6_observability_%d.log" % PORT

probe_db = ProbeDb(DB)
LOG_DIR = tempfile.mkdtemp(prefix="authbaseline-m6-logs-")
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
PASSED, FAILED = [], []


def check(name, cond, detail=""):
    (PASSED if cond else FAILED).append(name)
    print("  [%s] %s%s" % ("OK  " if cond else "FAIL", name, ("  — " + str(detail)) if detail else ""))


def call(method, path, body=None, timeout=90):
    return http_call(BASE, method, path, body=body, timeout=timeout)


def raw_call(method, path, body=None, headers=None, timeout=90):
    """带自定义请求头并取回响应头（验证 X-Trace-Id / ACAO）。"""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, {k.lower(): v for k, v in r.headers.items()}, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        return e.code, {k.lower(): v for k, v in e.headers.items()}, raw
    except Exception as e:  # noqa: BLE001
        return 0, {}, repr(e)


def health():
    st, body = call("GET", "/api/health")
    data = body.get("data") if isinstance(body, dict) else None
    return st, body, (data if isinstance(data, dict) else {})


def read_log(name):
    try:
        with open(os.path.join(LOG_DIR, name), "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def trigger_audit_write():
    """空字段登录：入口直接写一条 LOGIN_FAILED 审计并回 400（不依赖任何用户查询）。"""
    return call("POST", "/api/auth/login", {"username": "m6probe"})


def main():
    probe_db.drop_if_exists()
    proc = start_backend(EXE, PORT, DB, log_name=LOG_NAME, extra_env={
        "AUTHBASELINE_REQUIRE_HTTPS": "false",
        "AUTHBASELINE_EMAIL_PROVIDER": "Console",
        "AUTHBASELINE_LOG_DIR": LOG_DIR,
    })
    try:
        require_backend_ready(BASE, proc, timeout_s=90)

        # ---------- M6-0 正常健康状态 ----------
        st, body, data = health()
        check("M6-0 /api/health 返回 200", st == 200, "HTTP %s / %s" % (st, body))
        check("M6-0 初始 status=ok", data.get("status") == "ok", data)
        check("M6-0 初始 auditWriteFailures=0", data.get("auditWriteFailures") == 0, data)

        # ---------- M6-1 全局异常信封（Users.status 写成数字造成反序列化异常） ----------
        admin = probe_db["Users"].find_one({"username": "admin"})
        check("M6-1 测试库已种子 admin", admin is not None, "Users=%d" % probe_db["Users"].count_documents({}))
        original_created = admin.get("createdAt") if admin else None
        # 把 DateTime 字段写成对象：驱动反序列化 User 时必抛异常（真实排障场景：
        # "新库 + 旧二进制字段错配 ⇒ 全站 500 且 body 空"）。
        probe_db["Users"].update_one({"username": "admin"}, {"$set": {"createdAt": {"bad": "type"}}})

        origin = "http://tauri.localhost"
        # 用已存在的 admin 触发 Users 文档反序列化（createdAt 被写成了错误类型）
        st, headers, raw = raw_call("POST", "/api/auth/send-email-code",
                                    {"purpose": "REGISTER", "username": "admin", "email": "m6broken@example.com"},
                                    headers={"Origin": origin})
        try:
            payload = json.loads(raw) if raw else {}
        except ValueError:
            payload = {}
        trace_id = (payload.get("data") or {}).get("traceId") if isinstance(payload, dict) else None

        check("M6-1 未处理异常返回 500（非空 body）", st == 500 and bool(raw), "HTTP %s / %r" % (st, raw[:160]))
        check("M6-1 响应是统一 ApiResponse 信封",
              isinstance(payload, dict) and payload.get("success") is False
              and payload.get("code") == "INTERNAL_ERROR" and isinstance(payload.get("message"), str),
              payload)
        check("M6-1 响应含 data.traceId", isinstance(trace_id, str) and len(trace_id) >= 8, trace_id)
        check("M6-1 响应头 X-Trace-Id 与 body 一致", headers.get("x-trace-id") == trace_id,
              "header=%r body=%r" % (headers.get("x-trace-id"), trace_id))
        check("M6-1 错误响应保留 CORS 头", headers.get("access-control-allow-origin") == origin,
              headers.get("access-control-allow-origin"))
        check("M6-1 Content-Type 为 JSON", "application/json" in headers.get("content-type", ""),
              headers.get("content-type"))

        err_log = read_log("server-errors.log")
        check("M6-1 server-errors.log 落盘", bool(err_log), "bytes=%d" % len(err_log))
        check("M6-1 server-errors.log 含同一 traceId", bool(trace_id) and trace_id in err_log,
              err_log[:160])
        check("M6-1 server-errors.log 含请求路径", "/api/auth/send-email-code" in err_log, err_log[:160])

        # 恢复 admin 文档，确认进程仍正常
        if original_created is not None:
            probe_db["Users"].update_one({"username": "admin"}, {"$set": {"createdAt": original_created}})
        st, body, data = health()
        check("M6-1 异常后进程仍可用（health 200）", st == 200 and data.get("status") == "ok",
              "HTTP %s / %s" % (st, data))

        # ---------- M6-2 正常审计写入成功时失败计数仍为 0 ----------
        st, body = trigger_audit_write()
        check("M6-2 空字段登录按原状态码返回 400", st == 400 and isinstance(body, dict)
              and body.get("code") == "EMPTY_FIELDS", "HTTP %s / %s" % (st, body))
        st, _, data = health()
        check("M6-2 正常写入后仍 status=ok / failures=0",
              data.get("status") == "ok" and data.get("auditWriteFailures") == 0, data)

        # ---------- M6-3 审计写入失败：计数 + 落盘 + 不阻断业务 ----------
        head = probe_db["AuditChainHeads"].find_one({"_id": "head"})
        check("M6-3 审计锚点存在", head is not None, head)
        if head is not None:
            probe_db["AuditChainHeads"].update_one({"_id": "head"}, {"$set": {"seq": "not-a-number"}})

        st, body = trigger_audit_write()
        check("M6-3 审计写失败不阻断业务（仍 400 EMPTY_FIELDS）",
              st == 400 and isinstance(body, dict) and body.get("code") == "EMPTY_FIELDS",
              "HTTP %s / %s" % (st, body))

        st, _, data = health()
        failures1 = data.get("auditWriteFailures")
        check("M6-3 health 提示 degraded", st == 200 and data.get("status") == "degraded", data)
        check("M6-3 auditWriteFailures 递增为 1", failures1 == 1, data)
        check("M6-3 lastAuditFailureAt 非空", bool(data.get("lastAuditFailureAt")), data)

        audit_log = read_log("audit-failures.log")
        check("M6-3 audit-failures.log 落盘", bool(audit_log), "bytes=%d" % len(audit_log))
        check("M6-3 失败日志含 action 与 error",
              "action=LOGIN_FAILED" in audit_log and "error=" in audit_log, audit_log[:200])

        time.sleep(0.2)
        st, body = trigger_audit_write()
        st2, _, data2 = health()
        check("M6-3 再次失败后计数继续累加",
              isinstance(data2.get("auditWriteFailures"), int) and data2["auditWriteFailures"] >= 2,
              data2)
        check("M6-3 业务接口始终不因审计失败返 500", st == 400 and st2 == 200, "st=%s health=%s" % (st, st2))

        # ---------- M9 前端会话恢复路径检查（静态断言，构建/运行由 lint 与 UI 探针负责） ----------
        session_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                                    "AuthClient", "src", "stores", "session.js")
        try:
            with open(session_path, "r", encoding="utf-8") as f:
                js = f.read()
        except OSError:
            js = ""
        check("M9 会话恢复 audit.refreshAuditData 已挂 catch",
              "audit.refreshAuditData().catch(" in js, "session.js bytes=%d" % len(js))
        check("M9 会话恢复 admin.refreshAdminData 已挂 catch",
              "admin.refreshAdminData().catch(" in js, "session.js bytes=%d" % len(js))
        # 必须有**两处** refreshAuditData 带 catch（登录 establishSession + 恢复 restore）
        check("M9 establishSession 与恢复路径两处都带 catch",
              js.count("audit.refreshAuditData().catch(") >= 2 and js.count("admin.refreshAdminData().catch(") >= 2,
              "audit=%d admin=%d" % (js.count("audit.refreshAuditData().catch("),
                                     js.count("admin.refreshAdminData().catch(")))
    finally:
        stop_backend(proc)
        time.sleep(0.4)
        if not KEEP:
            probe_db.drop()
            shutil.rmtree(LOG_DIR, ignore_errors=True)
        else:
            print("[探针] --keep：保留库 %s 与日志目录 %s" % (DB, LOG_DIR))

    print("\n========== 汇总 ==========")
    print("通过 %d / 失败 %d" % (len(PASSED), len(FAILED)))
    if FAILED:
        print("失败项：")
        for n in FAILED:
            print("  -", n)
        raise SystemExit(1)
    print("PASS")


if __name__ == "__main__":
    main()
