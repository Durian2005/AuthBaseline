# -*- coding: utf-8 -*-
"""CORS 白名单与匿名端点限流回归探针（代码审查 H2）。

背景：后端只绑 127.0.0.1，但同一台机器上浏览器打开的任意网页都能向回环地址发请求。
旧策略 `AllowAnyOrigin()` 让任意来源都能跨源读取响应（甚至触发匿名端点：发邮件、
刷挑战、驱动摄像头采集）。修复后：

  1) CORS 只放行桌面壳与开发态来源（配置 `Cors:AllowedOrigins`），
     不在白名单的 Origin 拿不到 `Access-Control-Allow-Origin`；
  2) 匿名端点加按 IP 的固定窗口限流（1 分钟），超限返回 429 `RATE_LIMITED`
     并带 `Retry-After`。

断言组：
  A. 白名单来源的预检与实际请求都回显正确的 ACAO / 允许方法 / 允许头；
  B. 非白名单来源（含 `null`）拿不到 ACAO，预检也不会被放行；
  C. 无 Origin 的普通请求（同源页面 / 探针 / curl）照常可用；
  D. `/api/auth/send-email-code`（额度 30/分钟）超限后回 429 + `RATE_LIMITED`
     + `Retry-After`，JSON 信封完整；前 30 次不被误伤。

用法：
  python tools/cors_ratelimit_probe.py <exe路径> <端口> [测试库名] [--keep]

⚠️ 库名必须含 `Probe`（走 _probe_common 守卫），绝不触碰真实库。
⚠️ 后端用 `AUTHBASELINE_EMAIL_PROVIDER=Console` 启动：只测限流与 CORS，不真实发信。
"""
import json
import sys
import time
import urllib.error
import urllib.request

from _probe_common import (ProbeDb, require_backend_ready, resolve_probe_db,
                           start_backend, stop_backend)

EXE = sys.argv[1]
PORT = int(sys.argv[2])
DB = resolve_probe_db("AuthBaselineCorsRateLimitProbe")
BASE = "http://127.0.0.1:%d" % PORT
KEEP = "--keep" in sys.argv

ALLOWED_ORIGINS = (
    "http://tauri.localhost",
    "https://tauri.localhost",
    "tauri://localhost",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)
DISALLOWED_ORIGINS = ("https://evil.example", "http://localhost:9999", "null")
EMAIL_CODE_LIMIT = 30

probe_db = ProbeDb(DB)
PASSED, FAILED = [], []
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check(name, cond, detail=""):
    (PASSED if cond else FAILED).append(name)
    print("  [%s] %s%s" % ("OK  " if cond else "FAIL", name, ("  — " + str(detail)) if detail else ""))


def request(method, path, body=None, headers=None, timeout=30):
    """返回 (status, lowercased-headers, parsed_or_text)。4xx/5xx 不抛。"""
    req = urllib.request.Request(BASE + path, method=method)
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    data = json.dumps(body).encode() if body is not None else None
    try:
        with _OPENER.open(req, data, timeout=timeout) as r:
            text = r.read().decode("utf-8", "replace")
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            try:
                return r.status, hdrs, (json.loads(text) if text else {})
            except ValueError:
                return r.status, hdrs, text
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        try:
            return e.code, hdrs, (json.loads(text) if text else {})
        except ValueError:
            return e.code, hdrs, text
    except Exception as e:  # noqa: BLE001
        return 0, {}, {"err": str(e)}


def preflight(origin, path="/api/auth/login/challenge"):
    return request("OPTIONS", path, headers={
        "Origin": origin,
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
    })


def main():
    print("exe    :", EXE)
    print("端口   :", PORT)
    print("测试库 :", DB)

    if probe_db.drop_if_exists():
        print("（已清理上次残留的测试库）")

    proc = start_backend(EXE, PORT, DB, log_name="cors_ratelimit_%d.log" % PORT, extra_env={
        "AUTHBASELINE_REQUIRE_HTTPS": "false",
        "AUTHBASELINE_FACEID_ENGINE": "stub",
        "AUTHBASELINE_FACEID_STUB_IDENTITY": "corsprobe",
        "AUTHBASELINE_FACEID_STUB_BEHAVIOR": "ok",
        "AUTHBASELINE_EMAIL_PROVIDER": "Console",
    })
    try:
        require_backend_ready(BASE, proc, timeout_s=90)

        print("\n[A] 白名单来源：预检与实际请求都应拿到 ACAO")
        for origin in ALLOWED_ORIGINS:
            st, h, _ = preflight(origin)
            check("A 预检放行 %s" % origin,
                  st in (200, 204)
                  and h.get("access-control-allow-origin") == origin
                  and "POST" in (h.get("access-control-allow-methods") or "").upper()
                  and "content-type" in (h.get("access-control-allow-headers") or "").lower(),
                  "HTTP %s ACAO=%s" % (st, h.get("access-control-allow-origin")))

        for origin in ALLOWED_ORIGINS:
            st, h, b = request("POST", "/api/auth/login/challenge", {"username": "cors_probe"},
                               headers={"Origin": origin})
            check("A 实际请求放行 %s（200 + ACAO 回显）" % origin,
                  st == 200 and h.get("access-control-allow-origin") == origin
                  and isinstance(b, dict) and b.get("success") is True,
                  "HTTP %s ACAO=%s" % (st, h.get("access-control-allow-origin")))

        st, h, _ = request("GET", "/api/auth/transport", headers={"Origin": ALLOWED_ORIGINS[0]})
        check("A 暴露头配置生效（Access-Control-Expose-Headers 含 X-Face-State / X-Face-Score）",
              st == 200 and "x-face-state" in (h.get("access-control-expose-headers") or "").lower()
              and "x-face-score" in (h.get("access-control-expose-headers") or "").lower(),
              "HTTP %s expose=%s" % (st, h.get("access-control-expose-headers")))

        print("\n[B] 非白名单来源：不得拿到 ACAO，预检不得被放行")
        for origin in DISALLOWED_ORIGINS:
            st, h, _ = preflight(origin)
            check("B 预检拒绝 %s（无 ACAO）" % origin,
                  "access-control-allow-origin" not in h,
                  "HTTP %s ACAO=%s" % (st, h.get("access-control-allow-origin")))
            st, h, _ = request("GET", "/api/auth/transport", headers={"Origin": origin})
            check("B 实际请求不回 ACAO %s" % origin,
                  "access-control-allow-origin" not in h,
                  "HTTP %s ACAO=%s" % (st, h.get("access-control-allow-origin")))

        print("\n[C] 无 Origin 请求照常可用（同源页面 / 本机探针 / curl）")
        st, h, b = request("GET", "/api/auth/transport")
        check("C 无 Origin 的 GET 正常 200 且无 ACAO",
              st == 200 and "access-control-allow-origin" not in h,
              "HTTP %s ACAO=%s" % (st, h.get("access-control-allow-origin")))

        print("\n[D] 匿名端点限流：send-email-code 额度 %d/分钟" % EMAIL_CODE_LIMIT)
        # 每次换一个用户名 + 邮箱：避免撞上单账号 60 秒重发冷却（它也会回 429 RESEND_TOO_SOON），
        # 保证这里观察到的 429 只可能来自限流器。
        first_hit_429 = None
        too_early = False
        unexpected = None
        rejected_headers = {}
        rejected_body = {}
        for i in range(1, 90):
            body = {"username": "rl_probe_%d" % i,
                    "email": "rl_probe_%d@example.com" % i,
                    "purpose": "REGISTER"}
            st, h, b = request("POST", "/api/auth/send-email-code", body)
            if st == 429:
                if isinstance(b, dict) and b.get("code") != "RATE_LIMITED":
                    unexpected = (i, st, b)
                    break
                first_hit_429 = i
                rejected_headers = h
                rejected_body = b
                break
            if st >= 500 or st == 0:
                unexpected = (i, st, b)
                break
        if unexpected:
            check("D 限流测试中出现 5xx / 连接失败", False, "第 %s 次 HTTP %s / %s" % unexpected)
        check("D 前 %d 次不被限流误伤" % EMAIL_CODE_LIMIT,
              first_hit_429 is None or first_hit_429 > EMAIL_CODE_LIMIT,
              "首次 429 在第 %s 次" % first_hit_429)
        check("D 超限后返回 429 RATE_LIMITED", first_hit_429 is not None and first_hit_429 > EMAIL_CODE_LIMIT,
              "first_429=%s" % first_hit_429)
        check("D 429 响应体是统一信封（success=false / code=RATE_LIMITED）",
              isinstance(rejected_body, dict) and rejected_body.get("success") is False
              and rejected_body.get("code") == "RATE_LIMITED",
              str(rejected_body))
        retry_after = rejected_headers.get("retry-after")
        check("D 429 带可解析的 Retry-After（1–60 秒）",
              retry_after is not None and retry_after.isdigit() and 1 <= int(retry_after) <= 60,
              "Retry-After=%s" % retry_after)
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
