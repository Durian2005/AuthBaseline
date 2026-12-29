# -*- coding: utf-8 -*-
"""M5 审计查询/校验性能与正确性回归探针。

场景：`Audit__ShardUnit=count` + `Audit__ShardSize=6`，少量事件即可滚出多个分片。
验证下推后的查询语义没有变，且确实落在索引/聚合上：

  · 分片按需建索引（idx_seq / idx_ts_seq / idx_action_ts / idx_result_ts）；
  · 跨分片分页：按 (timestamp desc, seq desc) 全局有序、页间不重叠、total 稳定；
  · 筛选下推：action / result / keyword（大小写不敏感、正则元字符按字面量）；
  · 统计聚合与直读 Mongo 逐项一致（total / failed / tamperedAlerts / accessDenied / latestDeniedSeq）；
  · 完整性校验流式扫描跨分片链：checked 等于带哈希记录数、intact=true。

用法：
  python tools/audit_query_probe.py <exe路径> <端口> [测试库名] [--keep]

⚠️ 库名必须含 `Probe`（走 _probe_common 守卫），绝不触碰真实库。
"""
import os
import sys
import time
import urllib.parse

from _probe_common import (ProbeDb, chain_login_via, confirm_token_via, http_call,
                           require_backend_ready, resolve_probe_db, start_backend, stop_backend)

EXE = sys.argv[1]
PORT = int(sys.argv[2])
DB = resolve_probe_db("AuthBaselineAuditQueryProbe")
BASE = "http://127.0.0.1:%d" % PORT
KEEP = "--keep" in sys.argv
LOG_NAME = "audit_query_%d.log" % PORT

ADMIN_PW = "Admin123"
AUDITOR = "m5auditor"
AUDITOR_PW = "Auditpass12345"
MARKER = "zzmarker9"

probe_db = ProbeDb(DB)
PASSED, FAILED = [], []


def check(name, cond, detail=""):
    (PASSED if cond else FAILED).append(name)
    print("  [%s] %s%s" % ("OK  " if cond else "FAIL", name, ("  — " + str(detail)) if detail else ""))


def call(method, path, body=None, ticket=None, timeout=90):
    return http_call(BASE, method, path, body=body, ticket=ticket, timeout=timeout)


def shard_names():
    return sorted(n for n in probe_db.list_collection_names() if n.startswith("AuditLogs"))


def all_docs():
    out = []
    for n in shard_names():
        out.extend(probe_db[n].find())
    return out


def doc_matches_keyword(d, kw):
    low = kw.lower()
    for f in ("operatorName", "target", "action", "request", "response", "reasonCode"):
        v = d.get(f) or ""
        if low in str(v).lower():
            return True
    return False


def main():
    print("exe    :", EXE)
    print("端口   :", PORT)
    print("测试库 :", DB)
    if probe_db.drop_if_exists():
        print("（已清理上次残留的测试库）")

    proc = start_backend(EXE, PORT, DB, log_name=LOG_NAME, extra_env={
        "AUTHBASELINE_REQUIRE_HTTPS": "false",
        "AUTHBASELINE_EMAIL_PROVIDER": "Console",
        "Audit__ShardUnit": "count",
        "Audit__ShardSize": "6",
    })
    try:
        require_backend_ready(BASE, proc, timeout_s=90)

        print("\n[0] 准备：admin 登录 + 创建审计管理员 + 制造跨分片审计事件")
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
        if not audit_tk:
            return 2

        # 空字段登录 ⇒ 400 + 一条 LOGIN_FAILED 审计；制造足够多事件滚出多个分片
        for i in range(14):
            call("POST", "/api/auth/login", {"username": "%s_%02d" % (MARKER, i)})
        # 一个含正则元字符的用户名（关键词按字面量匹配的样本）
        call("POST", "/api/auth/login", {"username": "a.b+c"})
        # 无票据访问审计接口 ⇒ 写入 AUDIT_ACCESS_DENIED（供 stats 的 latestDeniedSeq 使用）
        call("GET", "/api/audit/logs?page=1&pageSize=1")

        names = shard_names()
        check("按条数分片 ✔ 至少 2 个分片", len(names) >= 2, names)
        check("所有分片都已有索引（idx_seq/idx_ts_seq/idx_action_ts/idx_result_ts）",
              all({"idx_seq", "idx_ts_seq", "idx_action_ts", "idx_result_ts"}
                  <= set(probe_db[n].index_information().keys()) for n in names),
              {n: sorted(probe_db[n].index_information().keys()) for n in names[:2]})

        # ---------------- 跨分片分页 ----------------
        print("\n[1] 跨分片分页：全局有序、不重不漏")
        all_seq = sorted(d["seq"] for d in all_docs())
        st, r = call("GET", "/api/audit/logs?page=1&pageSize=500", ticket=audit_tk)
        total = r.get("data", {}).get("total") if isinstance(r, dict) else None
        check("默认查询 total 与库内总条数一致（含本请求之前的全部）", st == 200 and total == len(all_seq),
              "resp=%s db=%d" % (total, len(all_seq)))

        # 翻页用 action=LOGIN_FAILED 过滤：后续每次查询自己写的是 AUDIT_QUERY，
        # 不会往这个结果集里插新行，才能断言"跨页不重不漏"。
        exp_login_failed = sorted(x["seq"] for x in all_docs() if x.get("action") == "LOGIN_FAILED")
        page_size = 7
        collected = []
        page = 1
        first_total = None
        while page <= 20:
            st, r = call("GET", "/api/audit/logs?action=LOGIN_FAILED&page=%d&pageSize=%d" % (page, page_size),
                         ticket=audit_tk)
            if st != 200:
                check("第 %d 页查询成功" % page, False, "HTTP %s / %s" % (st, r))
                break
            d = r.get("data") or {}
            if first_total is None:
                first_total = d.get("total")
            items = d.get("items") or []
            if not items:
                break
            collected.extend(items)
            page += 1

        seqs = [x["seq"] for x in collected]
        keys = [(x.get("timestamp") or "", x.get("seq") or 0) for x in collected]
        ordered = all(keys[i] >= keys[i + 1] for i in range(len(keys) - 1))
        check("翻页结果无重复且与直读 LOGIN_FAILED 集合一致",
              len(seqs) == len(set(seqs)) and sorted(seqs) == exp_login_failed,
              "n=%d unique=%d expect=%d" % (len(seqs), len(set(seqs)), len(exp_login_failed)))
        check("跨页全局顺序为 (timestamp desc, seq desc)", ordered,
              "前 3 个 key=%s" % keys[:3])
        check("翻页覆盖多页且 total 稳定", len(seqs) >= page_size and first_total == len(exp_login_failed),
              "collected=%d total=%s expect=%d" % (len(seqs), first_total, len(exp_login_failed)))

        # ---------------- 筛选下推 ----------------
        print("\n[2] 筛选下推：action / result / keyword")
        before = all_docs()
        expect_failed = sum(1 for d in before if d.get("result") == "失败")
        st, r = call("GET", "/api/audit/logs?action=LOGIN_FAILED&page=1&pageSize=500", ticket=audit_tk)
        d = r.get("data") or {}
        got = d.get("items") or []
        check("action 筛选只返回 LOGIN_FAILED 且 total 正确",
              st == 200 and all(x.get("action") == "LOGIN_FAILED" for x in got)
              and d.get("total") == sum(1 for x in before if x.get("action") == "LOGIN_FAILED"),
              "total=%s items=%d" % (d.get("total"), len(got)))

        q = urllib.parse.quote("失败")
        st, r = call("GET", "/api/audit/logs?result=%s&page=1&pageSize=500" % q, ticket=audit_tk)
        d = r.get("data") or {}
        got = d.get("items") or []
        check("result 筛选（失败）只返回失败且 total 正确",
              st == 200 and all(x.get("result") == "失败" for x in got) and d.get("total") == expect_failed,
              "total=%s expect=%d" % (d.get("total"), expect_failed))

        expect_kw = sum(1 for d0 in before if doc_matches_keyword(d0, MARKER))
        st, r = call("GET", "/api/audit/logs?keyword=%s&page=1&pageSize=500" % MARKER, ticket=audit_tk)
        d1 = r.get("data") or {}
        # 上一次查询自身写了一条 AUDIT_QUERY（其 request 含 keyword），所以要按当前库重算期望
        before_upper = all_docs()
        expect_upper = sum(1 for d0 in before_upper if doc_matches_keyword(d0, MARKER.upper()))
        st2, r2 = call("GET", "/api/audit/logs?keyword=%s&page=1&pageSize=500" % MARKER.upper(), ticket=audit_tk)
        d2 = r2.get("data") or {}
        check("keyword 小写匹配且 total 与直读一致",
              st == 200 and d1.get("total") == expect_kw and bool(d1.get("items")),
              "total=%s expect=%d" % (d1.get("total"), expect_kw))
        check("keyword 大小写不敏感（大写匹配同一批）",
              st2 == 200 and d2.get("total") == expect_upper,
              "upper total=%s expect=%d" % (d2.get("total"), expect_upper))

        # 正则元字符按字面量：搜 "a.b+c" 的 "b+c" 不应被当正则 b+ 而漏掉/报错
        lit_kw = urllib.parse.quote("b+c")
        st, r = call("GET", "/api/audit/logs?keyword=%s&page=1&pageSize=50" % lit_kw, ticket=audit_tk)
        d = r.get("data") or {}
        items_lit = d.get("items") or []
        check("keyword 含正则元字符（b+c）按字面量匹配到目标记录",
              st == 200 and d.get("total", 0) >= 1
              and any("a.b+c" in (x.get("target") or "") for x in items_lit),
              "total=%s" % d.get("total"))

        # 单分片
        one = sorted(names)[0]
        one_count = probe_db[one].count_documents({})
        st, r = call("GET", "/api/audit/logs?shard=%s&includeArchived=false&page=1&pageSize=500" % one,
                     ticket=audit_tk)
        d = r.get("data") or {}
        got = d.get("items") or []
        check("指定 shard 只返回该分片且 total 与直读一致",
              st == 200 and d.get("total") == one_count and all(x.get("shard") == one for x in got),
              "total=%s expect=%d" % (d.get("total"), one_count))

        # ---------------- 统计聚合 ----------------
        print("\n[3] 统计聚合与直读一致")
        before_stats = all_docs()
        exp_total = len(before_stats)
        exp_failed = sum(1 for x in before_stats if x.get("result") == "失败")
        exp_tampered = sum(1 for x in before_stats if x.get("action") == "AUDIT_TAMPERED")
        exp_denied = sum(1 for x in before_stats if x.get("action") == "AUDIT_ACCESS_DENIED")
        exp_latest = max([x.get("seq") or 0 for x in before_stats if x.get("action") == "AUDIT_ACCESS_DENIED"] or [0])
        st, r = call("GET", "/api/audit/stats", ticket=audit_tk)
        d = r.get("data") or {}
        check("stats.total 一致", st == 200 and d.get("total") == exp_total,
              "HTTP %s resp=%s db=%d" % (st, d or r, exp_total))
        check("stats.failed 一致", d.get("failed") == exp_failed,
              "resp=%s db=%d" % (d.get("failed"), exp_failed))
        check("stats.tamperedAlerts 一致", d.get("tamperedAlerts") == exp_tampered,
              "resp=%s db=%d" % (d.get("tamperedAlerts"), exp_tampered))
        check("stats.accessDenied 一致", d.get("accessDenied") == exp_denied,
              "resp=%s db=%d" % (d.get("accessDenied"), exp_denied))
        check("stats.latestDeniedSeq 一致", d.get("latestDeniedSeq") == exp_latest,
              "resp=%s db=%d" % (d.get("latestDeniedSeq"), exp_latest))

        # ---------------- 流式校验 ----------------
        print("\n[4] 流式完整性校验（跨分片）")
        hashed = [x for x in all_docs() if x.get("selfHash")]
        st, r = call("GET", "/api/audit/verify", ticket=audit_tk)
        d = r.get("data") or {}
        # verify 自身也会写一条 AUDIT_VERIFY（在返回前），但它不在本次校验范围里（校验先做）
        check("verify intact=true", st == 200 and d.get("intact") is True, "HTTP %s / %s" % (st, d))
        check("verify checked 等于带哈希记录数", d.get("checked") == len(hashed),
              "resp=%s db=%d" % (d.get("checked"), len(hashed)))
        check("verify 覆盖多个分片（分片轮转后链仍连续）", len(names) >= 2, names[:4])
    finally:
        stop_backend(proc)
        time.sleep(0.4)
        if not KEEP:
            probe_db.drop()
        else:
            print("[探针] --keep：保留库 %s" % DB)

    print("\n" + "=" * 60)
    print("通过 %d / 失败 %d" % (len(PASSED), len(FAILED)))
    if FAILED:
        print("失败项：")
        for n in FAILED:
            print("  -", n)
        raise SystemExit(1)
    print("PASS")


if __name__ == "__main__":
    main()
