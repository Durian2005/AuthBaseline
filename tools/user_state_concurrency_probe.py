# -*- coding: utf-8 -*-
"""用户状态并发写（H1）回归探针：锁定不可被并行绕过，冻结/角色不可被登录写回。

背景
====
`Users` 过去用"读快照 → 改内存 → 整篇 ReplaceOneAsync"落库，并发下有两类真实缺陷：

  A. 并行提交 N 个错误口令：每个请求都基于同一旧计数（如 0 或 1）加一后整篇写回，
     后写覆盖先写 → 3 次阈值永远凑不满，账号锁不上（锁定被并行绕过）。
  B. 登录在途时管理员冻结 / 改角色：登录请求手里的旧快照后写回，
     把刚写入的 Disabled / 新角色整篇盖回 Enabled / 旧角色（处置被静默撤销）。

修复后 `Users` 的写入全部走 `UserStateStore` 的字段级条件更新（CAS）：
  · 失败计数按 Status + 计数 + 窗口锚点做条件，写不进去就重读重算；
  · 登录完成要求 Status == Enabled，且只 $set 失败计数/lastLoginAt；
  · 冻结/解锁/审核/改角色各自以"读到的状态/角色"为条件，未命中就重读重判。

本探针用**真实后端 + 真实并发 HTTP + 直读测试库**验证上述两条，先在旧实现上可复现失败，
在新实现上必须全部通过。库名强制含 `Probe`（走 _probe_common 守卫），绝不触碰真实库。

用法：
  python tools/user_state_concurrency_probe.py <exe路径> <端口> [测试库名] [--keep]
"""
import base64
import sys
import threading
import time

from _probe_common import (ProbeDb, chain_login_via, confirm_token, http_call, otp_challenge,
                           otp_code, require_backend_ready, resolve_probe_db, start_backend,
                           stop_backend)

EXE = sys.argv[1]
PORT = int(sys.argv[2])
DB = resolve_probe_db("AuthBaselineUserStateProbe")
BASE = "http://127.0.0.1:%d" % PORT
KEEP = "--keep" in sys.argv

ADMIN_PW = "Admin123"
USER_PW = "User12345"
# 32 字节全零的 Base64：格式合法（32 字节 ←→ 44 字符），但不可能是任何账号当前那一格
WRONG_CODE = base64.b64encode(b"\x00" * 32).decode("ascii")

PASSED, FAILED = [], []


def check(name, cond, detail=""):
    (PASSED if cond else FAILED).append(name)
    mark = "OK  " if cond else "FAIL"
    print("  [%s] %s%s" % (mark, name, ("  — " + str(detail)) if detail else ""))


def call(method, path, body=None, ticket=None, timeout=90):
    return http_call(BASE, method, path, body=body, ticket=ticket, timeout=timeout)


def create_user(admin_tk, username, password=USER_PW, role="User"):
    token = confirm_token(BASE, admin_tk, "admin", ADMIN_PW, "create-account", username)
    st, b = call("POST", "/api/auth/create-account",
                 {"username": username, "password": password, "role": role, "confirmToken": token},
                 ticket=admin_tk)
    if st != 200:
        print("  !! 建号失败 %s：HTTP %s / %s" % (username, st, b))
    return st, b


def prepare_wrong_login(username):
    """取一张挑战 + 填一个错误的合法链值。挑战在并发开始前取好，确保风暴真正同时到达登录接口。"""
    st, ch = otp_challenge(BASE, username)
    if st != 200 or not ch.get("r"):
        raise RuntimeError("challenge failed for %s: %s %s" % (username, st, ch))
    return {"username": username, "otpCode": WRONG_CODE, "challengeToken": ch["challengeToken"]}


def prepare_valid_login(username, password=USER_PW):
    """取挑战并算出**正确**的一格（登录成功后该格会被核销）。"""
    st, ch = otp_challenge(BASE, username)
    if st != 200 or not ch.get("r"):
        raise RuntimeError("challenge failed for %s: %s %s" % (username, st, ch))
    code = otp_code(password, ch["r"], ch["k"], ch["iterations"])
    return {"username": username, "otpCode": code, "challengeToken": ch["challengeToken"]}


def fire_parallel(jobs, timeout=90):
    """所有线程在 barrier 上对齐后同时执行各自请求。"""
    n = len(jobs)
    barrier = threading.Barrier(n)
    results = [None] * n

    def worker(i, fn):
        try:
            barrier.wait(timeout=timeout)
            results[i] = fn()
        except Exception as e:  # noqa: BLE001
            results[i] = (0, {"err": repr(e)})

    threads = [threading.Thread(target=worker, args=(i, fn)) for i, fn in enumerate(jobs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout)
    return results


def interleave(jobs, side_fn, delay=0.0, timeout=90):
    """并发风暴 + 一个"管理员侧"动作同时发车（side_fn 可延后 delay 秒）。

    所有线程卡在同一个 Event 上，置位后同时出发：既让风暴请求彼此竞争，
    又让管理员动作落在"登录请求已读到旧快照、尚未写回"的窗口里。
    """
    start = threading.Event()
    results = [None] * len(jobs)
    side = [None]

    def worker(i, fn):
        start.wait(timeout=timeout)
        try:
            results[i] = fn()
        except Exception as e:  # noqa: BLE001
            results[i] = (0, {"err": repr(e)})

    def side_worker():
        start.wait(timeout=timeout)
        if delay > 0:
            time.sleep(delay)
        try:
            side[0] = side_fn()
        except Exception as e:  # noqa: BLE001
            side[0] = (0, {"err": repr(e)})

    threads = [threading.Thread(target=worker, args=(i, fn)) for i, fn in enumerate(jobs)]
    threads.append(threading.Thread(target=side_worker))
    for t in threads:
        t.start()
    start.set()
    for t in threads:
        t.join(timeout=timeout)
    return results, side[0]


def code_of(resp):
    if isinstance(resp, tuple) and len(resp) == 2 and isinstance(resp[1], dict):
        return resp[1].get("code")
    return None


def user_doc(username):
    return probe_db["Users"].find_one({"username": username}) or {}


def main():
    print("exe    :", EXE)
    print("端口   :", PORT)
    print("测试库 :", DB)

    proc = start_backend(EXE, PORT, DB, extra_env={"AUTHBASELINE_REQUIRE_HTTPS": "false"})
    try:
        require_backend_ready(BASE, proc)

        # ---------- 准备：admin 登录 ----------
        print("\n[0] 管理员登录（全新库自动播种 admin）")
        st, b = chain_login_via(call, "admin", ADMIN_PW)
        admin_tk = (b.get("data") or {}).get("ticket") if st == 200 else None
        check("admin 登录成功", st == 200 and bool(admin_tk), "HTTP %s / %s" % (st, b.get("code")))
        if not admin_tk:
            return 2

        # ============================================================
        # A. 并发错误登录：锁定不可被并行绕过
        # ============================================================
        print("\n[A] N 个并行错误登录 → 3 次阈值必须照常触发锁定（旧实现会丢更新锁不上）")
        for uname, n in (("race_a1", 24), ("race_a2", 32)):
            st_c, b_c = create_user(admin_tk, uname)
            check("A 准备账号 %s" % uname, st_c == 200, "HTTP %s / %s" % (st_c, b_c.get("code")))
            bodies = [prepare_wrong_login(uname) for _ in range(n)]

            t0 = time.time()
            res = fire_parallel([lambda body=body: call("POST", "/api/auth/login", body) for body in bodies])
            elapsed = time.time() - t0

            doc = user_doc(uname)
            codes = [code_of(r) for r in res]
            n_cred = codes.count("INVALID_CREDENTIALS")
            n_locked = codes.count("ACCOUNT_LOCKED")

            check("A %s：并发 %d 次错误登录后 status == Locked（锁住了）" % (uname, n),
                  doc.get("status") == "Locked", "status=%s" % doc.get("status"))
            check("A %s：failedLoginAttempts 恰为 3（计数没丢更新）" % uname,
                  doc.get("failedLoginAttempts") == 3,
                  "failedLoginAttempts=%s（响应分布 INVALID=%s / LOCKED=%s）"
                  % (doc.get("failedLoginAttempts"), n_cred, n_locked))
            check("A %s：响应分布 = 2 次 INVALID_CREDENTIALS + %d 次 ACCOUNT_LOCKED" % (uname, n - 2),
                  n_cred == 2 and n_locked == n - 2,
                  "INVALID=%s LOCKED=%s 其它=%s" % (n_cred, n_locked, [c for c in codes if c not in ("INVALID_CREDENTIALS", "ACCOUNT_LOCKED")]))
            check("A %s：lockoutEnd 已写入" % uname, doc.get("lockoutEnd") is not None,
                  "lockoutEnd=%s" % doc.get("lockoutEnd"))
            print("       （%d 并发耗时 %.2fs）" % (n, elapsed))

        # 锁定之后正确口令也进不去（锁定确实生效，不是只写了个状态）
        st, b = chain_login_via(call, "race_a1", USER_PW)
        check("A 后续正确链值登录被锁拒绝（HTTP 401 / ACCOUNT_LOCKED）",
              st == 401 and b.get("code") == "ACCOUNT_LOCKED", "HTTP %s / %s" % (st, b.get("code")))

        # ============================================================
        # B. 并发错误登录 + 管理员冻结：冻结不可被登录写回
        # ============================================================
        print("\n[B] 并发错误登录 + 管理员冻结：冻结成功后最终状态必须是 Disabled")
        b_ok = 0
        for r in range(5):
            if b_ok >= 2:
                break
            uname = "freeze_r%d" % r
            st_c, b_c = create_user(admin_tk, uname)
            check("B 准备账号 %s" % uname, st_c == 200, "HTTP %s / %s" % (st_c, b_c.get("code")))
            bodies = [prepare_wrong_login(uname) for _ in range(10)]
            storm = [lambda body=body: call("POST", "/api/auth/login", body) for body in bodies]
            freeze = lambda u=uname: call("POST", "/api/auth/freeze-user",
                                          {"username": u, "reason": "并发探针"}, ticket=admin_tk)
            res, fz = interleave(storm, freeze, delay=0.0)
            fz_st, fz_b = fz
            doc = user_doc(uname)
            if fz_st == 200:
                b_ok += 1
                check("B %s：冻结返回 200 后，最终 status == Disabled（未被在途登录写回）" % uname,
                      doc.get("status") == "Disabled", "status=%s / failed=%s" % (doc.get("status"), doc.get("failedLoginAttempts")))
                check("B %s：dormantFrozenAt 已记录" % uname, doc.get("dormantFrozenAt") is not None,
                      "dormantFrozenAt=%s" % doc.get("dormantFrozenAt"))
            else:
                # 账号可能在冻结到达前已被并发失败锁掉（freeze 要求 Enabled）——本轮不计入断言
                print("  [--] B %s：冻结未成功（HTTP %s / %s，status=%s）——并发风暴先触发锁定，换新账号重试"
                      % (uname, fz_st, (fz_b or {}).get("code"), doc.get("status")))
        check("B 至少 2 轮冻结成功（证明冻结与在途登录真正交错过）", b_ok >= 2, "成功轮数=%d" % b_ok)

        # ============================================================
        # C. 并发错误登录 + 管理员改角色：角色不可被登录写回
        # ============================================================
        print("\n[C] 并发错误登录 + 管理员改角色：角色必须保持新角色")
        for r, (uname, new_role) in enumerate((("role_r1", "AuditAdmin"), ("role_r2", "UserAdmin"))):
            st_c, b_c = create_user(admin_tk, uname)
            check("C 准备账号 %s" % uname, st_c == 200, "HTTP %s / %s" % (st_c, b_c.get("code")))
            ctok = confirm_token(BASE, admin_tk, "admin", ADMIN_PW, "set-role", uname)
            bodies = [prepare_wrong_login(uname) for _ in range(10)]
            storm = [lambda body=body: call("POST", "/api/auth/login", body) for body in bodies]
            setrole = lambda u=uname, role=new_role, tk=ctok: call(
                "POST", "/api/auth/set-role",
                {"username": u, "role": role, "confirmToken": tk}, ticket=admin_tk)
            res, sr = interleave(storm, setrole, delay=0.0)
            sr_st, sr_b = sr
            doc = user_doc(uname)
            check("C %s：改角色返回 200" % uname, sr_st == 200, "HTTP %s / %s" % (sr_st, (sr_b or {}).get("code")))
            check("C %s：最终 role == %s（未被在途登录的旧快照写回 User）" % (uname, new_role),
                  doc.get("role") == new_role,
                  "role=%s / status=%s / failed=%s" % (doc.get("role"), doc.get("status"), doc.get("failedLoginAttempts")))

        # ============================================================
        # D. 有效登录 + 管理员冻结：冻结后不得留下可用会话 / 不得被改回 Enabled
        # ============================================================
        print("\n[D] 有效链值登录 + 管理员冻结：冻结返回 200 ⇒ 最终 Disabled，且在途登录不得留下可用票据")
        flip_seen = 0
        for r, delay in enumerate((0.0, 0.0, 0.0, 0.002, 0.005, 0.01)):
            uname = "vf_r%d" % r
            st_c, b_c = create_user(admin_tk, uname)
            check("D 准备账号 %s" % uname, st_c == 200, "HTTP %s / %s" % (st_c, b_c.get("code")))
            body = prepare_valid_login(uname)
            login_job = lambda b=body: call("POST", "/api/auth/login", b)
            freeze = lambda u=uname: call("POST", "/api/auth/freeze-user",
                                          {"username": u, "reason": "并发探针"}, ticket=admin_tk)
            res, fz = interleave([login_job], freeze, delay=delay)
            login_st, login_b = res[0]
            fz_st, fz_b = fz
            doc = user_doc(uname)
            check("D %s：冻结返回 200" % uname, fz_st == 200, "HTTP %s / %s" % (fz_st, (fz_b or {}).get("code")))
            check("D %s：最终 status == Disabled（有效登录不得把冻结写回 Enabled）" % uname,
                  doc.get("status") == "Disabled",
                  "status=%s / login HTTP %s %s" % (doc.get("status"), login_st, (login_b or {}).get("code")))
            if login_st == 200:
                flip_seen += 1
                ticket = ((login_b.get("data") or {}).get("ticket")) or ""
                st_v, _ = call("GET", "/api/auth/otp/status", ticket=ticket)
                check("D %s：登录虽然先完成，但冻结后其票据立刻不可用" % uname,
                      st_v != 200, "GET /otp/status HTTP %s" % st_v)
        check("D 至少命中一次「登录先返回 200、随后被冻结」的交错（否则未覆盖该窗口）",
              flip_seen >= 1, "命中次数=%d" % flip_seen)

        # ============================================================
        # E. 有效登录 + 管理员改角色：角色必须保持新角色
        # ============================================================
        print("\n[E] 有效链值登录 + 管理员改角色：角色必须保持新角色")
        for r, delay in enumerate((0.0, 0.005)):
            uname = "vr_r%d" % r
            st_c, b_c = create_user(admin_tk, uname)
            check("E 准备账号 %s" % uname, st_c == 200, "HTTP %s / %s" % (st_c, b_c.get("code")))
            body = prepare_valid_login(uname)
            ctok = confirm_token(BASE, admin_tk, "admin", ADMIN_PW, "set-role", uname)
            login_job = lambda b=body: call("POST", "/api/auth/login", b)
            setrole = lambda u=uname, tk=ctok: call(
                "POST", "/api/auth/set-role",
                {"username": u, "role": "AuditAdmin", "confirmToken": tk}, ticket=admin_tk)
            res, sr = interleave([login_job], setrole, delay=delay)
            login_st, login_b = res[0]
            sr_st, sr_b = sr
            doc = user_doc(uname)
            check("E %s：改角色返回 200" % uname, sr_st == 200, "HTTP %s / %s" % (sr_st, (sr_b or {}).get("code")))
            check("E %s：最终 role == AuditAdmin（未被有效登录的旧快照写回 User）" % uname,
                  doc.get("role") == "AuditAdmin",
                  "role=%s / login HTTP %s %s" % (doc.get("role"), login_st, (login_b or {}).get("code")))
            if login_st == 200:
                ticket = ((login_b.get("data") or {}).get("ticket")) or ""
                st_v, body_v = call("GET", "/api/auth/users", ticket=ticket)
                check("E %s：改角色后旧票据已吊销 / 权限按新角色判定" % uname,
                      st_v in (401, 403), "GET /auth/users HTTP %s / %s" % (st_v, (body_v or {}).get("code")))

    finally:
        stop_backend(proc)
        if not KEEP and not FAILED:
            probe_db = ProbeDb(DB)
            probe_db.drop()
            print("\n测试库已清理：%s" % DB)
        elif KEEP or FAILED:
            print("\n测试库保留：%s" % DB)

    print("\n" + "=" * 78)
    print("  通过 %d 项，失败 %d 项" % (len(PASSED), len(FAILED)))
    if FAILED:
        for f in FAILED:
            print("   ·", f)
    print("  结论：%s" % ("PASS ✅ 并发错误登录绕不过锁定；冻结/角色不会被在途登录覆盖"
                         if not FAILED else "FAIL ❌ 存在并发丢更新 / 状态被覆盖"))
    print("=" * 78)
    return 0 if not FAILED else 1


if __name__ == "__main__":
    probe_db = ProbeDb(DB)
    if probe_db.drop_if_exists():
        print("已清理旧测试库")
    sys.exit(main())
