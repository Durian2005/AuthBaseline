using AuthServer.Models;
using AuthServer.Services;
using AuthServer.Services.Otp;
using Microsoft.AspNetCore.Mvc;
using MongoDB.Driver;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace AuthServer.Controllers;

/**
 * 认证相关控制器的共享基类：票据鉴权、审计写入、用户响应映射、口令复杂度。
 *
 * 为什么拆出基类而不是把一个 1800 行的 AuthController 直接切成三个独立类：
 *   守卫（RequireXxxAsync）、审计写入（_auditWriter）、用户响应映射（ToUserResponse）
 *   这三件事被三个域**同时**依赖。若各自复制一份，权限判定就会有三份实现，
 *   日后改一处漏两处，恰好会破坏"职责分离"这条演示主线。
 *   放进基类后：**权限判定仍然只有一条出口**，而每个子类只暴露自己域的接口。
 *
 * 与 AuditController 的分工：本基类只服务 api/auth 下的三个控制器；
 * 审计数据接口有独立的权限模型（AuditRead），刻意不共享这份守卫。
 */
public abstract class AuthControllerBase : ControllerBase
{
    protected readonly MongoDbService _db;
    protected readonly AuditWriter _auditWriter;
    protected readonly SessionService _sessions;
    /// <summary>Users 集合的唯一原子写入口：字段级条件更新，取代整篇 ReplaceOne。</summary>
    protected readonly UserStateStore _userState;

    /// <summary>
    /// 一次性确认凭据的核销处。放在基类而不是三个子类各拿一份：
    /// 「敏感操作要再确认一次」这条规则必须只有一份实现 —— 六处若各写一遍，
    /// 迟早有一处忘了验"用途是否匹配"，而那一处正是可以从别处借票进来的缺口。
    /// </summary>
    protected readonly OtpConfirmStore _confirms;
    /// <summary>
    /// 沉睡判定阈值（天）。构造时从配置读一次并缓存 ——
    /// 判定会在每次返回用户列表时对每个账号跑一遍，不宜每次都去解析配置。
    /// </summary>
    protected readonly int _dormantThresholdDays;
    // 策略常量定义在 UserStateStore（原子写入口要用）；这里只是沿用旧名字。
    protected const int MaxFailedAttempts = UserStateStore.MaxFailedAttempts;
    protected static readonly TimeSpan LockoutDuration = UserStateStore.LockoutDuration;
    /// <summary>
    /// 失败计数的统计窗口：**只统计这么长时间之内**的失败。
    ///
    /// 与 <see cref="LockoutDuration"/> 取值相同、语义完全不同 ——
    /// 那个是"锁上之后关多久"，这个是"多久之内的失败才算数"。
    /// 刻意写成两个常量而不是复用一个：它们只是巧合同值，
    /// 将来完全可能分别调整（例如窗口放宽到 5 分钟而锁定时长不动）。
    /// </summary>
    protected static readonly TimeSpan FailureWindow = UserStateStore.FailureWindow;

    protected AuthControllerBase(MongoDbService db, AuditWriter auditWriter,
        SessionService sessions, IConfiguration configuration,
        OtpConfirmStore confirms, UserStateStore userState)
    {
        _db = db;
        _auditWriter = auditWriter;
        _sessions = sessions;
        _confirms = confirms;
        _userState = userState;
        _dormantThresholdDays = DormantAccountService.ReadThreshold(configuration);
    }

    // 密码复杂度校验：至少8位，包含大小写字母和数字
    protected static bool IsPasswordComplex(string password)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < 8)
            return false;
        if (!Regex.IsMatch(password, @"[A-Z]"))
            return false;
        if (!Regex.IsMatch(password, @"[a-z]"))
            return false;
        if (!Regex.IsMatch(password, @"[0-9]"))
            return false;
        return true;
    }

    protected static string Norm(string? username) => username?.Trim().ToLowerInvariant() ?? string.Empty;

    protected UserResponse ToUserResponse(User u) => new()
    {
        Id = u.Id,
        Username = u.Username,
        Status = u.Status.ToString(),
        Role = u.Role.ToString(),
        RoleLabel = UserRoles.Label(u.Role),
        // 邮箱一律脱敏后返回，管理员能看到"有没有绑、绑没绑好"，但拿不到完整地址
        Email = EmailUtil.Mask(u.Email),
        EmailVerified = u.EmailVerified,
        FailedLoginAttempts = u.FailedLoginAttempts,
        LockoutEnd = u.LockoutEnd,
        CreatedAt = u.CreatedAt,
        LastLoginAt = u.LastLoginAt,
        // 沉睡相关字段统一在这里派生，前端不再自己算"差多少天"，
        // 避免"后端按 90 天判、前端按 30 天显示"这类口径分歧。
        DormantDays = DormantAccountService.DaysSince(
            DormantAccountService.Baseline(u), TimeGuard.WallNow()),
        Dormant = DormantAccountService.IsDormant(u, TimeGuard.WallNow(), _dormantThresholdDays),
        Frozen = u.Status == UserStatus.Disabled,
        DormantProtected = UserRoles.IsDormantProtected(u.Role),
        // 由角色派生：只有能管用户的两种角色才为 true。
        // 审计管理员在此为 false —— 他看日志，但管不了任何账号。
        IsAdmin = UserRoles.CanManageUsers(u.Role)
    };

    /* ==================== 时钟护栏的调用侧 ==================== */

    /**
     * 锁定拒绝的统一出口。
     *
     * 为什么要把这段抽出来：三个入口（登录 / 改密 / 重置口令）的锁定拒绝必须**逐字一致**。
     * 一旦各写各的，剩余秒数就可能有的按墙钟算、有的按单调线算，
     * 界面会出现"显示还剩 0 秒却仍然拒绝"这种自相矛盾 —— 而那恰好是
     * 一个正在被拨动的时钟最典型的表现。
     * 统一出口后，"判定用哪条时间线"这件事只有 TimeGuard 一个地方说了算。
     */
    protected async Task<IActionResult> LockoutRejectionAsync(User user, LockoutVerdict verdict,
        string action, string statusBefore, object requestLog, string target,
        string messagePrefix, int httpStatus)
    {
        var resp = new ApiResponse
        {
            Success = false,
            Code = BusinessCode.AccountLocked,
            Message = $"{messagePrefix}{verdict.RemainingSeconds} 秒后再试",
            Data = new { LockoutEnd = user.LockoutEnd, RemainingSeconds = verdict.RemainingSeconds }
        };
        await _auditWriter.WriteAsync(user.Id, user.Username, action, statusBefore, requestLog, resp, statusBefore,
            target, AuditResult.Failed, AuditReason.AccountLocked);
        return StatusCode(httpStatus, resp);
    }

    /**
     * 发现时钟背离时留一条审计。
     *
     * 加固前，靠拨钟解开锁定是**完全静默**的：锁定到期走登录里的"自动恢复"分支，
     * 而那个分支不写任何日志。于是事后翻审计，看不出这个账号曾被"用改时间的方式"放进去过。
     * 有了这条记录，"有人动过时钟"本身成为可检索的事件。
     *
     * 两个刻意的取舍：
     *   1. 同一次锁定只记一条（靠 lockoutDriftLogged 收敛）。时钟被拨动后不会自己回来，
     *      否则之后每一次尝试都会被判为背离，把审计刷成一屏重复告警 ——
     *      真正的事件反而被淹掉。
     *   2. 只翻标志位用 UpdateOne，不整篇 ReplaceOne：本分支不改动用户文档的其它内容，
     *      没必要多写一遍。
     */
    protected async Task LogClockDriftIfAnyAsync(User user, LockoutVerdict verdict, string trigger, string target)
    {
        if (verdict.Drift == ClockDrift.None || user.LockoutDriftLogged) return;

        await LogClockAnomalyAsync(user, verdict.Drift, verdict.DriftSeconds, verdict.ReliableNow,
            trigger, target, verdict.RemainingSeconds);

        user.LockoutDriftLogged = true;
        await _db.Users.UpdateOneAsync(u => u.Id == user.Id,
            Builders<User>.Update.Set(u => u.LockoutDriftLogged, true));
    }

    /**
     * 时钟背离留痕的**底层出口**：锁定判定与失败计数窗口共用同一段写入。
     *
     * 为什么再抽一层：两个判定发现的背离，事后必须能在审计里以**同一种形状**出现 ——
     * 同样的字段名、同样的原因码、同样带 demoSkewSeconds。
     * 各写一份的后果是"改了一处的字段名、另一处还是旧的"，而审计字段一旦分裂，
     * 按字段检索就会漏掉一半 —— 这恰恰是审计这种设施最不能出的错。
     *
     * remainingSeconds 只有锁定判定能给（窗口判定没有"还剩多少秒解锁"这个概念），
     * 传 null 表示"这条不是锁定判定产生的"。
     */
    private async Task LogClockAnomalyAsync(User user, ClockDrift drift, long driftSeconds,
        DateTime uptimeImpliedNow, string trigger, string target, int? remainingSeconds)
    {
        var forward = drift == ClockDrift.Forward;
        await _auditWriter.WriteAsync(user.Id, user.Username, AuditAction.ClockAnomaly, user.Status.ToString(),
            new
            {
                Trigger = trigger,
                WallNow = TimeGuard.WallNow(),
                // 单调线推算出的"现在"：与墙钟的差就是被拨动的量
                UptimeImpliedNow = uptimeImpliedNow,
                DriftSeconds = driftSeconds,
                // 演示开关若开着，记录里留个痕，事后能区分"演示模拟"与"真实拨钟"
                DemoSkewSeconds = TimeGuard.DemoSkewActive ? TimeGuard.DemoSkewSeconds : 0
            },
            new { Code = BusinessCode.ClockAnomaly, Drift = drift.ToString(), RemainingSeconds = remainingSeconds },
            user.Status.ToString(), target, AuditResult.Failed,
            forward ? AuditReason.ClockRolledForward : AuditReason.ClockRolledBackward);
    }

    /* ==================== 失败计数窗口的调用侧 ==================== */

    /**
     * 记一次失败（窗口累计 + 可能锁定）并处理"未锁定阶段拨钟"的留痕。
     *
     * 落库由 <see cref="UserStateStore.RecordFailureAsync"/> 用 CAS 完成：
     * "读计数 → 加一 → 整篇写回"在并发下会丢更新（N 个并行请求各写回 1，
     * 3 次阈值永远达不到），这正是本方法不再改动内存对象、也不再整篇 Replace 的原因。
     *
     * 背离留痕只在**本次失败真的写进库**（Recorded）时写一条：抢输的一方会重读重算，
     * 不该在重试路径上重复记 CLOCK_ANOMALY。偏移检测本身仍先于锚点改写
     * （由 UserStateStore 保证与改造前同一顺序）。
     */
    protected async Task<RecordFailureResult> RecordFailureAsync(User user, string target)
    {
        // 两个时间读数只取一次：窗口锚点与锁定锚点必须同起点。
        var wallNow = TimeGuard.WallNow();
        var uptimeMs = TimeGuard.UptimeMs();
        var result = await _userState.RecordFailureAsync(user, wallNow, uptimeMs);

        if (result.Outcome == RecordFailureOutcome.Recorded
            && result.Drift != ClockDrift.None
            && result.Snapshot is not null)
        {
            await LogClockAnomalyAsync(result.Snapshot, result.Drift, result.DriftSeconds,
                result.UptimeImpliedNow, "FAILED_ATTEMPT_WINDOW", target, null);
        }
        return result;
    }

    /** 计次失败的统一结果：给用户看的锁定话术（未锁定为 null）+ 落库后的最新快照。 */
    protected sealed record CountedFailureOutcome(string? LockMessage, User Fresh, bool Counted);

    /**
     * 记一次**应当计次**的验证失败（人脸判错等），并处理由此可能触发的锁定。
     *
     * 返回值 LockMessage：未触发（且未处于）锁定为 null；否则为给用户看的锁定话术。
     * ⚠️ 只接受**已经判定为计次**的失败。计次与否由调用方按
     * <c>FaceCodes.IsCounted</c> / <c>FaceIdCodes.IsCounted</c> 决定，本方法不做二次判断 ——
     * 判断只应有一个出口，否则"到底谁说了算"迟早会变成两处不一致。
     */
    protected async Task<CountedFailureOutcome> ApplyCountedFailureAsync(User user)
    {
        var result = await RecordFailureAsync(user, user.Username);
        var fresh = result.Snapshot ?? user;

        if (result.Outcome == RecordFailureOutcome.Recorded)
        {
            if (!result.ThresholdReached)
                return new CountedFailureOutcome(null, fresh, true);

            return new CountedFailureOutcome(
                $"连续输错 {MaxFailedAttempts} 次，账号已锁定 {LockoutDuration.TotalMinutes} 分钟",
                fresh, true);
        }

        if (result.Outcome == RecordFailureOutcome.AlreadyLocked)
        {
            // 并发的另一次失败已经先把账号锁上：不再重复加锁，只回显现有锁定的剩余时间。
            var verdict = TimeGuard.Assess(fresh, TimeGuard.WallNow(), TimeGuard.UptimeMs());
            return new CountedFailureOutcome(
                $"账号已锁定，请 {Math.Max(1, verdict.RemainingSeconds)} 秒后再试", fresh, false);
        }

        // NotActive / Missing：账号在此期间被冻结、退回待审核或删除 —— 本次失败不落库，
        // 也不加锁（绝不能把管理员刚写入的状态改回去）。
        return new CountedFailureOutcome(null, fresh, false);
    }

    /* ==================== 会话票据鉴权 ==================== */

    /** 从 Authorization: Bearer <ticket> 中取出票据。 */
    protected string? ReadTicket()
    {
        var raw = Request.Headers.Authorization.ToString();
        if (string.IsNullOrWhiteSpace(raw)) return null;
        const string prefix = "Bearer ";
        return raw.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? raw[prefix.Length..].Trim()
            : null;
    }

    /**
     * 受保护接口的统一入口守卫，按所需访问级别分两个入口。
     *
     * 为什么拆成两个而不是一个带 bool 的：
     *   "是不是管理员"这种二元判断已经不足以描述本系统的权限边界 ——
     *   用户管理员能管用户但不能任免角色，审计管理员能看日志但管不了账号。
     *   每个接口显式声明自己要哪一级，声明错了在验收时会立刻暴露。
     *
     * 审计读取那一级（AuditRead）不在这里：审计数据接口有独立的权限模型，
     * 由 AuditController 自带的守卫处理，刻意不与本基类合并。
     *
     * 鉴权失败时**本身也要留下审计记录** —— 这是实验二「02 看不到」的关键证据：
     * 光有拒绝响应不够，必须证明系统把这次越权尝试也记下来了。
     */

    /* ==================== 敏感操作的二次确认闸门 ==================== */

    /**
     * 校验一张**一次性确认凭据**；不合格就当场给出拒绝响应（并写审计）。
     *
     * 调用约定：**只在请求里带了凭据时调用**。没带的情况（`null` / 空串）由调用方
     * 走旧的口令路径 —— 那是 P5 的兼容分支，不是"另一种确认方式"。
     * 这样分流的理由与登录的 `otpCode` 分流完全一致：
     *   回滚时不该让一个"带着新凭据"的请求掉进旧分支，拿 Base64 当口令去比对。
     *
     * ── 为什么失败一律 401 而不是 400 ────────────────────────────
     * 它与旧路径"口令不对"返回同一个状态码。客户端因此在两种模式下走同一段错误处理：
     * 提示"请重新确认身份"，然后（新路径）重新取链值 或（旧路径）重新输口令。
     * 若这里换成 400，前端就必须按状态码分叉，而那分叉在回滚后会立刻错位。
     *
     * ── 审计里为什么要记"哪一维不符" ──────────────────────────────
     * 对外的话术必须统一（逐维解释等于告诉攻击者手里这张票是从哪来的）；
     * 但对内必须分得开 —— 客户端把目标是 alice 的确认拿去操作 bob 这种 bug，
     * 除了这条记录之外没有任何痕迹。
     */
    protected async Task<IActionResult?> DenyUnlessConfirmedAsync(string? confirmToken, User actor,
        string purpose, string target, string action, object requestLog)
    {
        var status = _confirms.Consume(confirmToken, actor.Id, purpose, target);
        if (status == OtpConfirmStatus.Ok) return null;

        var statusBefore = actor.Status.ToString();
        var resp = new ApiResponse
        {
            Success = false,
            Code = BusinessCode.OtpConfirmRequired,
            // 三种情况（过期 / 已用 / 不符）刻意为同一句话：对客户端来说补救动作是同一个
            // `POST /api/auth/reconfirm`，没有需要区分的分支。
            Message = "该操作需要重新确认身份（确认已过期或已使用）"
        };

        await _auditWriter.WriteAsync(actor.Id, actor.Username, action, statusBefore, requestLog,
            // 响应袋里留具体维度：这是排查"确认用错地方"的唯一线索。
            new { ConfirmStatus = status.ToString(), Purpose = purpose, Target = target },
            statusBefore, target, AuditResult.Failed, AuditReason.OtpConfirmRequired);

        return Unauthorized(resp);
    }

    /// <summary>
    /// 需要"已登录"即可（账号自助：查询 / 录入 / 删除自己的人脸）。
    ///
    /// 为什么这些自助接口也要票据，而不是像改口令那样"报用户名 + 验旧口令"：
    ///   人脸自助操作的对象是**票据所代表的那个人**，而"我是谁"这件事
    ///   只能由票据回答。若改成从请求体里读用户名，就必须再额外证明
    ///   "你就是那个用户" —— 而人脸录入本来就没有旧口令可验（首次录入时还没有），
    ///   等于把这条通道的入口敞开。走票据则天然闭合。
    /// </summary>
    protected Task<(User? User, IActionResult? Deny)> RequireAuthenticatedAsync(string action, string target = "")
        => RequireAsync(AccessLevel.Authenticated, action, target);

    /// <summary>需要用户管理能力（Admin / UserAdmin）：审核、解锁、删除普通用户。</summary>
    protected Task<(User? Admin, IActionResult? Deny)> RequireUserAdminAsync(string action, string target = "")
        => RequireAsync(AccessLevel.UserAdmin, action, target);

    /// <summary>需要角色任免能力（仅 Admin）：创建账号、变更他人角色。</summary>
    protected Task<(User? Admin, IActionResult? Deny)> RequireAdminAsync(string action, string target = "")
        => RequireAsync(AccessLevel.Admin, action, target);

    protected async Task<(User? Operator, IActionResult? Deny)> RequireAsync(
        AccessLevel level, string action, string target)
    {
        var ticket = ReadTicket();
        var auth = await _sessions.ValidateAsync(ticket, level);

        if (!auth.Success)
        {
            var resp = new ApiResponse
            {
                Success = false,
                Code = auth.ReasonCode,
                Message = auth.Message
            };
            var statusBefore = auth.User?.Status.ToString() ?? "N/A";
            await _auditWriter.WriteAsync(
                auth.User?.Id ?? "anonymous",
                auth.User?.Username ?? "anonymous",
                action, statusBefore,
                // 保留被尝试访问的接口与原始查询串：越权尝试最常见的形态就是
                // "在 URL 里声明自己是管理员"（如 ?adminUsername=admin），
                // 留住原始请求形态，才能证明拦截的究竟是哪一类伪冒手法。
                // Role 一并记下，"管理员来够审计数据"这类越界才能被单独筛出来。
                new
                {
                    AttemptedTarget = target,
                    Reason = auth.ReasonCode,
                    Role = auth.User is null ? "anonymous" : auth.User.Role.ToString(),
                    Path = Request.Path.Value,
                    Query = Request.QueryString.Value
                },
                resp, statusBefore, target, AuditResult.Failed, auth.ReasonCode);
            return (null, StatusCode(auth.HttpStatus, resp));
        }

        return (auth.User, null);
    }
}
