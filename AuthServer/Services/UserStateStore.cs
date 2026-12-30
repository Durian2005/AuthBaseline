using AuthServer.Models;
using MongoDB.Driver;

namespace AuthServer.Services;

/// <summary>
/// 一次失败计次的落库结局。
/// </summary>
public enum RecordFailureOutcome
{
    /// <summary>本次失败已计入（可能同时触发锁定）。</summary>
    Recorded,

    /// <summary>账号当前已是锁定态 —— 并发的另一次失败或管理员先写入的锁定。</summary>
    AlreadyLocked,

    /// <summary>账号当前不是 Enabled（被并发冻结 / 退回待审核）。</summary>
    NotActive,

    /// <summary>账号文档已不存在（被并发注销）。</summary>
    Missing
}

/// <summary>
/// 失败计次的结果快照。<see cref="Snapshot"/> 仅 <see cref="RecordFailureOutcome.Missing"/> 时为 null。
/// <see cref="Drift"/> 等三个字段只在 <see cref="RecordFailureOutcome.Recorded"/> 时非默认值，
/// 供调用方写 CLOCK_ANOMALY 审计（抢输重试的路径不会重复记）。
/// </summary>
public sealed record RecordFailureResult(
    RecordFailureOutcome Outcome,
    User? Snapshot,
    bool ThresholdReached,
    ClockDrift Drift,
    long DriftSeconds,
    DateTime UptimeImpliedNow);

/// <summary>
/// `Users` 集合**状态/标记字段的唯一写入口**：所有状态迁移都走字段级更新（CAS 或条件单字段写），
/// 不再有整篇 <c>ReplaceOneAsync</c>。控制器（含基类）一律通过本类改状态；
/// 仅注册/建号的建档（Insert）与注销/建号回滚的删档（Delete）由对应控制器负责，不在本类范围内。
///
/// ── 为什么必须这样（并发审计 H1）────────────────────────────
/// 整篇替换的前提是"读出来的快照仍是最新"，但登录失败计数、自动解锁、
/// 管理员冻结 / 解锁 / 改角色 / 审核、登录完成落库都可能并发发生。两个典型后果：
///   ① 并行提交 N 次错误口令，各自基于同一旧计数写回，3 次阈值被绕过；
///   ② 登录请求手里的旧快照，把管理员刚写入的 Disabled / 新角色整篇盖回旧值。
///
/// 做法与 <see cref="Otp.OtpChainStore"/> 相同：更新条件钉住"读到的那个状态"
/// （状态 + 失败计数 + 窗口锚点等），更新体只 $set 自己负责的字段；
/// 条件不命中就重读重算。不存在"后写覆盖先写"，代价只是高并发下多读几次库。
/// </summary>
public sealed class UserStateStore
{
    /// <summary>连续失败多少次触发锁定（与历史值一致）。</summary>
    public const int MaxFailedAttempts = 3;

    /// <summary>锁定持续多久。</summary>
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(3);

    /// <summary>
    /// 失败计数的统计窗口：**只统计这么长时间之内**的失败。
    /// 与 <see cref="LockoutDuration"/> 取值相同、语义完全不同（锁上之后关多久 vs 多久内的失败才算数），
    /// 刻意分开成两个常量：将来完全可能分别调整。
    /// </summary>
    public static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(3);

    /// <summary>单次 CAS 写最多重试几轮；超过即认为存在异常争用，宁可报错也不静默丢更新。</summary>
    private const int MaxCasRetries = 64;

    private readonly IMongoCollection<User> _users;

    public UserStateStore(IMongoCollection<User> users)
    {
        _users = users;
    }

    /// <summary>按 Id 重读最新文档（CAS 未命中后的重读入口）。</summary>
    public async Task<User?> ReloadAsync(string userId) =>
        await _users.Find(u => u.Id == userId).FirstOrDefaultAsync();

    /* ==================== 失败计数 + 锁定 ==================== */

    /// <summary>
    /// 记一次失败（按窗口累计，达到阈值即锁定）。返回落库后的最新快照。
    ///
    /// 每一步的语义与改造前保持一致：
    ///   · 窗口已过期 ⇒ 计数归零、锚点换成本次（本次成为新窗口第 1 次）；
    ///   · 窗口未过期 ⇒ 计数 +1、锚点保持不动（否则"3 分钟 3 次"会被无限续期）；
    ///   · 达到阈值 ⇒ 同一写里置 Locked 并钉下墙钟 + 单调线两个锁定锚点、
    ///     <c>LockoutDriftLogged</c> 归零（新一轮锁定要能重新留痕）。
    ///
    /// 并发语义：条件里钉住 Status + FailedLoginAttempts + 两个窗口锚点。
    /// N 个并行错误请求各自重试重算，最终计数严格等于实际落库的失败次数，
    /// 第 3 个提交者触发锁定，其余读到 Locked 后走 <see cref="RecordFailureOutcome.AlreadyLocked"/>
    /// （不重复加锁，也不会把已锁状态改回去）。
    /// </summary>
    public async Task<RecordFailureResult> RecordFailureAsync(User initial, DateTime wallNow, long uptimeMs)
    {
        var current = initial;

        for (var retry = 0; retry < MaxCasRetries; retry++)
        {
            if (current.Status == UserStatus.Locked)
                return new RecordFailureResult(RecordFailureOutcome.AlreadyLocked, current, false,
                    ClockDrift.None, 0, wallNow);

            if (current.Status != UserStatus.Enabled)
                return new RecordFailureResult(RecordFailureOutcome.NotActive, current, false,
                    ClockDrift.None, 0, wallNow);

            // 背离检测必须排在改写锚点之前（与改造前同一顺序）：搬完锚点再算，
            // 读到的是"锚点与现在一致"，拨钟反而查不出来。
            var hasWindow = current.FailedLoginAttempts > 0;
            var drift = ClockDrift.None;
            long driftSeconds = 0;
            var impliedNow = wallNow;
            if (hasWindow)
            {
                var d = TimeGuard.WindowDrift(
                    current.FailedWindowWallAt, current.FailedWindowUptimeAt, wallNow, uptimeMs);
                if (d.Drift != ClockDrift.None)
                {
                    drift = d.Drift;
                    driftSeconds = d.DriftSeconds;
                    impliedNow = d.UptimeImpliedNow;
                }
            }

            var expired = hasWindow && TimeGuard.WindowExpired(
                current.FailedWindowWallAt, current.FailedWindowUptimeAt, wallNow, uptimeMs, FailureWindow);
            var priorAttempts = expired ? 0 : current.FailedLoginAttempts;
            var nextAttempts = priorAttempts + 1;
            var windowWall = priorAttempts == 0 ? wallNow : current.FailedWindowWallAt!.Value;
            var windowUptime = priorAttempts == 0 ? uptimeMs : current.FailedWindowUptimeAt!.Value;
            var willLock = nextAttempts >= MaxFailedAttempts;

            var filter = Builders<User>.Filter.Eq(u => u.Id, current.Id)
                         & Builders<User>.Filter.Eq(u => u.Status, current.Status)
                         & Builders<User>.Filter.Eq(u => u.FailedLoginAttempts, current.FailedLoginAttempts)
                         & Builders<User>.Filter.Eq(u => u.FailedWindowWallAt, current.FailedWindowWallAt)
                         & Builders<User>.Filter.Eq(u => u.FailedWindowUptimeAt, current.FailedWindowUptimeAt);

            var update = Builders<User>.Update
                .Set(u => u.FailedLoginAttempts, nextAttempts)
                .Set(u => u.FailedWindowWallAt, windowWall)
                .Set(u => u.FailedWindowUptimeAt, windowUptime);

            if (willLock)
            {
                // 锁定时同时记下**两个**时间锚点：墙钟 + 系统运行时长。
                // 只记墙钟的话，"现在到了没有"又得读那个能被拨动的时钟（见 TimeGuard）。
                update = update
                    .Set(u => u.Status, UserStatus.Locked)
                    .Set(u => u.LockoutEnd, wallNow.Add(LockoutDuration))
                    .Set(u => u.LockoutWallAt, wallNow)
                    .Set(u => u.LockoutUptimeAt, uptimeMs)
                    .Set(u => u.LockoutDriftLogged, false);
            }

            var updated = await _users.FindOneAndUpdateAsync(
                filter, update,
                new FindOneAndUpdateOptions<User> { ReturnDocument = ReturnDocument.After });

            if (updated is not null)
                return new RecordFailureResult(RecordFailureOutcome.Recorded, updated, willLock,
                    drift, driftSeconds, impliedNow);

            // 条件未命中：有人并发改了状态/计数/锚点（或管理员处置了账号）——重读重算。
            var reloaded = await ReloadAsync(current.Id);
            if (reloaded is null)
                return new RecordFailureResult(RecordFailureOutcome.Missing, null, false,
                    ClockDrift.None, 0, wallNow);
            current = reloaded;
        }

        throw new InvalidOperationException(
            $"账号「{initial.Username}」的失败计数在 {MaxCasRetries} 轮 CAS 内未能写入（并发冲突过强）");
    }

    /* ==================== 登录成功落库 ==================== */

    /// <summary>
    /// 登录完成：更新 lastLoginAt 并清空失败计数与锁定/窗口锚点。
    ///
    /// **条件 Status == Enabled**：若在本次登录收尾前账号已被冻结 / 锁定 / 删除，
    /// 条件不命中返回 null —— 调用方不得再发票据。
    /// 只 $set 本方法负责的字段：与登录并发的角色变更、冻结不会被旧快照覆盖。
    /// </summary>
    public async Task<User?> CompleteLoginAsync(string userId, DateTime loginAt)
    {
        var filter = Builders<User>.Filter.Eq(u => u.Id, userId)
                     & Builders<User>.Filter.Eq(u => u.Status, UserStatus.Enabled);

        var update = Builders<User>.Update
            .Set(u => u.LastLoginAt, loginAt)
            .Set(u => u.FailedLoginAttempts, 0)
            .Set(u => u.LockoutEnd, (DateTime?)null)
            .Set(u => u.LockoutWallAt, (DateTime?)null)
            .Set(u => u.LockoutUptimeAt, (long?)null)
            .Set(u => u.LockoutDriftLogged, false)
            .Set(u => u.FailedWindowWallAt, (DateTime?)null)
            .Set(u => u.FailedWindowUptimeAt, (long?)null);

        return await _users.FindOneAndUpdateAsync(
            filter, update,
            new FindOneAndUpdateOptions<User> { ReturnDocument = ReturnDocument.After });
    }

    /* ==================== 自动解锁（锁定到期） ==================== */

    /// <summary>
    /// 把"锁定已到期"的账号原子恢复为 Enabled，并清空失败计数与两套锚点。
    ///
    /// 条件钉住 Status == Locked 以及快照里的 LockoutEnd / 两个锁定锚点 / 失败计数：
    /// 若快照已被并发改动（例如管理员已解锁、账号被冻结、又发生了一次新锁定），
    /// 返回 null，调用方必须重读后重新判定，绝不拿旧快照改写账号。
    /// </summary>
    public async Task<User?> TryAutoUnlockAsync(User snapshot)
    {
        if (snapshot.Status != UserStatus.Locked || !snapshot.LockoutEnd.HasValue)
            return null;

        var filter = Builders<User>.Filter.Eq(u => u.Id, snapshot.Id)
                     & Builders<User>.Filter.Eq(u => u.Status, UserStatus.Locked)
                     & Builders<User>.Filter.Eq(u => u.LockoutEnd, snapshot.LockoutEnd)
                     & Builders<User>.Filter.Eq(u => u.LockoutWallAt, snapshot.LockoutWallAt)
                     & Builders<User>.Filter.Eq(u => u.LockoutUptimeAt, snapshot.LockoutUptimeAt)
                     & Builders<User>.Filter.Eq(u => u.FailedLoginAttempts, snapshot.FailedLoginAttempts);

        var update = Builders<User>.Update
            .Set(u => u.Status, UserStatus.Enabled)
            .Set(u => u.FailedLoginAttempts, 0)
            .Set(u => u.LockoutEnd, (DateTime?)null)
            .Set(u => u.LockoutWallAt, (DateTime?)null)
            .Set(u => u.LockoutUptimeAt, (long?)null)
            .Set(u => u.LockoutDriftLogged, false)
            .Set(u => u.FailedWindowWallAt, (DateTime?)null)
            .Set(u => u.FailedWindowUptimeAt, (long?)null);

        return await _users.FindOneAndUpdateAsync(
            filter, update,
            new FindOneAndUpdateOptions<User> { ReturnDocument = ReturnDocument.After });
    }

    /* ==================== 管理员处置 ==================== */

    /// <summary>审核通过：仅当库里仍为 Pending 时置 Enabled。返回 null 表示状态已被并发改动。</summary>
    public async Task<User?> ApproveAsync(User snapshot)
    {
        var updated = await _users.FindOneAndUpdateAsync(
            Builders<User>.Filter.Eq(u => u.Id, snapshot.Id)
            & Builders<User>.Filter.Eq(u => u.Status, UserStatus.Pending),
            Builders<User>.Update.Set(u => u.Status, UserStatus.Enabled),
            new FindOneAndUpdateOptions<User> { ReturnDocument = ReturnDocument.After });
        return updated;
    }

    /// <summary>
    /// 解除锁定：仅当库里仍是同一把锁（Status == Locked 且 LockoutEnd 与快照一致）时
    /// 置 Enabled 并清空失败计数/锚点。返回 null 表示锁已被并发改动（新锁 / 已被解开）。
    /// </summary>
    public async Task<User?> UnlockLockedAsync(User snapshot)
    {
        if (snapshot.Status != UserStatus.Locked) return null;

        var filter = Builders<User>.Filter.Eq(u => u.Id, snapshot.Id)
                     & Builders<User>.Filter.Eq(u => u.Status, UserStatus.Locked)
                     & Builders<User>.Filter.Eq(u => u.LockoutEnd, snapshot.LockoutEnd);

        return await _users.FindOneAndUpdateAsync(
            filter, ResetAttemptsUpdate().Set(u => u.Status, UserStatus.Enabled),
            new FindOneAndUpdateOptions<User> { ReturnDocument = ReturnDocument.After });
    }

    /// <summary>
    /// 口令重置成功后的解锁（调用方只关心"若还锁着就解开"，不持有锁定快照）：
    /// 仅当库里 Status == Locked 时置 Enabled 并清空失败计数/锚点。
    /// </summary>
    public async Task<UpdateResult> UnlockIfLockedAsync(string userId)
    {
        return await _users.UpdateOneAsync(
            Builders<User>.Filter.Eq(u => u.Id, userId)
            & Builders<User>.Filter.Eq(u => u.Status, UserStatus.Locked),
            ResetAttemptsUpdate().Set(u => u.Status, UserStatus.Enabled));
    }

    /// <summary>
    /// 解除冻结：仅当库里仍为 Disabled 时置 Enabled、清空冻结时间与失败计数/锚点。
    /// 返回 null 表示状态已被并发改动。
    /// </summary>
    public async Task<User?> UnlockDisabledAsync(User snapshot)
    {
        if (snapshot.Status != UserStatus.Disabled) return null;

        return await _users.FindOneAndUpdateAsync(
            Builders<User>.Filter.Eq(u => u.Id, snapshot.Id)
            & Builders<User>.Filter.Eq(u => u.Status, UserStatus.Disabled),
            ResetAttemptsUpdate()
                .Set(u => u.Status, UserStatus.Enabled)
                .Set(u => u.DormantFrozenAt, (DateTime?)null),
            new FindOneAndUpdateOptions<User> { ReturnDocument = ReturnDocument.After });
    }

    /// <summary>
    /// 冻结：仅当库里仍为 Enabled 时置 Disabled 并记下冻结时间。
    /// 返回 null 表示状态已被并发改动（如刚被锁定/已被冻结）。
    /// </summary>
    public async Task<User?> FreezeAsync(User snapshot, DateTime frozenAt)
    {
        if (snapshot.Status != UserStatus.Enabled) return null;

        return await _users.FindOneAndUpdateAsync(
            Builders<User>.Filter.Eq(u => u.Id, snapshot.Id)
            & Builders<User>.Filter.Eq(u => u.Status, UserStatus.Enabled),
            Builders<User>.Update
                .Set(u => u.Status, UserStatus.Disabled)
                .Set(u => u.DormantFrozenAt, frozenAt),
            new FindOneAndUpdateOptions<User> { ReturnDocument = ReturnDocument.After });
    }

    /// <summary>
    /// 变更角色：仅当库里 Role 仍等于快照里的角色时写入。
    /// 返回 null 表示角色已被并发改过（调用方应重读后重新做权限/同角色判定）。
    /// </summary>
    public async Task<User?> SetRoleAsync(User snapshot, UserRole newRole)
    {
        return await _users.FindOneAndUpdateAsync(
            Builders<User>.Filter.Eq(u => u.Id, snapshot.Id)
            & Builders<User>.Filter.Eq(u => u.Role, snapshot.Role),
            Builders<User>.Update.Set(u => u.Role, newRole),
            new FindOneAndUpdateOptions<User> { ReturnDocument = ReturnDocument.After });
    }

    /// <summary>
    /// 只清空失败计数与两套锚点（不动 Status）—— 口令重置成功后使用：
    /// 即使账号刚被并发冻结，也只清计数、不把 Disabled 改回 Enabled。
    /// </summary>
    public async Task<UpdateResult> ClearFailedAttemptsAsync(string userId)
    {
        return await _users.UpdateOneAsync(
            Builders<User>.Filter.Eq(u => u.Id, userId),
            ResetAttemptsUpdate());
    }

    /// <summary>
    /// 时钟背离已留痕：只把 <c>LockoutDriftLogged</c> 单字段幂等置 true。
    /// 供锁定拒绝与改密/重置闸门共用，控制器不再直写 Users.UpdateOneAsync。
    /// </summary>
    public async Task MarkLockoutDriftLoggedAsync(string userId)
    {
        await _users.UpdateOneAsync(
            Builders<User>.Filter.Eq(u => u.Id, userId)
            & Builders<User>.Filter.Ne(u => u.LockoutDriftLogged, true),
            Builders<User>.Update.Set(u => u.LockoutDriftLogged, true));
    }

    /// <summary>
    /// 链重建成功后单字段 Unset 旧 <c>passwordHash</c>。
    /// 调用方须先把内存副本 <c>PasswordHash</c> 置 null；本方法抛出的写异常由调用方旁路处理
    /// （链已重建成功，残留旧哈希不推翻本次结果）。
    /// </summary>
    public async Task ClearLegacyPasswordHashAsync(string userId)
    {
        await _users.UpdateOneAsync(
            Builders<User>.Filter.Eq(u => u.Id, userId),
            Builders<User>.Update.Unset(u => u.PasswordHash));
    }

    /// <summary>清空失败计数 / 锁定 / 窗口锚点的公共字段集（$set，不触碰其它字段）。</summary>
    private static UpdateDefinition<User> ResetAttemptsUpdate() =>
        Builders<User>.Update
            .Set(u => u.FailedLoginAttempts, 0)
            .Set(u => u.LockoutEnd, (DateTime?)null)
            .Set(u => u.LockoutWallAt, (DateTime?)null)
            .Set(u => u.LockoutUptimeAt, (long?)null)
            .Set(u => u.LockoutDriftLogged, false)
            .Set(u => u.FailedWindowWallAt, (DateTime?)null)
            .Set(u => u.FailedWindowUptimeAt, (long?)null);
}
