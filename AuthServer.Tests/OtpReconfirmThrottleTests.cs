using AuthServer.Services.Otp;
using Xunit;

namespace AuthServer.Tests;

/// <summary>
/// <see cref="OtpReconfirmThrottle"/> 的纯逻辑回归。
///
/// 这个类是"再认证失败不计入登录失败计数"与"再认证不能无节流"这两条要求
/// 同时成立的地方。所以用例分成两组：
///   A 组 · 它**确实**会封（否则就是一条在线口令爆破通道）；
///   B 组 · 它**只**封这条路（封禁不影响别的、也不会因为零散失败累积误封）。
///
/// 时间一律注入假时钟，不 sleep —— 一个要等 5 分钟的用例等于没有用例。
/// </summary>
public class OtpReconfirmThrottleTests
{
    /// <summary>A 组：连续 5 次失败才封，第 4 次仍放行（留出"客户端算错一次"的余量）。</summary>
    [Fact(DisplayName = "连续失败 5 次才封：第 4 次仍放行")]
    public void FiveFailures_Blocks()
    {
        long now = 0;
        var t = new OtpReconfirmThrottle(() => now);

        for (var i = 0; i < OtpReconfirmThrottle.MaxFailures - 1; i++)
        {
            t.OnFailure("u1");
            Assert.False(t.Check("u1").Blocked, $"第 {i + 1} 次失败时不该封");
        }

        t.OnFailure("u1");
        var (blocked, retryAfter) = t.Check("u1");

        Assert.True(blocked);
        Assert.Equal((int)OtpReconfirmThrottle.Cooldown.TotalSeconds, retryAfter);
    }

    /// <summary>A 组：封禁期内剩余秒数随时间递减 —— 客户端据此显示"还需等 N 秒"。</summary>
    [Fact(DisplayName = "封禁剩余秒数随时间递减")]
    public void BlockedRemaining_CountsDown()
    {
        long now = 0;
        var t = new OtpReconfirmThrottle(() => now);

        for (var i = 0; i < OtpReconfirmThrottle.MaxFailures; i++) t.OnFailure("u1");

        now += 60_000;   // 过了 1 分钟
        var (blocked, retryAfter) = t.Check("u1");

        Assert.True(blocked);
        Assert.Equal(240, retryAfter);
    }

    /// <summary>A 组：封禁到期自动解除，无需任何清理动作。</summary>
    [Fact(DisplayName = "封禁到期自动解除")]
    public void Block_Expires()
    {
        long now = 0;
        var t = new OtpReconfirmThrottle(() => now);

        for (var i = 0; i < OtpReconfirmThrottle.MaxFailures; i++) t.OnFailure("u1");
        Assert.True(t.Check("u1").Blocked);

        now += (long)OtpReconfirmThrottle.Cooldown.TotalMilliseconds + 1;
        Assert.False(t.Check("u1").Blocked);
    }

    /// <summary>B 组：成功一次即清零 —— 已证明过自己的人不该继续背旧账。</summary>
    [Fact(DisplayName = "成功清零：4 次失败 + 成功 + 4 次失败仍不封")]
    public void Success_ResetsCounter()
    {
        long now = 0;
        var t = new OtpReconfirmThrottle(() => now);

        for (var i = 0; i < OtpReconfirmThrottle.MaxFailures - 1; i++) t.OnFailure("u1");
        t.OnSuccess("u1");
        for (var i = 0; i < OtpReconfirmThrottle.MaxFailures - 1; i++) t.OnFailure("u1");

        Assert.False(t.Check("u1").Blocked);
    }

    /// <summary>B 组：窗口过期后重新计数，零散的失败不会攒成一次误封。</summary>
    [Fact(DisplayName = "窗口过期：零散失败不累积成封禁")]
    public void Window_Expiry_ResetsCounter()
    {
        long now = 0;
        var t = new OtpReconfirmThrottle(() => now);

        for (var i = 0; i < OtpReconfirmThrottle.MaxFailures - 1; i++) t.OnFailure("u1");

        now += (long)OtpReconfirmThrottle.Window.TotalMilliseconds + 1;
        for (var i = 0; i < OtpReconfirmThrottle.MaxFailures - 1; i++) t.OnFailure("u1");

        Assert.False(t.Check("u1").Blocked);
    }

    /// <summary>B 组：封的是人，不是系统 —— 一个人被封不影响另一个人。</summary>
    [Fact(DisplayName = "按账号隔离：A 被封不影响 B")]
    public void Block_IsPerUser()
    {
        long now = 0;
        var t = new OtpReconfirmThrottle(() => now);

        for (var i = 0; i < OtpReconfirmThrottle.MaxFailures; i++) t.OnFailure("u1");

        Assert.True(t.Check("u1").Blocked);
        Assert.False(t.Check("u2").Blocked);
    }

    /// <summary>从没失败过的账号永远是放行的（不能因为"没有记录"就当"被封"）。</summary>
    [Fact(DisplayName = "未知账号：默认放行")]
    public void UnknownUser_IsNotBlocked()
    {
        var t = new OtpReconfirmThrottle(() => 0);
        Assert.False(t.Check("never-seen").Blocked);
        Assert.Equal(0, t.TrackedUsers);
    }

    /// <summary>过期条目回收：窗口已过且不在封禁期的记录会被清理，不无限驻留内存。</summary>
    [Fact(DisplayName = "过期清理：窗口与封禁都过期的零散记录被回收")]
    public void ExpiredEntries_ArePruned()
    {
        long now = 0;
        var t = new OtpReconfirmThrottle(() => now);

        for (var i = 0; i < 50; i++) t.OnFailure($"u{i}");
        Assert.Equal(50, t.TrackedUsers);

        now += (long)OtpReconfirmThrottle.Window.TotalMilliseconds + 1;
        Assert.Equal(0, t.TrackedUsers);

        // 回收后重新失败应从 1 重新计数，不能背着旧账
        for (var i = 0; i < OtpReconfirmThrottle.MaxFailures - 1; i++) t.OnFailure("u0");
        Assert.False(t.Check("u0").Blocked);
    }

    /// <summary>清理不误伤：仍在封禁期或窗口内的记录即使触发清理也必须保留。</summary>
    [Fact(DisplayName = "清理不误伤：封禁中与窗口内的账号不会被回收")]
    public void ActiveAndBlockedEntries_SurvivePrune()
    {
        long now = 0;
        var t = new OtpReconfirmThrottle(() => now);

        // u0 只失败 2 次（窗口内）；u1 被封禁（窗口起点较新，且封禁 5 分钟）
        t.OnFailure("u0");
        t.OnFailure("u0");
        for (var i = 0; i < OtpReconfirmThrottle.MaxFailures; i++) t.OnFailure("u1");

        // 前进 4 分钟：两者都还在窗口内 / 封禁中
        now += 4 * 60_000L;
        Assert.Equal(2, t.TrackedUsers);
        Assert.True(t.Check("u1").Blocked);

        // 再前进 1 分 1 秒（共 5 分 1 秒）：u0 窗口过期被回收；u1 封禁恰刚过期且窗口也过期，同样被回收
        now += 61_000L;
        Assert.False(t.Check("u1").Blocked);
        Assert.Equal(0, t.TrackedUsers);
    }

    /// <summary>参数自检：窗口与封禁时长都必须为正，否则节流形同虚设。</summary>
    [Fact(DisplayName = "参数：窗口与封禁时长为正")]
    public void Constants_AreSane()
    {
        Assert.True(OtpReconfirmThrottle.MaxFailures >= 3);
        Assert.True(OtpReconfirmThrottle.Window > TimeSpan.Zero);
        Assert.True(OtpReconfirmThrottle.Cooldown > TimeSpan.Zero);
    }
}
