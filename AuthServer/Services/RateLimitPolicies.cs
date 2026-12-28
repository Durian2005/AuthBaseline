using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

namespace AuthServer.Services;

/// <summary>
/// 匿名端点的基础限流策略（代码审查 H2）。
///
/// 背景：后端只监听 127.0.0.1，并不等于只有本机能调用 —— 同一台机器上浏览器打开的
/// 任意网页都可以向回环地址发请求。CORS 收紧后浏览器读不到跨源响应、JSON 请求也会被
/// 预检拦下；限流是第二道防线：即使有人绕过浏览器（本机脚本 / 被放行的壳页面）
/// 或将来 CORS 配置出错，也无法在短时间内无限刷这些不需要票据的入口。
///
/// 分区键 = 直连 IP。桌面端 sidecar 场景下所有请求都来自回环地址，
/// 等价于"全局限流"；这样取值必须显著高于正常界面操作（一次登录约 1–3 次挑战），
/// 同时足以挡住脚本级洪泛。各端点的窗口统一 1 分钟（固定窗口，实现简单、可预期）。
///
/// ⚠️ 调整限额时注意现有回归探针会在单次运行中突发几十次登录/挑战
///    （例如 user_state_concurrency_probe 的 24/32 并发风暴），不要把额度压到它们以下。
/// </summary>
public static class RateLimitPolicies
{
    public const string Challenge = "anon-challenge";
    public const string Login = "anon-login";
    public const string LoginFace = "anon-login-face";
    public const string FacePreview = "anon-face-preview";
    public const string Register = "anon-register";
    public const string EmailCode = "anon-email-code";
    public const string ResetPassword = "anon-reset-password";
    public const string ChangePassword = "anon-change-password";
    public const string FaceIdLogin = "anon-faceid-login";

    /// <summary>把全部匿名端点策略注册进限流器。限额含义见各调用处注释。</summary>
    public static void AddAll(RateLimiterOptions options)
    {
        // 签发挑战：无审计、纯内存操作，主要防刷与采样；正常登录一次 1 次，确认弹窗再 1 次。
        AddPerIpFixedWindow(options, Challenge, permitLimit: 600);
        // 链值登录：3 次错就锁定，这里防的是"换着用户名撞库"（并发探针单次运行约 100+ 次）。
        AddPerIpFixedWindow(options, Login, permitLimit: 300);
        // 人脸第二因子验证：每次会驱动摄像头采集，比纯 JSON 的登录更贵。
        AddPerIpFixedWindow(options, LoginFace, permitLimit: 300);
        // 人脸预览帧：界面取景框持续拉帧（一次登录可能几百帧），限额只防无限刷。
        AddPerIpFixedWindow(options, FacePreview, permitLimit: 2400);
        // 自助注册：只有填完验证码才会走到，正常使用极低频。
        AddPerIpFixedWindow(options, Register, permitLimit: 20);
        // 发送邮箱验证码：按任意用户名都能触发真实发信（账号不存在也返回 200），
        // 是匿名端点里最该收紧的一个；单账号已有 60s 冷却，这里挡"换用户名批量发"。
        AddPerIpFixedWindow(options, EmailCode, permitLimit: 30);
        // 重置口令：依赖邮箱验证码，与发码同量级。
        AddPerIpFixedWindow(options, ResetPassword, permitLimit: 30);
        // 改密：正常一次即成功，失败多次还会被挑战一次性语义拦截。
        AddPerIpFixedWindow(options, ChangePassword, permitLimit: 60);
        // 纯人脸登录：每次触发采集 + 双模型推理，60 次/分钟足够本人重试。
        AddPerIpFixedWindow(options, FaceIdLogin, permitLimit: 60);
    }

    /// <summary>按直连 IP 分区的固定窗口限流器（窗口 1 分钟，不排队，超限立即 429）。</summary>
    private static void AddPerIpFixedWindow(RateLimiterOptions options, string policyName, int permitLimit)
    {
        options.AddPolicy(policyName, httpContext =>
        {
            var remote = httpContext.Connection.RemoteIpAddress;
            if (remote is not null && remote.IsIPv4MappedToIPv6) remote = remote.MapToIPv4();
            var key = remote?.ToString() ?? "unknown";

            return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = permitLimit,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true
            });
        });
    }
}
