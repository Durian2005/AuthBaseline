using System.Net;
using AuthServer.Models;

namespace AuthServer.Services;

/**
 * 审计写入的统一出口。
 *
 * 为什么要有这一层：
 *   审计记录里有两项"由来源决定、调用方不该关心"的字段 —— 来源 IP 与 User-Agent。
 *   改造前 AuthController 与 AuditController **各写了一份**取值逻辑（结构相同、
 *   散在两处），一旦某天要改成读 X-Real-IP 就得改两处，漏一处就会出现
 *   "两个入口记下来的来源不一致"。
 *
 *   把取值与建条目收在这里之后，控制器只负责说明"发生了什么"，
 *   "从哪来"由本类自动补齐。
 *
 * 与 AuditService 的分工：
 *   AuditService 决定**怎么写**（哈希链、分片、并发串行化）；
 *   AuditWriter  决定**写什么**（补齐来源字段、给出统一的调用形状）。
 *
 * 同理，本类不吞异常：审计是旁路，但"旁路不阻断业务"这条保证由 AuditService
 * 内部实现（它自己不抛），本类不做额外兜底，以免掩盖真正的配置错误。
 */
public sealed class AuditWriter
{
    private readonly AuditService _audit;
    private readonly IHttpContextAccessor _http;

    /// <summary>
    /// 可信代理地址白名单（配置 <c>Audit:TrustedProxies</c>）。
    ///
    /// 默认**为空**：本项目的部署形态是桌面端 sidecar 直连回环，没有代理，
    /// 任何请求都能顺手加一个 <c>X-Forwarded-For</c>。旧实现无条件采信它的首段，
    /// 于是调用方只要伪造这个头，写进审计（并入哈希链）的来源 IP 就全是假的，
    /// 取证效力被直接抹掉。只有直连方本身是白名单里的代理时才读转发头。
    /// </summary>
    private readonly IPAddress[] _trustedProxies;

    public AuditWriter(AuditService audit, IHttpContextAccessor http, IConfiguration configuration)
    {
        _audit = audit;
        _http = http;

        var configured = configuration.GetSection("Audit:TrustedProxies").Get<string[]>()
                         ?? Array.Empty<string>();
        var parsed = new List<IPAddress>();
        foreach (var raw in configured)
        {
            if (IPAddress.TryParse((raw ?? string.Empty).Trim(), out var ip))
                parsed.Add(Normalize(ip));
            else if (!string.IsNullOrWhiteSpace(raw))
                Console.WriteLine($"[Audit] 忽略无法解析的可信代理地址: {raw}");
        }
        _trustedProxies = parsed.ToArray();
    }

    /** 取调用方 IP。仅当直连方是配置的可信代理时才采信 X-Forwarded-For 的首段。 */
    public string ClientIp()
    {
        var ctx = _http.HttpContext;
        if (ctx is null) return "unknown";

        var remote = ctx.Connection.RemoteIpAddress;
        if (remote is null) return "unknown";

        if (_trustedProxies.Length == 0 || !IsTrustedProxy(remote))
            return remote.ToString();

        var forwarded = ctx.Request.Headers["X-Forwarded-For"].ToString();
        if (string.IsNullOrWhiteSpace(forwarded))
            return remote.ToString();

        // 只接受能解析成 IP 的首段：转发头是自由文本，不能让它原样进审计（进而进哈希链）。
        var first = forwarded.Split(',')[0].Trim();
        return IPAddress.TryParse(first, out var forwardedIp)
            ? forwardedIp.ToString()
            : remote.ToString();
    }

    private bool IsTrustedProxy(IPAddress remote)
    {
        var normalized = Normalize(remote);
        foreach (var allowed in _trustedProxies)
        {
            if (allowed.Equals(normalized)) return true;
        }
        return false;
    }

    /** IPv4-mapped IPv6（::ffff:127.0.0.1）与 IPv4 视为同一地址。 */
    private static IPAddress Normalize(IPAddress address)
        => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private string UserAgent()
        => _http.HttpContext?.Request.Headers.UserAgent.ToString() ?? string.Empty;

    /** 写入一条审计记录。未显式给出 SourceIp / SourceUserAgent 时自动补齐。 */
    public Task WriteAsync(AuditEntry entry)
    {
        if (string.IsNullOrEmpty(entry.SourceIp)) entry.SourceIp = ClientIp();
        if (string.IsNullOrEmpty(entry.SourceUserAgent)) entry.SourceUserAgent = UserAgent();
        return _audit.WriteAsync(entry);
    }

    /**
     * 便捷重载：参数与原 AuthController.WriteAuditLogAsync 完全一致，
     * 使既有调用点可以原样迁移（来源信息由本类补齐，调用方不传）。
     */
    public Task WriteAsync(string operatorId, string operatorName, string action,
        string statusBefore, object request, object response, string statusAfter,
        string target = "", string result = AuditResult.Success, string reasonCode = "",
        string actorType = "")
    {
        return WriteAsync(new AuditEntry
        {
            OperatorId = operatorId,
            OperatorName = operatorName,
            Action = action,
            StatusBefore = statusBefore,
            Request = request,
            Response = response,
            StatusAfter = statusAfter,
            Target = target,
            Result = result,
            ReasonCode = reasonCode,
            ActorType = actorType
        });
    }
}
