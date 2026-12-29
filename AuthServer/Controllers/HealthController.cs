using AuthServer.Models;
using AuthServer.Services;
using Microsoft.AspNetCore.Mvc;

namespace AuthServer.Controllers;

/// <summary>
/// 健康检查与可观测指标（M6）。
///
/// 刻意匿名 + 不写审计：它会被监控/探测周期调用，写审计只会把日志刷满；
/// 内容只有计数与时间，不暴露异常文本（异常消息可能带连接串、内部路径等细节）。
/// 审计写入失败时返回 200 + <c>status=degraded</c>，而不是 503 ——
/// 它是"观测面"不是负载均衡探针；主业务链路本来就不因审计失败而阻断。
/// </summary>
[ApiController]
[Route("api/health")]
public class HealthController : ControllerBase
{
    private readonly AuditService _audit;

    public HealthController(AuditService audit)
    {
        _audit = audit;
    }

    [HttpGet]
    public IActionResult Get()
    {
        var health = _audit.GetWriteHealth();
        var degraded = health.FailureCount > 0;
        return Ok(new ApiResponse
        {
            Success = true,
            Code = BusinessCode.Ok,
            Message = degraded ? "服务运行中，但审计写入存在失败" : "服务运行中",
            Data = new
            {
                status = degraded ? "degraded" : "ok",
                auditWriteFailures = health.FailureCount,
                lastAuditFailureAt = health.LastFailureAt?.ToUniversalTime().ToString("o")
            }
        });
    }
}
