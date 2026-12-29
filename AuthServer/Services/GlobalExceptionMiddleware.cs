using AuthServer.Models;

namespace AuthServer.Services;

/// <summary>
/// 全局异常兜底中间件（M6）。
///
/// 旧行为：未处理异常（如 Mongo 连接失败、字段类型错配）直接冒到 Kestrel，
/// 返回 **500 且响应体为空** —— 前端只看到"HTTP 500"、拿不到任何可读信息，
/// 排障时只能猜（项目记忆里"新库 + 旧二进制字段错配 ⇒ 全站 500 且 body 空"
/// 就是这种形态）。同时服务进程没有任何持久记录，事后无法回溯。
///
/// 现在：捕获 → 分配 <c>traceId</c> → 落盘 <c>server-errors.log</c> + 框架日志 →
/// 回统一 <see cref="ApiResponse"/> 信封（<c>INTERNAL_ERROR</c>）+ <c>X-Trace-Id</c> 头。
/// 前端 <c>api/client.js</c> 按 <c>payload.message</c> 直接提示，不再退化成裸 500。
/// </summary>
public sealed class GlobalExceptionMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<GlobalExceptionMiddleware> _logger;

    public GlobalExceptionMiddleware(RequestDelegate next, ILogger<GlobalExceptionMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await _next(context);
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            // 客户端主动断开（关窗口 / 取消）不是服务端故障：不记 500，也不刷错误日志。
        }
        catch (BadHttpRequestException ex)
        {
            // 请求侧问题（典型：超过 Kestrel MaxRequestBodySize ⇒ 413）不是服务端故障，
            // 必须保留原状态码；若被下面统一兜成 500，前端会把"请求体过大"误报成"服务器挂了"。
            if (context.Response.HasStarted) throw;
            var tooLarge = ex.StatusCode == StatusCodes.Status413PayloadTooLarge;
            context.Response.StatusCode = ex.StatusCode;
            context.Response.ContentType = "application/json; charset=utf-8";
            await context.Response.WriteAsJsonAsync(new ApiResponse
            {
                Success = false,
                Code = tooLarge ? BusinessCode.PayloadTooLarge : BusinessCode.InvalidField,
                Message = tooLarge ? "请求体超过大小上限" : "请求格式不合法"
            });
        }
        catch (Exception ex)
        {
            var traceId = Guid.NewGuid().ToString("N")[..12];
            _logger.LogError(ex, "未处理异常 [{TraceId}] {Method} {Path}",
                traceId, context.Request.Method, context.Request.Path);
            ServerEventLog.Append("server-errors.log",
                $"[{traceId}] {context.Request.Method} {context.Request.Path} {ex.GetType().Name}: {ex.Message}{Environment.NewLine}{ex.StackTrace}");

            if (context.Response.HasStarted)
            {
                // 响应已发出（例如流式响应中途失败）时改不了状态码，只能交给上层断开连接。
                throw;
            }

            // 刻意不调 Response.Clear()：前面 UseCors 已写好的 CORS 响应头要保留，
            // 否则跨源桌面端拿到的 500 会被浏览器因缺少 ACAO 拦成网络错误，看不到提示。
            context.Response.StatusCode = StatusCodes.Status500InternalServerError;
            context.Response.ContentType = "application/json; charset=utf-8";
            context.Response.Headers["X-Trace-Id"] = traceId;
            await context.Response.WriteAsJsonAsync(new ApiResponse
            {
                Success = false,
                Code = BusinessCode.InternalError,
                Message = "服务器内部错误，请稍后重试",
                Data = new { traceId }
            });
        }
    }
}
