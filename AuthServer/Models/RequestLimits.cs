namespace AuthServer.Models;

/// <summary>
/// 请求字段长度上限（M7）。
///
/// 所有上限都显著高于正常使用（用户名 64、邮箱 254 为 RFC 常规上限，
/// 链值 Base64 实际 44 字符），只用来挡住"超大字段放大内存 / 审计体积"的请求。
/// 口径同时供 DTO 的 <c>[StringLength]</c> 与 <c>OtpVerifier.TryDecode</c> 使用，
/// 避免两处各写一个数字。
/// </summary>
public static class RequestLimits
{
    public const int Username = 64;
    public const int Password = 256;
    public const int Email = 254;
    public const int EmailCode = 32;
    public const int OtpCode = 128;   // Base64 链值实际 44 字符，128 为宽容上限
    public const int Token = 128;     // 挑战 / 确认凭据实际 32–43 字符
    public const int Purpose = 32;
    public const int Role = 32;
    public const int Reason = 500;
    public const int ChainSeed = 64;  // 链种子实际 32 字符
    public const int ChainHead = 128; // 链头 Base64 实际 44 字符
}
