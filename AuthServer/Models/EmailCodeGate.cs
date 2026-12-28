using MongoDB.Bson.Serialization.Attributes;

namespace AuthServer.Models;

/// <summary>
/// 验证码"发码冷却"的原子占位记录（并发修复 M2）。
///
/// 旧实现用"读最新验证码 → 判断 60 秒间隔 → 删旧 → 插新"四步来保证冷却；
/// 并发请求可以同时通过检查，各自真正发出邮件并插入多条验证码记录。
///
/// 这里把冷却变成一个带唯一主键 <see cref="Id"/> 的占位文档：
///   · 领取 = 条件更新（已过期）或首次插入；两个并发请求只有一个能成功；
///   · 抢输者读到占位后按 BlockUntil 回 RESEND_TOO_SOON；
///   · 验证码被核销 / 发送失败时按 RecordId 精确释放，只清自己那一份；
///   · BlockUntil 上建 TTL 索引，过期占位由 MongoDB 自动清理。
/// </summary>
public class EmailCodeGate
{
    /// <summary>冷却占位键：规范化后的 username + 单元分隔符 + purpose。</summary>
    [BsonId]
    public string Id { get; set; } = string.Empty;

    /// <summary>冷却解除时刻（UTC）。在此之前同一 (username, purpose) 不能再次发码。</summary>
    [BsonElement("blockUntil")]
    public DateTime BlockUntil { get; set; }

    /// <summary>本次占位对应的验证码记录 Id：释放/核销时只删属于这条记录的占位。</summary>
    [BsonElement("recordId")]
    public string RecordId { get; set; } = string.Empty;
}
