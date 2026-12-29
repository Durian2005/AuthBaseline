namespace AuthServer.Models;

/// <summary>
/// 两种 ApiResponse 的共同只读视图：让调用方（如批量处置汇总单条结果）
/// 可以直接按接口取 Success / Code / Message，不必写泛型 switch 或反射 ——
/// 新增一种 ApiResponse&lt;T&gt; 时也不可能漏分支导致"成功被报成失败"。
/// 刻意不含 Data：Data 的静态类型正是 ApiResponse&lt;T&gt; 存在的理由。
/// </summary>
public interface IApiResponse
{
    bool Success { get; }
    string Code { get; }
    string Message { get; }
}

public class ApiResponse<T> : IApiResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public string Code { get; set; } = string.Empty;
    public T? Data { get; set; }

    /// <summary>
    /// 抹掉泛型参数、只留"成功 / 码 / 话术"的视图。
    ///
    /// 给"只关心做没做成"的调用方用（批量处置汇总每条结果时就是这种）。
    /// 刻意**不做继承**：两个类并存是为了让 Data 的静态类型在编译期就分开，
    /// 改成继承会让既有接口的响应契约跟着变 —— 而那是不该为了少写三行而付的代价。
    /// </summary>
    public ApiResponse ToBase() => new()
    {
        Success = Success,
        Message = Message,
        Code = Code,
        Data = Data
    };
}

public class ApiResponse : IApiResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public string Code { get; set; } = string.Empty;
    public object? Data { get; set; }
}
