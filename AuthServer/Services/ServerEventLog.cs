using System.Text;

namespace AuthServer.Services;

/// <summary>
/// 本地事件落盘（观测兜底）：审计写入失败、未处理异常。
///
/// 为什么单独做一层：桌面端 sidecar 的 stdout 被重定向到管道/文件，没人会一直盯着；
/// 审计是旁路，写入失败若只 <c>Console.WriteLine</c>，就等于**静默丢审计**且事后无迹可查。
///
/// 目录：<c>%LOCALAPPDATA%\AuthBaselineData\logs</c>（可用环境变量
/// <c>AUTHBASELINE_LOG_DIR</c> 覆盖，供测试隔离，不碰真实用户目录）。
///
/// 写失败必须吞掉：观测设施自身绝不能拖垮业务主流程。
/// </summary>
public static class ServerEventLog
{
    private const string DataDirName = "AuthBaselineData";
    private const long MaxBytes = 5 * 1024 * 1024;
    private static readonly object Gate = new();

    /// <summary>日志目录（每次调用时解析，便于环境变量在进程启动前注入后生效）。</summary>
    public static string Directory
    {
        get
        {
            var overrideDir = Environment.GetEnvironmentVariable("AUTHBASELINE_LOG_DIR");
            if (!string.IsNullOrWhiteSpace(overrideDir)) return overrideDir.Trim();

            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(local, DataDirName, "logs");
        }
    }

    /// <summary>追加一行事件；文件超过 5 MiB 时轮转一份 <c>.1</c> 备份。</summary>
    public static void Append(string fileName, string message)
    {
        try
        {
            var dir = Directory;
            System.IO.Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, fileName);
            var line = $"[{DateTime.UtcNow:O}] {message}{Environment.NewLine}";

            lock (Gate)
            {
                RotateIfOversized(path);
                File.AppendAllText(path, line, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
        }
        catch
        {
            // 兜底日志自身失败（磁盘满 / 无权限）不能影响主流程
        }
    }

    private static void RotateIfOversized(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (info.Exists && info.Length >= MaxBytes)
            {
                var backup = path + ".1";
                if (File.Exists(backup)) File.Delete(backup);
                File.Move(path, backup);
            }
        }
        catch
        {
            // 轮转失败就当没发生：继续往原文件追加，不阻断
        }
    }
}
