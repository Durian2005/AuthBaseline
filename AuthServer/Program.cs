using System.Text.RegularExpressions;
using System.Threading.RateLimiting;
using AuthServer.Models;
using AuthServer.Services;
using AuthServer.Services.Face;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

// 本程序集只跑 Windows：它是 Tauri 壳的桌面端 sidecar，发布目标固定为 win-x64，
// 且用到的系统能力本身就是 Windows 专有的（现在的 DPAPI，以及后续要做的证书存储）。
// 在这里声明一次平台，好过在每个调用点各写一遍 [SupportedOSPlatform]
// —— 后者还会沿调用链向外传播，把噪音扩散到无关文件里。
[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

namespace AuthServer;

public class Program
{
    public static int Main(string[] args)
    {
        // ── 子命令必须在这里处理，早于 CreateBuilder ──
        // WebApplication.CreateBuilder(args) 会消费命令行参数（它要从里面认领 --urls 等开关），
        // 我们自己的开关若留到那之后再判断，会被当成"未知参数"，行为难以预料。
        if (PepperCli.IsPepperCommand(args))
            return PepperCli.Run(args);

        // 存量账号迁移（P8）：同样必须在 CreateBuilder 之前截住 ——
        // 它只连库、不启 Web 主机，也不该被 Web 主机的参数解析吞掉自己的开关。
        if (AuthServer.Services.Otp.OtpRechainCli.IsCommand(args))
            return AuthServer.Services.Otp.OtpRechainCli.Run(args);

        // 人脸录制 / 回放：与 pepper 同理，必须在 CreateBuilder 之前截住。
        // 这两条命令只跑引擎、不启 Web 主机，也不需要 pepper / 数据库 / 证书 ——
        // 它们的存在是为了把"真实摄像头上的动作判定"变成可反复回放的回归样本。
        if (FaceFixtureCli.IsFixtureCommand(args))
            return FaceFixtureCli.Run(args);
        // FaceId 嵌入导出：与 pepper/fixture 同理，必须在 CreateBuilder 之前截住。
        // 只跑引擎、不启 Web 主机，用于 P0 Stage 0 的 C#/Python 嵌入对照实验。
        if (AuthServer.Services.FaceId.FaceIdEmbedCli.IsCommand(args))
            return AuthServer.Services.FaceId.FaceIdEmbedCli.Run(args);
        // 活体分数导出：同样只跑引擎，用于 P1b 的"预处理等价"对照。
        if (AuthServer.Services.FaceId.FaceIdPadCli.IsCommand(args))
            return AuthServer.Services.FaceId.FaceIdPadCli.Run(args);
        // 纯采集（不提示动作）：P1b 活体标定要录"活人 / 举照片 / 举手机"三类画面。
        if (AuthServer.Services.FaceId.FaceIdCaptureCli.IsCommand(args))
            return AuthServer.Services.FaceId.FaceIdCaptureCli.Run(args);

        var builder = WebApplication.CreateBuilder(args);

        // 请求体硬上限（M7）：所有合法请求都是小 JSON（最大是批量处置的 200 个用户名），
        // 1 MiB 足够；不设时 Kestrel 默认 30 MB，超大请求体会被整段读入内存。
        builder.Services.Configure<Microsoft.AspNetCore.Server.Kestrel.Core.KestrelServerOptions>(options =>
        {
            options.Limits.MaxRequestBodySize = 1024 * 1024;
        });

        // 本地覆盖配置：appsettings.Local.json 已在 .gitignore 中，
        // 适合放 SMTP 授权码这类"只属于本机、绝不能进版本库"的敏感项。
        builder.Configuration.AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: true);

        // ── pepper：必须早于任何触库操作 ──
        // 放在这个位置不是随手排的，有两重语义：
        //   1) 时机：MongoDbService 虽为懒构造，但它一被构造就会执行 SeedAdmin
        //      （写入种子管理员的**口令哈希**），而写哈希需要 pepper。若 pepper 尚未就绪，
        //      种子账号就会以另一种格式落库，后续行为变得难以推测。
        //   2) 失败即终止：pepper 读不到时**拒绝启动**，而不是退化成"没有 pepper 也能验"。
        //      静默降级等于把这一整套机制变成摆设（详见 PepperProvider 的注释）。
        PepperProvider pepper;
        try
        {
            pepper = new PepperProvider(builder.Configuration);
            Console.WriteLine($"[Pepper] 已就绪 · 指纹 {pepper.Fingerprint} · 来源 {pepper.Source}");
        }
        catch (PepperUnavailableException ex)
        {
            // 桌面端的 Console 输出留不下来（stdout/stderr 被转发给无控制台的 GUI），
            // 所以额外写一份可读文件，把"白窗口"变成"可排障"。
            Console.Error.WriteLine($"[Pepper] 启动被拒绝：{ex.Message}");
            PepperProvider.WriteErrorLog(ex.ToString());
            return 1;
        }

        // ── 传输层证书：必须在 builder.Build() 之前挂到 Kestrel 上 ──
        // 与 pepper 同为"启动闸门"：证书不可用时按 RequireHttps 决定是拒绝启动还是显式退回 HTTP。
        //
        // ⚠️ Provision 可能是**阻塞**的：首次把 CA 写进 CurrentUser\Root 时 Windows 会弹一次
        //    「安全警告」，未确认就无限期等待（阶段 0 实测阻塞 12.2 秒，最长观察到 23 分钟）。
        //    这是设计已知代价，产品路径改由 NSIS 安装期写 LocalMachine\Root 规避。
        var transport = new TransportOptions();
        builder.Configuration.GetSection("Transport").Bind(transport);
        transport.ApplyEnvironmentOverrides();

        CertificateManager? certManager = null;

        if (transport.RequireHttps)
        {
            try
            {
                certManager = CertificateManager.Provision(transport.TrustStore);
                foreach (var note in certManager.Notes) Console.WriteLine($"[Cert] {note}");

                var leaf = certManager.LeafCertificate;
                builder.WebHost.ConfigureKestrel(o =>
                    o.ConfigureHttpsDefaults(h => h.ServerCertificate = leaf));

                Console.WriteLine(
                    $"[Transport] HTTPS 已启用 · {leaf.Subject} · 到期 {leaf.NotAfter:yyyy-MM-dd} " +
                    $"· 信任存储 {transport.TrustStore}");
                CertificateManager.ClearErrorLog();
            }
            catch (CertificateUnavailableException ex)
            {
                // 桌面端 Console 输出留不下来，所以必须额外写一份可读文件（同 pepper 的做法）
                Console.Error.WriteLine($"[Transport] 启动被拒绝：{ex.Message}");
                CertificateManager.WriteErrorLog(ex.ToString());
                return 1;
            }
        }
        else
        {
            // 对照实验模式：显式退回明文 HTTP。
            //
            // 这里**不去加载证书**：RequireHttps=false 的语义就是"本次跑明文"，
            // 若此时仍然挂上证书、实际走 HTTPS，这个开关就名不副实了
            // （状态栏会说"明文"而链路其实是加密的，比不加密更糟 —— 它会让验收结论失真）。
            //
            // 把 lib.rs 传进来的 `--urls https://127.0.0.1:PORT` 就地换成 http（端口不变），
            // 这样"一键退回 HTTP"真的只需要改一个配置，不必连 Rust 侧一起改。
            var urls = builder.Configuration["urls"];
            if (!string.IsNullOrWhiteSpace(urls))
            {
                var downgraded = urls.Split(';', StringSplitOptions.RemoveEmptyEntries)
                    .Select(u => Regex.Replace(u, "^https://", "http://", RegexOptions.IgnoreCase))
                    .ToArray();
                builder.WebHost.UseUrls(downgraded);
                Console.WriteLine($"[Transport] 监听地址已降级为 {string.Join(" ", downgraded)}");
            }
            Console.WriteLine("[Transport] ⚠️ RequireHttps=false ⇒ 本次链路**无加密**，状态栏会红色常驻提示");
        }

        // Add services to the container.
        builder.Services.AddControllers();
        builder.Services.AddEndpointsApiExplorer();
        builder.Services.AddSwaggerGen();

        // AuditWriter 需要读当前请求的来源 IP / User-Agent，因此要有 HttpContext 访问器。
        builder.Services.AddHttpContextAccessor();

        // 注册 pepper（单例）：MongoDbService 与各控制器基类都依赖它。
        builder.Services.AddSingleton(pepper);

        // 传输层状态：**降级运行时也必须注册** —— 否则 /api/auth/transport 在明文模式下会 500，
        // 那样"状态栏能显示明文"这件事本身就坏了，比不显示更麻烦。
        builder.Services.AddSingleton(transport);
        if (certManager is not null) builder.Services.AddSingleton(certManager);
        builder.Services.AddSingleton(new TransportInfo(
            HttpsEnabled: certManager is not null,
            RequireHttps: transport.RequireHttps,
            Subject: certManager?.LeafCertificate.Subject,
            NotAfter: certManager is null ? null : certManager.LeafCertificate.NotAfter,
            Thumbprint: certManager?.LeafCertificate.Thumbprint,
            TrustStore: certManager?.TrustStoreName));

        // 注册 MongoDB 服务
        builder.Services.AddSingleton<MongoDbService>();

        // Users 集合的唯一原子写入口（字段级条件更新）：失败计数、锁定、解锁、
        // 冻结、改角色、登录完成都走它，控制器不再对 Users 做整篇 ReplaceOne。
        builder.Services.AddSingleton(sp =>
            new UserStateStore(sp.GetRequiredService<MongoDbService>().Users));

        // ---- 邮箱验证码 ----
        // 授权码等敏感项支持环境变量覆盖，避免落在安装目录的配置文件里被覆盖安装冲掉。
        var emailOptions = new EmailOptions();
        builder.Configuration.GetSection("Email").Bind(emailOptions);
        emailOptions.ApplyEnvironmentOverrides();
        builder.Services.AddSingleton(emailOptions);

        // 配置不全时自动降级为控制台发件器，保证注册/找回密码链路在离线环境依然可用
        IEmailSender emailSender = emailOptions.IsSmtpReady
            ? new SmtpEmailSender(emailOptions)
            : new ConsoleEmailSender();
        builder.Services.AddSingleton(emailSender);
        builder.Services.AddSingleton<VerificationService>();

        // ---- 实验二：审计服务与会话票据 ----
        // AuditService 由它统一串行化哈希链写入；SessionService 负责票据签发与校验。
        builder.Services.AddSingleton<AuditService>();
        builder.Services.AddSingleton<SessionService>();

        // 审计写入的统一出口：自动补齐来源 IP / User-Agent，控制器只描述"发生了什么"。
        builder.Services.AddSingleton<AuditWriter>();

        // ---- 人脸（可选第二因子） ----
        // 与 pepper / 证书不同，人脸**缺什么都不拒绝启动**：它是可选因子，
        // 而"这台机器没摄像头"不该把整个认证系统拖下线。代价由调用方承担 ——
        // 引擎不可用时必须显式降级并留痕（AuditReason.FaceEngineUnavailable），不许静默跳过。
        var faceOptions = new AuthServer.Services.Face.FaceOptions();
        builder.Configuration.GetSection(AuthServer.Services.Face.FaceOptions.SectionName).Bind(faceOptions);
        faceOptions.ApplyEnvironmentOverrides();
        builder.Services.AddSingleton(faceOptions);

        // 人脸"识别画面"：帧槽 + 挑战门禁 + 空闲释放摄像头。
        // 它与引擎是**双向**关系（引擎在采集期推帧 / 帧槽平时读帧并负责关摄像头），
        // 直接互相注入会让构造函数成环，所以分两步接线：先建帧槽 → 交给引擎 → 再回绑引擎。
        var facePreview = new AuthServer.Services.Face.FacePreviewService();
        builder.Services.AddSingleton(facePreview);

        AuthServer.Services.Face.IFaceEngine faceEngine = faceOptions.UseStubEngine
            ? new AuthServer.Services.Face.StubFaceEngine(faceOptions, facePreview)
            : new AuthServer.Services.Face.CvFaceEngine(faceOptions, facePreview);
        builder.Services.AddSingleton(faceEngine);
        facePreview.Bind(faceEngine);

        builder.Services.AddSingleton<AuthServer.Services.Face.FaceTemplateCrypto>();
        builder.Services.AddSingleton<AuthServer.Services.Face.FaceTemplateStore>();
        builder.Services.AddSingleton<AuthServer.Services.Face.FaceChallengeStore>();

        // 登录第二因子的决策层：控制器只负责"记什么、锁不锁、发不发票"，
        // "要不要人脸、这轮算不算失败"全部收在这一处（见 FaceLoginService 注释）。
        builder.Services.AddSingleton<AuthServer.Services.Face.FaceLoginService>();

        // ---- 纯人脸登录（FaceId，独立模块，无活体） ----
        // 与人脸 2FA 是两套完全独立的引擎/配置/端点：这里不共用任何实例，
        // 两个模块各自加载自己的检测器与识别器（可以共用同一个 YuNet 模型文件，
        // 那只是数据不是代码）。删除其中任何一个模块都不影响另一个。
        var faceIdOptions = new AuthServer.Services.FaceId.FaceIdOptions();
        builder.Configuration.GetSection(AuthServer.Services.FaceId.FaceIdOptions.SectionName).Bind(faceIdOptions);
        faceIdOptions.ApplyEnvironmentOverrides();
        builder.Services.AddSingleton(faceIdOptions);

        AuthServer.Services.FaceId.IFaceIdEngine faceIdEngine = faceIdOptions.UseStubEngine
            ? new AuthServer.Services.FaceId.StubFaceIdEngine(faceIdOptions)
            : new AuthServer.Services.FaceId.CvFaceIdEngine(faceIdOptions);
        builder.Services.AddSingleton(faceIdEngine);

        // 活体判定（PAD）：与引擎同"真假"口径 —— 假引擎配假活体，真引擎配真模型。
        // 单独注册而不是塞进引擎，是因为它的失败（模型缺失）必须能被控制器单独报出来，
        // 而不是和"摄像头打不开"混成同一个原因。
        AuthServer.Services.FaceId.IFaceIdLiveness faceIdLiveness = faceIdOptions.UseStubEngine
            ? new AuthServer.Services.FaceId.StubFaceIdLiveness(faceIdOptions)
            : new AuthServer.Services.FaceId.CvFaceIdLiveness(faceIdOptions);
        builder.Services.AddSingleton(faceIdLiveness);

        // 模板存储：加密密钥、模型身份、存取、录入编排。
        // 模型身份在这里算一次（权重文件的 sha256 前缀）—— 模板与它绑定，
        // 换模型后旧模板会**被判为作废**而不是被拿去算一个无意义的余弦（见 FaceIdModelIdentity）。
        var faceIdModel = new AuthServer.Services.FaceId.FaceIdModelIdentity(faceIdOptions);
        builder.Services.AddSingleton(faceIdModel);
        builder.Services.AddSingleton<AuthServer.Services.FaceId.FaceIdTemplateCrypto>();
        builder.Services.AddSingleton<AuthServer.Services.FaceId.FaceIdTemplateStore>();
        builder.Services.AddSingleton<AuthServer.Services.FaceId.FaceIdEnrollService>();
        builder.Services.AddSingleton<AuthServer.Services.FaceId.FaceIdLoginService>();

        // 账号注销时的统一清理入口：FaceId 把自己登记进去，用户管理域只遍历接口，
        // 不认识"人脸模板"这种细节（见 IUserDataPurger 的注释）。
        // 用工厂复用上面那个单例 —— 注册成两个独立实例会让"密钥是否可用"这类状态出现两份。
        builder.Services.AddSingleton<AuthServer.Services.IUserDataPurger>(sp =>
            sp.GetRequiredService<AuthServer.Services.FaceId.FaceIdTemplateStore>());

        // ---- 一次性口令（OTP，哈希链）----
        // P1 只注册**存储层**：还没有任何端点读它，所以这一步不改变任何现有行为
        // （登录仍旧走口令，见 AuthController）。P2 才把 challenge 与登录接上来。
        //
        // 配置全部有默认值，缺配置按"可用"启动；但参数非法（如链长 1）会在这一行当场抛出 ——
        // 那种链建出来就是死的，让它启动成功反而是更大的坑（见 OtpOptions.Validate）。
        var otpOptions = new AuthServer.Services.Otp.OtpOptions();
        builder.Configuration.GetSection(AuthServer.Services.Otp.OtpOptions.SectionName).Bind(otpOptions);
        otpOptions.ApplyEnvironmentOverrides();
        otpOptions.Validate();
        builder.Services.AddSingleton(otpOptions);

        // Store 拿的是集合句柄而不是整个 MongoDbService：链推进最怕"别处的整篇覆盖"（§5.2），
        // 能力上就不该让它够得着 Users 与审计分片。
        builder.Services.AddSingleton<AuthServer.Services.Otp.OtpChainStore>(sp =>
            new AuthServer.Services.Otp.OtpChainStore(
                sp.GetRequiredService<MongoDbService>().OtpChains,
                sp.GetRequiredService<AuthServer.Services.Otp.OtpOptions>()));

        // 挑战签名密钥：DPAPI 保管的本机配对密钥（`%LOCALAPPDATA%\AuthBaselineData\otp-challenge.key`）。
        // 客户端（Rust 侧）读同一份文件验签 —— 没有它，客户端无法区分
        // "服务端签发的 k" 与 "中间人改小后的 k"，也就挡不住小数攻击。
        builder.Services.AddSingleton<AuthServer.Services.Otp.OtpChallengeKey>();

        // 一次性挑战：纯内存（ConcurrentDictionary），不落库 ——
        // 它只活几十秒，落库反而要面对"过期清理"这个额外问题，且没有任何取证价值
        // （谁申请过挑战不等于谁在登录）。
        builder.Services.AddSingleton<AuthServer.Services.Otp.OtpChallengeStore>();

        // 一次性确认凭据：与挑战同一种取舍（内存、TTL、一次即弃），理由见 OtpConfirmStore 类注释。
        builder.Services.AddSingleton<AuthServer.Services.Otp.OtpConfirmStore>();

        // 再认证失败的独立节流。**刻意不是**登录失败计数器的一部分：
        // 用登录计数器会让"拿着一张票据连点三次"变成一次锁号攻击（见该类注释）。
        builder.Services.AddSingleton<AuthServer.Services.Otp.OtpReconfirmThrottle>();

        // 注销清理：与 FaceId 同一机制 —— 账号域只遍历 IUserDataPurger，不认识"哈希链"这种细节。
        // 用工厂复用上面那个单例，避免出现第二个持有集合句柄的实例。
        builder.Services.AddSingleton<AuthServer.Services.IUserDataPurger>(sp =>
            sp.GetRequiredService<AuthServer.Services.Otp.OtpChainStore>());

        // 模型校验失败（如 DTO 字段超长）统一回 ApiResponse 信封，而不是默认的 ProblemDetails：
        // 前端只认识 { success, code, message } 这一套，混入第二种形状会让提示退化成 HTTP 400。
        builder.Services.Configure<ApiBehaviorOptions>(options =>
        {
            options.InvalidModelStateResponseFactory = _ => new BadRequestObjectResult(new ApiResponse
            {
                Success = false,
                Code = BusinessCode.InvalidField,
                Message = "请求字段超出长度上限或格式不合法"
            });
        });

        // ── CORS：只放行已知前端来源（H2）──
        // 旧策略 AllowAnyOrigin() 等于对回环 API 全开放：任意网页都能跨源调用本机接口
        // 并读取响应（匿名端点尤为敏感：触发摄像头采集拿相似度、按任意用户名发邮件、
        // 刷挑战）。后端只绑 127.0.0.1 不代表安全 —— 恶意页面同样跑在这台机器上。
        //
        // 默认来源：
        //   · 桌面壳（Tauri v2）：Windows 是 http(s)://tauri.localhost，macOS/Linux 是 tauri://localhost；
        //   · 开发态 Vite（Tauri dev 或浏览器直连后端）：http://localhost:5173 / 127.0.0.1:5173。
        //   由浏览器直连后端托管页面（同源）时不走 CORS，无需列入。
        // 需要新增来源时改 Cors:AllowedOrigins（appsettings 数组），不要退回 AllowAnyOrigin。
        string[] defaultCorsOrigins =
        {
            "http://tauri.localhost",
            "https://tauri.localhost",
            "tauri://localhost",
            "http://localhost:5173",
            "http://127.0.0.1:5173"
        };
        var configuredOrigins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>();
        var allowedOrigins = (configuredOrigins is { Length: > 0 } ? configuredOrigins : defaultCorsOrigins)
            .Where(o => !string.IsNullOrWhiteSpace(o))
            .Select(o => o.Trim().TrimEnd('/'))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        Console.WriteLine($"[Cors] 允许来源（{allowedOrigins.Length}）：{string.Join(", ", allowedOrigins)}");

        builder.Services.AddCors(options =>
        {
            options.AddPolicy("AllowFrontend", policy =>
            {
                // SetIsOriginAllowed 而非 WithOrigins：精确比较，且兼容 tauri:// 这类自定义 scheme。
                policy.SetIsOriginAllowed(origin =>
                          allowedOrigins.Contains(origin.TrimEnd('/'), StringComparer.OrdinalIgnoreCase))
                      .AllowAnyHeader()
                      .AllowAnyMethod()
                      // 桌面端（tauri://）与后端是**跨源**的，而人脸预览帧的状态
                      // 只能随响应头一起回来（响应体是 JPEG）。不显式放行的话，
                      // 浏览器会把这两个头挡在 JS 之外，界面上的检测徽记永远是空的。
                      .WithExposedHeaders("X-Face-State", "X-Face-Score");
            });
        });

        // ── 匿名端点基础限流（H2 第二道防线）──
        builder.Services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = async (context, token) =>
            {
                var http = context.HttpContext;
                http.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                    http.Response.Headers.RetryAfter = Math.Max(1, (int)Math.Ceiling(retryAfter.TotalSeconds)).ToString();
                await http.Response.WriteAsJsonAsync(new ApiResponse
                {
                    Success = false,
                    Code = BusinessCode.RateLimited,
                    Message = "请求过于频繁，请稍后再试"
                }, token);
            };
            RateLimitPolicies.AddAll(options);
        });

        var app = builder.Build();

        // 启动时明确告知当前发件通道，避免"以为在发真邮件、其实只打了日志"
        if (!emailOptions.Enabled)
        {
            Console.WriteLine("[Email] 邮件功能已关闭（Email:Enabled=false），注册将回退为无需邮箱。");
        }
        else if (emailSender.DeliversRealMail)
        {
            Console.WriteLine($"[Email] 发件通道：{emailSender.Name}");
        }
        else
        {
            Console.WriteLine("[Email] 发件通道：控制台（验证码打印在日志中，未真实投递）。");
            Console.WriteLine("[Email] 如需真实发信：在 appsettings.json 的 Email 节填好 Account 与 Password（授权码），或设置环境变量 AUTHBASELINE_EMAIL_PASSWORD。");
        }

        // 人脸：把"当前处在什么档位"讲清楚，避免"以为启用了双因子、其实一堆账号没录人脸"
        if (!faceOptions.Enabled)
        {
            Console.WriteLine("[Face] 人脸模块已关闭（Face:Enabled=false），登录不做第二因子。");
        }
        else if (!string.Equals(faceOptions.Enforcement, "optional", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine($"[Face] ⚠️ Face:Enforcement={faceOptions.Enforcement} 目前**未实现**，实际按 optional 运行"
                + "（已注册用户可选添加、新注册可选导入、管理员不强制）。");
        }
        else
        {
            var st = faceEngine.Status;
            Console.WriteLine(st.Ready
                ? $"[Face] 第二因子已就绪（账号级可选启用）· 阈值 {faceOptions.Threshold:F2} · 每人上限 {faceOptions.MaxTemplates} 张"
                : $"[Face] 引擎不可用，第二因子将整体降级：{st.Message}");
        }

        // 纯人脸登录：同样把"当前处在什么档位"讲清楚，
        // 避免"以为开了免密人脸登录、其实引擎根本没起来"
        if (!faceIdOptions.Enabled)
        {
            Console.WriteLine("[FaceId] 纯人脸登录已关闭（FaceId:Enabled=false）。");
        }
        else
        {
            var faceIdStatus = faceIdEngine.Status;
            var padStatus = faceIdOptions.PadEnabled ? faceIdLiveness.Status : null;
            // 两个开关各自拼成一句，再拼进主句 —— 用嵌套三元 + 字符串相加会因
            // 条件表达式右结合而把 ":" 的边界吃掉（编译期就报 CS1026）。
            var padText = faceIdOptions.PadEnabled
                ? (padStatus!.Ready
                    ? $"活体 已启用（{faceIdOptions.PadMinLive:F2}，被动单帧）"
                    : "⚠️ 活体模型不可用 ⇒ 录入 fail closed")
                : "⚠️ 活体判定已关闭（手举照片可过，测试默认值；"
                  + "设 AUTHBASELINE_FACEID_PAD_ENABLED=true 启用）";
            var multiText = faceIdOptions.RejectMultipleFaces
                ? "多脸 拒绝"
                : "⚠️ 多脸 已放行（照片测试模式，取最大那张）";

            Console.WriteLine(faceIdStatus.Ready
                ? $"[FaceId] 纯人脸登录已就绪（用户名 + 人脸）· 阈值 {faceIdOptions.Threshold:F2}"
                  + $" · 灰区 ±{faceIdOptions.GrayBand:F2} · 每人上限 {faceIdOptions.MaxTemplates} 张"
                  + $" · 模型 {faceIdModel.ModelId}"
                  + " · " + padText + " · " + multiText
                : $"[FaceId] 引擎不可用，纯人脸登录将整体降级：{faceIdStatus.Message}");
        }

        // 一次性口令：P8 起它是**唯一**的第一因子，所以这里不再是"参数 + 开关"，
        // 而是一句结论 + 参数。启动日志是排障第一现场，它说的每一句都会被当成事实 ——
        // 前几个阶段这句话改过三次（"端点尚未接入"→"口令路径并存"→"口令路径已移除"），
        // 每次都是实现先变、文案后追，代价是有人在排障时信了过期的那句。
        Console.WriteLine($"[Otp] 哈希链是唯一第一因子（口令路径已移除）：{otpOptions.Describe()}");

        // 挑战签名：这条日志是"客户端能不能验签"的第一现场 ——
        // 两端指纹对不上时，表现为客户端把所有挑战都判成"已失效"，而服务端毫无异常。
        var challengeKey = app.Services.GetRequiredService<AuthServer.Services.Otp.OtpChallengeKey>();
        Console.WriteLine($"[Otp] 挑战签名已启用 · 指纹 {challengeKey.Fingerprint} · {AuthServer.Services.Otp.OtpChallengeKey.KeyPath}");

        // 观测兜底目录：审计写入失败 / 未处理异常都会落盘到这里（stdout 在桌面端不可靠）
        Console.WriteLine($"[Logs] 本地事件日志目录：{ServerEventLog.Directory}");

        // Configure the HTTP request pipeline.
        if (app.Environment.IsDevelopment())
        {
            app.UseSwagger();
            app.UseSwaggerUI();
        }

        app.UseCors("AllowFrontend");
        app.UseRateLimiter();
        // 全局异常兜底：必须在 UseCors 之后，保留 CORS 头供跨源前端读到 500 信封。
        app.UseMiddleware<GlobalExceptionMiddleware>();

        app.UseDefaultFiles();
        app.UseStaticFiles();

        app.UseAuthorization();

        app.MapControllers();

        app.Run();

        // app.Run() 会阻塞到进程关闭。写 return 0 只是为了满足 int Main 的签名；
        // 真正的失败路径（pepper 不可用）在上面已经显式返回了非 0 退出码。
        return 0;
    }
}
