# AuthBaseline

**一套可本地部署、服务端不存口令、职责分离、全程可追责的认证基线系统。**

AuthBaseline 以**一次性口令（OTP）哈希链**取代传统的口令哈希存储与校验：口令明文只在
客户端内存中用于派生链值，服务端只保存公开链状态（`r` / `v` / `k` / `generation` 等），
既不存口令明文，也不存 `passwordHash`。在此基础上覆盖认证系统的完整生命周期：注册审核、
OTP 链值登录与挑战签名、失败锁定、会话票据、敏感操作链值再确认、基于角色的访问控制
（职责分离）、人脸第二因子与纯人脸登录，以及基于哈希链的审计日志。后端为 ASP.NET Core
（.NET 8）+ MongoDB，前端是 Vue 3 的桌面形态应用，并可通过 Tauri v2 打包为 Windows 桌面软件。

它适合作为新系统的认证起点，也可作为认证与审计安全设计的参考实现：全部能力都可
在本机跑起来、可复算、可验证，不依赖任何外部服务。

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-orange.svg)](LICENSE)
![.NET](https://img.shields.io/badge/.NET-8.0-512BD4)
![Vue](https://img.shields.io/badge/Vue-3-42B883)
![Platform](https://img.shields.io/badge/platform-Windows-0078D6)

## 文档导航

各能力模块都有独立文档，本 README 覆盖整体架构、接口清单与运行方式：

| 文档 | 内容 |
|------|------|
| [`docs/guides/DESKTOP-README.md`](docs/guides/DESKTOP-README.md) | 桌面端使用与打包：Tauri v2 + Vue 3 + .NET sidecar，输出 Windows 安装包 |
| [`docs/guides/EMAIL-VERIFY-README.md`](docs/guides/EMAIL-VERIFY-README.md) | 邮箱验证码：注册邮箱绑定、忘记密码重置 |
| [`docs/design/OTP-HASHCHAIN-DESIGN.md`](docs/design/OTP-HASHCHAIN-DESIGN.md) | 一次性口令（哈希链）认证设计：链模型、挑战签名、续期与重建、威胁模型（权威设计文档） |
| [`docs/reports/OTP-ACCEPTANCE.md`](docs/reports/OTP-ACCEPTANCE.md) | OTP 功能验证清单与自动化探针覆盖矩阵 |
| [`docs/guides/OTP-VERIFICATION.md`](docs/guides/OTP-VERIFICATION.md) | OTP 独立复现指南：六步手工验证、通过标准与已知边界 |
| [`docs/design/ROLE-SEPARATION-DESIGN.md`](docs/design/ROLE-SEPARATION-DESIGN.md) | 角色分离（职责分离）：管理用户与读取审计互斥 |
| [`docs/design/AUDIT-UPGRADE-DESIGN.md`](docs/design/AUDIT-UPGRADE-DESIGN.md) | 审计追责设计：让所有安全事件可追溯 |
| [`docs/design/TRANSPORT-STORAGE-SECURITY-DESIGN.md`](docs/design/TRANSPORT-STORAGE-SECURITY-DESIGN.md) | 传输与存储安全设计：TLS、票据哈希化、口令哈希与 pepper（注：其中口令哈希存储层为 OTP 之前的遗留方案，在线登录现由 OTP 哈希链接管） |
| [`docs/design/ZOMBIE-ACCOUNT-GOVERNANCE-DESIGN.md`](docs/design/ZOMBIE-ACCOUNT-GOVERNANCE-DESIGN.md) | 沉睡账号治理：90 天自动冻结，可解冻、绝不删除 |
| [`docs/design/FACE-AUTH-DESIGN.md`](docs/design/FACE-AUTH-DESIGN.md) | 人脸识别：账号级可选的登录第二因子（活体动作挑战、模板加密存储、fail-closed） |
| [`docs/reports/AUDIT-VERIFY-REPORT.md`](docs/reports/AUDIT-VERIFY-REPORT.md) | 审计哈希链的独立复算与验证报告 |
| [`docs/reports/CODE-QUALITY-REPORT.md`](docs/reports/CODE-QUALITY-REPORT.md) | 代码质量审计报告与整理路线 |

## 一、技术栈

- 后端：ASP.NET Core Web API（.NET 8）—— 可用 Visual Studio 2022 或 .NET CLI 开发
- 数据库：MongoDB（推荐搭配 MongoDB Compass 直接观察数据）
- 前端：Vue 3（Composition API + Pinia + Vite），Tauri 封装的桌面软件形态 UI
- 口令认证：一次性口令（OTP）哈希链（`PBKDF2-HMACSHA256` 派生链根 + `SHA-256` 逐格哈希）；
  历史 BCrypt + pepper 哈希代码仅保留给 `--rechain` 存量迁移工具读取旧哈希
- 人脸识别：OpenCvSharp —— 第二因子用 YuNet 检测 + SFace 特征与动作挑战活体；纯人脸登录（FaceId）
  用 YuNet + ArcFace w600k_r50（512 维）+ SFace（128 维）**双模型 AND**（另内置 MiniFASNetV2 PAD）

> 前端最初是原生 HTML + CSS + JavaScript 实现，后重构为 Vue 3 单文件组件应用，
> 呈现为**桌面软件形态**（标题栏 / 侧边栏 / 状态栏 / 可拖拽对话框 / 任务栏）。
> 后端接口与业务逻辑保持不变，旧版前端保留在 `AuthClient/legacy-wwwroot/` 以便对照。

## 二、项目结构

```
AuthBaseline/
├── AuthBaseline.sln              # 解决方案文件（Visual Studio 2022 / dotnet CLI）
├── AuthServer/                   # 后端（ASP.NET Core）
│   ├── AuthServer.csproj
│   ├── Program.cs                # 服务注册、中间件、CORS、静态文件
│   ├── appsettings.json          # MongoDB 连接字符串
│   ├── Controllers/
│   │   ├── AuthControllerBase.cs     # 共享基类：票据鉴权、权限守卫、锁定判定、confirmToken 校验
│   │   ├── AuthController.cs         # 登录（OTP 链值）/ 人脸第二因子 / 登出 / 传输层状态
│   │   ├── OtpController.cs          # OTP 登录挑战 / 再确认换票 / 链余量查询
│   │   ├── AccountController.cs      # 注册 / 邮箱验证码 / 忘记密码 / 修改口令 / 人脸 2FA 自助
│   │   ├── FaceIdController.cs       # 纯人脸登录（FaceId）与模板自助
│   │   ├── UserAdminController.cs    # 审核 / 解锁 / 冻结 / 注销 / 建号 / 角色任免 / 批量处置
│   │   ├── AuditController.cs        # 审计查询、分片、统计、哈希链校验、SoD 归因
│   │   └── HealthController.cs       # /api/health 运行状态与审计写入健康度
│   ├── Models/
│   │   ├── User.cs / Session.cs / EmailCode.cs
│   │   ├── AuditLog.cs           # 审计实体 + 动作 / 结果 / 原因码收口
│   │   ├── ApiResponse.cs        # 统一响应
│   │   ├── BusinessCodes.cs      # 业务码收口（返给用户的那一套，刻意与审计码分离）
│   │   └── AuthDtos.cs           # 请求 / 响应 DTO；另有 FaceDtos.cs / FaceTemplate.cs
│   ├── Services/
│   │   ├── MongoDbService.cs     # MongoDB 连接与管理员种子
│   │   ├── AuditService.cs       # 审计写入、分片轮转、哈希链
│   │   ├── AuditWriter.cs        # 审计写入的唯一出口（自动补齐来源 IP / UA）
│   │   ├── SessionService.cs     # 会话票据签发 / 校验 / 吊销
│   │   ├── PasswordHasher.cs     # 历史口令哈希校验（pepper + BCrypt，仅 --rechain 迁移读取旧哈希）
│   │   ├── PepperProvider.cs     # 本机 pepper 的 DPAPI 存取（与在线登录已解耦；另有 PepperCli.cs）
│   │   ├── Otp/                  # OTP 链核心：OtpVerifier（纯函数判定）/ OtpChainStore（CAS 核销与续期）/
│   │   │                         # OtpChallengeKey（挑战签名密钥）/ OtpConfirmStore / OtpReconfirmThrottle / OtpRechainCli
│   │   ├── FaceId/               # 纯人脸登录：双模型引擎封装、AND 判定（FaceIdDecision）、模板加密存储与 PAD
│   │   ├── TicketHasher.cs       # 票据哈希（无盐 SHA-256 + Base64Url）
│   │   ├── TimeGuard.cs          # 时钟护栏：墙钟 + 单调时钟双线判定
│   │   ├── CertificateManager.cs # 本机私有 CA 与 leaf 证书
│   │   ├── DormantAccountService.cs  # 沉睡账号判定与冻结
│   │   ├── Face/                 # 人脸第二因子：引擎抽象 / OpenCvSharp 实现 / 模板加密存储 / 挑战一次性票据
│   │   └── EmailSender.cs / VerificationService.cs / EmailOptions.cs
│   ├── face-models/              # YuNet 检测 + SFace 识别 ONNX 模型（随产物分发，含上游许可证）
│   └── wwwroot/                  # 前端构建产物（由 AuthClient 构建生成）
├── AuthClient/                   # 前端源码（Vue 3）
│   ├── package.json
│   ├── vite.config.js            # 开发代理 /api → 5007；两种 mode 决定产物输出目录
│   ├── smoke_test.py             # 端到端接口冒烟测试（26 项）
│   ├── legacy-wwwroot/           # 旧版原生前端备份
│   └── src/
│       ├── main.js
│       ├── App.vue               # 桌面外壳：窗口/最小化/最大化/关闭/壁纸/任务栏
│       ├── styles/               # 设计令牌、基础样式、表单共享样式
│       ├── api/client.js         # API 封装与错误分类
│       ├── composables/          # clock（全局心跳）/ poller（轮询工厂）/ useEmailCode
│       ├── stores/               # Pinia
│       │   ├── session.js        # 会话状态 + 各角色域的组装根
│       │   ├── roles.js          # 角色常量与显示标签
│       │   └── domains/          # auditDomain（审计域）/ adminDomain（用户管理域）/ faceDomain（人脸域）
│       ├── components/           # 外壳与通用组件；auth/、users/、face/ 放表单与流程子组件
│       └── views/                # 登录、仪表盘、账号口令、用户管理、审计日志
├── docs/                         # 设计、报告与指南
│   ├── design/                   # 六份 *-DESIGN.md（OTP 哈希链 / 角色分离 / 审计 / 传输存储 / 沉睡账号 / 人脸）
│   ├── reports/                  # OTP 验证矩阵、审计链验证、FaceId 标定与代码质量报告
│   └── guides/                   # 桌面端打包、邮箱验证码、OTP 独立复现指南
├── tools/                        # 验证与运维脚本（分类索引见 tools/README.md）
└── README.md
```

## 三、环境准备

1. 安装并启动 MongoDB（默认端口 `27017`）。
2. 可选：安装 MongoDB Compass，连接 `mongodb://localhost:27017`，数据库名为 `AuthBaselineDb`。
3. 安装 .NET 8 SDK，然后任选一种方式打开工程：
   - Visual Studio 2022 打开 `AuthBaseline.sln`；
   - 或使用 .NET CLI（`dotnet build` / `dotnet run`）。
4. 首次打开后，NuGet 包会自动还原（MongoDB.Driver、BCrypt.Net-Next）。
5. 可选：要用「纯人脸登录」还需下载 **ArcFace 权重**（174 MB，许可仅限非商业研究，**不随仓库分发**），
   步骤与 sha256 见 [`AuthServer/face-models/README.md`](AuthServer/face-models/README.md)。
   缺这个文件不影响其他功能 —— 只是纯人脸登录会 fail closed（人脸第二因子用的是 SFace，已随仓库提供）。

## 四、运行步骤

1. 在 Visual Studio 2022 中，将 `AuthServer` 设为启动项目（或执行 `dotnet run --project AuthServer`）。
2. 按 `F5` 或 `Ctrl+F5` 运行。
3. 浏览器打开 `http://localhost:5007/`。

> 后端 API 地址：`http://localhost:5007/api/auth/...`
>
> 前端产物已构建并提交在 `AuthServer/wwwroot/`，**直接运行后端即可看到界面**，
> 无需启动前端开发服务器。
>
> ⚠️ VS 默认使用的 `http` 启动配置走**明文对照模式**（自动设 `AUTHBASELINE_REQUIRE_HTTPS=false`），
> 目的是让调试与既有脚本不受影响；要看加密形态请选 `https` 启动配置，或直接运行桌面端。
> **桌面端首次启动可能弹出一次 Windows 证书信任确认框，选「是」**（写 `CurrentUser\Root`，
> 不用管理员权限；产品化路径是安装期写 `LocalMachine\Root`）。

### 前端开发（可选）

只有需要修改界面时才需要走这一步：

```bash
cd AuthClient
npm install       # 首次
npm run dev       # 开发服务器 http://localhost:5173，/api 自动代理到 5007
npm run build     # 只出浏览器产物 → ../AuthServer/wwwroot
```

> **改完界面建议用 `python tools/build_all.py frontend` 统一构建。**
>
> 本项目有两条分发链路，靠 vite 的 mode 区分输出目录：
>
> | 链路 | 产物目录 | 构建命令 |
> |---|---|---|
> | 浏览器访问（后端静态托管，同源 `/api`） | `AuthServer/wwwroot` | `npm run build` |
> | 桌面端（Tauri 打包 / 热替换安装目录） | `AuthClient/dist` | `npm run build:desktop` |
>
> 只跑其中一条命令，另一条链路的产物就会停在旧版本 —— 本项目出过一次
> `wwwroot` 落后 `dist` 15 天、浏览器打开后端看到旧界面的事故。
> 上面的脚本会**两套都构建**，并逐字节比对两者是否一致，不一致直接报非零退出码。
>
> 单独做一致性检查（不构建）：`python tools/build_all.py check`

## 五、默认管理员账号

系统首次启动时会自动创建：

- 用户名：`admin`
- 密码：`Admin123`

> ⚠️ 这是**公开的默认种子口令**，仅用于首次进入系统。请在任何非本机环境部署前修改，
> 或通过 `set-role` / `create-account` 接口建立自己的管理员账号后停用默认账号。

## 六、功能说明

### 1. 用户注册（需管理员审核）

- 普通用户注册后状态为 **待审核（Pending）**，无法登录。
- 管理员在“管理员控制台”点击“通过”后，状态变为 **启用（Enabled）**。

### 2. 密码复杂度要求

口令在用户侧是派生链根的根秘密。注册、修改密码、重置密码与管理员建号时，复杂度仍**由服务端裁决**
（不满足返回 400 `WEAK_PASSWORD` 并写审计）：

- 至少 8 位
- 同时包含大写字母、小写字母、数字

示例合法密码：`Hello123`、`Admin123`、`Password1`

### 3. 一次性口令（OTP）哈希链存储与登录

服务端**不保存口令本身，也不保存口令哈希**。链状态存放在独立的 `OtpChains` 集合，
每个账号一条记录，共 12 个字段（四组）：

| 分组 | 字段 | 含义 |
|---|---|---|
| 身份 | `_id` / `userId` / `username` | 归属账号 |
| 配方 | `r` / `algorithm` / `kdf` / `kdfIterations` | 公开盐种子（Base32）、链算法 `SHA256`、KDF `PBKDF2-HMACSHA256` 及迭代次数 |
| 状态 | `v` / `k` / `length` | 当前验证基准、期望下标、链长 N（默认 1000） |
| 账本 | `generation` / `createdAt` | 链代数（重建一次 +1）与创建时间 |

- **链构造**：`x₀ = PBKDF2-HMACSHA256(PW, R, iterations, 32B)`，`xᵢ = SHA256(xᵢ₋₁)`（对 32 字节原值做哈希）。
- **恒等式与验证**：当服务端期望下标为 `k` 时，`v = x_{k+1}`。客户端提交 `x_k`，服务端验
  `SHA256(x_k) == v`；相等则通过 **CAS（比较并交换）原子推进**：`v` 变为已消费的 `x_k`、`k` 减 1。
  安全性来自**从 `v` 反推不出 `x_k`**（单向哈希），而不是把 `v` 当成秘密。
- **为什么链根必须用 PBKDF2 而非裸 SHA-256**：`v` 在库里明文可读，裸哈希会让拖库者以毫秒级成本
  离线猜口令（N 次 SHA-256 即可验证一个候选口令）；PBKDF2 把每次猜测成本拉高数个数量级，
  保证「拖库场景不劣于传统口令哈希」。
- **两步登录协议**：
  1. `POST /api/auth/login/challenge`（匿名，请求体 `{username}`）返回
     `{challengeToken, proof, r, k, n, algorithm, kdf, iterations, expiresInSeconds}`（挑战默认 TTL 120 秒）。
     对**不存在 / 无链 / 被冻结**的账号也返回形状完全相同的随机参数，防止被当作账号枚举接口。
  2. 客户端**先验签再计算**：`proof = Base64Url(HMAC-SHA256(key, hex(SHA256(username))|r|k|n))`，
     验签不通过本地拒绝；`k <= 0` 也在本地拒绝（防止把链根 `x₀` 发上网）。这道验签防的是
     **「小数攻击」**（中间人篡改小 `k` 诱使客户端交出靠前的链格、再正向哈希补齐冒充登录），
     由于补齐后提交的是真链格，**服务端无从分辨，只能由客户端验签拦截**。
  3. `POST /api/auth/login` 提交 `{username, otpCode, challengeToken}`（**没有 `password` 字段**）。
     挑战一次性核销、链值 CAS 核销，成功后签发 Bearer 会话票据（已录人脸第二因子则先返回
     `FACE_REQUIRED` 与一次性人脸挑战，第二因子通过后才签票）。
- **低余量静默续期**：`k ≤ N × 5%` 时随本次成功登录由客户端生成新盐与新链头（`{r, head}`）一并提交换新链，
  用户无感；`k ≤ N × 1%` 触及告警线。`5%` / `1%` 只在 `OtpVerifier` 中定义，配置里没有同义旋钮。
- **改密 / 重置密码 = 重建链**：用新口令和新盐重算整条链（`generation + 1`、`k` 回满），
  这一步是「换口令」的全部内容；重建失败 ⇒ 数据库原封不动，旧口令照样可用。成功才清失败计数与锁定。
  系统不提供 `otp/recover` 端点。
- **客户端不存 `k`、不存任何秘密**：每次挑战由服务端下发当前 `k` 与参数，因此换电脑、多设备登录天然可用。
- **历史遗留与恢复**：
  - 存量「有 `passwordHash`、无链」账号用 `authserver.exe --rechain --username <u>` 迁移
    （口令经环境变量 `AUTHBASELINE_RECHAIN_PASSWORD` 提供，迁移成功后移除 `passwordHash` 字段）。
  - 已纯链账号链耗尽（`k=0`）：绑定了已验证邮箱的走「忘记密码」`reset-password` 重建链；
    无邮箱账号可由本机管理员执行 `authserver.exe --rechain --username <u> --force` 重置。
- 完整推导与威胁模型见 [docs/design/OTP-HASHCHAIN-DESIGN.md](docs/design/OTP-HASHCHAIN-DESIGN.md)。

### 4. 登录失败锁定

- **3 分钟窗口内**累计 **3 次** 凭据失败（OTP 链值不匹配等），账号状态变为 **锁定（Locked）**。
- 锁定持续 **3 分钟**。
- **锁定期间即使提交正确链值，也拒绝登录**。
- 3 分钟后系统自动解锁；或管理员可手动解锁。

关于"3 分钟窗口"的口径，有两点需要说清（它直接决定边界测试的预期结果）：

| 情形 | 结果 |
|------|------|
| 错 → 错 → 错（三次都落在窗口内） | 第 3 次即锁定 |
| 错 → **等超过 3 分钟** → 错 | **不锁**：首个窗口已过期，计数归零，这一次是新窗口的第 1 次 |
| 锁定期间再试（含正确链值） | 一律拒绝，且**不累加**失败计数 |

- 规则是「从**第一次失败**起算 3 分钟」：窗口内累计满 3 次即锁，窗口一过计数归零重来。
  因此计数**不是**终身累计 —— 慢慢试是试不出锁定的，连续爆破与稀疏尝试的判定结果不同。
- 计数窗口与锁定判定**同样**记录墙钟与单调时钟两个锚点，偏离超过容差以单调时钟为准。
  这一条不是可选项：窗口过期等于"重新拿回 3 次机会"，若只按墙钟判，
  攻击者每次错 2 次就把系统时间拨快 3 分钟即可让窗口作废、永不锁定。
- **拨动时钟这件事本身会留痕**：锁定判定期内发现背离写入 `CLOCK_ANOMALY`；
  **尚未锁定**时（失败计数窗口内）发现背离同样写入 —— 否则攻击者在 3 次尝试**之内**拨钟
  会完全静默，事后翻审计看不到任何记录。
- 这份留痕**只用于取证，不改变判定**：拨钟既不会让计数提前作废（拿不到额外机会），
  也不会让账号被提前锁定。能改系统时钟的人本机已持有管理员权限（需要 `SeSystemtimePrivilege`），
  给他加罚只会误伤普通人 —— 所以加固的目标始终是"右键改时间"这条最廉价的路径。

### 5. 修改密码

- 登录后可在用户面板修改密码。`POST /api/auth/change-password` 本身是**匿名接口**（不依赖会话票据），
  凭「旧口令在本机算出的一格链值」（`oldOtpCode` + `oldChallengeToken`）证明旧口令知情；锁定、冻结、
  待审核状态的账号一律拒绝改密。
- 新口令复杂度由服务端校验；「新旧口令不得相同」由客户端判定（服务端不保留可与新明文比对的旧口令派生物）。
- 修改成功即**重建 OTP 链**：旧口令算出的链格立即失效、新口令可用，失败计数与锁定清零，
  并吊销该用户全部旧会话票据；重建失败则什么都不变。

### 6. 注销用户

- 管理员可在用户列表点击「注销」删除账号，操作前会弹窗二次确认，防止误删。
- **处置范围随操作者身份而定**（判定集中在 `UserRoles.CanBeManagedBy`）：
  - `Admin` —— 除自己以外任意账号都能注销，含审计管理员与其它管理员；
  - `UserAdmin` —— 只能注销普通用户与用户管理员，够不到审计管理员与管理员。
- **任何角色都不能注销自己**，避免系统里最后一个能任命角色的账号被删掉。
- 注销会写入审计日志，`statusAfter` 记为 `Deleted`，且**不可逆**（数据库中不存在回收站集合）。

### 7. 沉睡账号治理

- 判定基准是 `lastLoginAt`（缺失时回退 `createdAt`），超过阈值（默认 **90 天**）未登录即视为沉睡。
- 处置方式是**冻结**（置 `Disabled`）而不是删除（**红线：绝不删除账号**），可由用户管理员
  通过 `/api/auth/unlock` 解冻。
- **管理账号默认排除自动判定**，防止权力真空；命中时审计记 `DORMANT_PROTECTED_ROLE`。
- 判定时间源走 `TimeGuard.WallNow()`，可通过调整系统时间复现验证。
- 详见 [docs/design/ZOMBIE-ACCOUNT-GOVERNANCE-DESIGN.md](docs/design/ZOMBIE-ACCOUNT-GOVERNANCE-DESIGN.md)。

### 8. 审计日志

每个关键操作都会在 MongoDB 审计集合中记录：

- `operatorId` / `operatorName`：操作者
- `action`：动作码（大写下划线格式，如 `LOGIN_SUCCESS` / `LOGIN_FAILED` / `REGISTER` / `APPROVE` /
  `CHANGE_PASSWORD` / `RESET_PASSWORD` / `OTP_CONSUME` / `OTP_RECONFIRM` / `OTP_REBUILT` / `AUDIT_VERIFY` …）
- `result`：结果（`成功` / `失败`）
- `reasonCode`：失败原因码（如 `INVALID_CREDENTIALS` / `OTP_CHAIN_MISMATCH` / `ACCOUNT_LOCKED` /
  `WEAK_PASSWORD` / `CLOCK_ANOMALY`）。对外提示文案统一（如用户不存在与链值错都回同一句错误提示，
  防账号枚举），内部分因记审计：用户不存在记 `INVALID_CREDENTIALS`，链值不符记 `OTP_CHAIN_MISMATCH`。
- `statusBefore` / `statusAfter`：操作前后的账号状态
- `request` / `response`：请求与响应内容（已脱敏，不含口令）
- `timestamp`：UTC 时间；`seq` / `selfHash` / `prevHash`：哈希链字段

> **成败按动作分开记录**（如 `LOGIN_SUCCESS` 与 `LOGIN_FAILED`），失败项必带 `reasonCode`。
> 审计写入属**旁路**：写不进去也绝不阻断登录、改密等主流程。
>
> ⚠️ 防篡改口径：这是**无密钥**的 SHA-256 链（非 HMAC），只保证「局部增删改会留下无法
> 局部修补的断点」，可用 `tools/verify_chain_independent.py` 独立复算，
> 不等价于「不可篡改」。

日志按 `AuditLogs_yyyyMM` **分片**存储，每条带 `selfHash` / `prevHash` / `seq` 构成哈希链，
分片头部锚点记录在 `AuditChainHeads`，可通过 `GET /api/audit/verify` 校验完整性。

### 9. 桌面端界面（Vue 3）

前端以**桌面软件**的形态呈现，而不是普通网页：

| 元素 | 行为 |
|------|------|
| 标题栏 | 应用标识、主题切换（浅色/深色）、最小化 / 最大化 / 关闭 |
| 侧边栏 | 功能导航（仪表盘、账号与口令、用户管理、审计日志），待审核数量角标 |
| 状态栏 | 后端连通状态、传输加密指示、上次同步时间、锁定倒计时、当前用户、系统时钟 |
| 任务栏 | 最小化后可从任务栏恢复；关闭后桌面上保留图标，双击重新打开 |
| 子窗口 | 注销确认、日志详情为可拖拽对话框，`Esc` 关闭 |
| 通知 | 右上角应用内 Toast，按成功/错误/警告/信息分色 |

无障碍与规范：全矢量内联图标（无 emoji 充当图标）、表单均有标签与行内错误提示、
焦点可见、`prefers-reduced-motion` 下自动关闭动效、深浅双主题均满足文本 4.5:1 对比度。

### 10. 人脸识别（**可选**的登录第二因子）

人脸是**账号级可选**的第二因子，**不录入完全不影响使用** —— 管理员账号默认不录入，也没有任何
需要人脸才能使用的功能。三条产品规则：

| 人群 | 行为 |
|------|------|
| 已注册用户 | 可在「账号与口令」页自助选择**添加**人脸（需先用当前口令派生链值完成再确认） |
| 新注册用户 | 注册流程中**可以选择**是否导入人脸 |
| 所有管理员 | 不添加人脸，也不受任何影响 |

**两步登录**：OTP 链值通过后，若该账号已录人脸，`/api/auth/login` **不签发票据**，只返回
`FACE_REQUIRED` 与一次性挑战；人脸通过后才由同一出口签发票据。人脸响应里**没有**画面或特征 ——
采集端在服务端（否则攻击者可直接 POST 一个伪造的特征向量进来）。

- **活体动作挑战**：随机要求向左或向右转头（动作池仅 `left` / `right`；抬头/低头因 pitch 基线受坐姿与
  摄像头角度影响不稳定，已移除），凭一次性挑战 token 完成，**用途绑定**（录入挑战不能拿去登录）。
- **识别画面（取景框）**：录入与刷脸时会显示实时画面 —— 画面由**服务端**采集、检测并画好框之后
  逐帧下发，前端不接触摄像头设备、也不上送任何画面或特征。取画面的门禁绑在**那张一次性挑战**上：
  过期 / 被消费 / 采集结束即失效，不是一条谁都能拉的常开摄像头流。
  > ⚠️ 口径（不说满）：它仍落在**未鉴权面**（登录前没有票据可携带），缓解手段只有
  > "仅绑环回 + 挑战门禁"两条，且接口**只出图像、不下发关键点坐标**。不要宣称"摄像头不会被别人打开"。
- **模板加密存储**：AES-256-GCM 可逆加密（人脸要能还原明文才能算余弦相似度，**不是哈希**），
  AAD 绑定用户 ID；**绝不进审计、绝不导出**；注销账号时连带真删，不留生物特征孤儿。
- **fail-closed**：已录人脸但本机引擎不可用 ⇒ **拒绝登录**（503 `FACE_ENGINE_UNAVAILABLE`），
  不会静默退回单因子 —— 否则"弄坏摄像头"会比"删模板"更廉价。恢复路径是管理员 `reset-face`
  （**两套人脸一起清**：第二因子的模板与纯人脸登录的模板，各留一条审计）。
- **失败分流（A/B 组）**：欺骗类信号（比对不符、活体不过、挑战无效）**计入**锁定计数；
  质量/配合类问题（未检测到人脸、画质太差、动作未完成）**不计次** ——
  用户不会被自己的摄像头误伤到锁号。规则钉在审计码上（`FaceCodes.IsCounted`），未登记码兜底计入。
- **敏感操作再确认闸门**：录入与删除人脸除了要求本人会话票据，还必须携带一次性确认凭据
  `confirmToken` —— 客户端先用当前口令算出当前链格，调 `POST /api/auth/reconfirm` 换取。
  确认凭据绑定 `userId` + 用途（`face-enroll` / `face-delete` 等）+ 目标，TTL 120 秒、**验前先删**；
  再确认失败**不计入登录失败次数**，但按独立节流表限制（**5 次 / 5 分钟**，超限返回 429）。

> ⚠️ 口径（不说满）：人脸模板是**可逆加密**存储，防的是"库文件被拿走"，
> **防不了**"进程被注入或调试器附加"。
> 详见 [docs/design/FACE-AUTH-DESIGN.md](docs/design/FACE-AUTH-DESIGN.md)。

### 11. 纯人脸登录（FaceId，**可选**的第二种登录方式）

与上面第 10 节的「第二因子」是**两条独立链路**：第二因子是「OTP 口令 + 人脸」，这一节是
「**用户名 + 人脸**」，全程不需要口令参与。两者各自独立存储模板、各自一套特征模型，**可以同时启用**。
同样**不录入就完全不影响使用**。

| 项 | 说明 |
|------|------|
| 引擎 | YuNet（检测 640×480）+ **双识别模型**：ArcFace w600k_r50（512 维）+ SFace（128 维）；两条前向共用同一张 112×112 对齐图 |
| 判定（AND） | **ArcFace ≥ 0.30 且 SFace ≥ 0.46** 才通过（两模型各对全部模板取 max 后相与）。主模型灰区 `[0.25, 0.30)` 判灰区（不签票、**不计次**）；**SFace 无灰区、只行使否决权** —— 主模型过而 SFace 不过则判不符并**计一次失败**，但 SFace 低分**绝不会把主模型灰区降级成计次** |
| 阈值来源 | ArcFace 0.30 来自 LFW 正 3000 对 / 负 50000 对实测定档（详见 [P3 报告](docs/reports/FACEID-P3-THRESHOLD-REPORT.md)）；双模型标定与代价（AND TAR 95.87%，约 4% 本人可能被 SFace 否决计次）见 [SFace 标定报告](docs/reports/FACEID-SFACE-THRESHOLD-CALIBRATION.md) |
| 模板 | 每人最多 3 张，一对模板含两路密文（AES-256-GCM，AAD 绑定 userId 与模型标识）存**独立集合** `FaceIdTemplates`；`modelId` 绑定引擎与权重指纹 ⇒ 换模型后旧模板自动作废、如实告知 |
| 计次 | 只对「明确不是本人（含 SFace 否决）」「活体不过」计次；**未录入 / 灰区 / 质量类 / 引擎类一律不计** |

- **登录顺序**：空用户名 → 用户不存在（与「人脸不像」**同码同话术**，不给枚举额外信号）→
  锁定/禁用（均在**采脸之前**拒绝）→ 采集识别 → 签票或计次。
- **请求体只有用户名**：没有画面、没有特征，采集在服务端进程内完成 —— 与第二因子同一条边界，
  「伪造一个向量直接提交」这条路在类型层面就不存在。
- **fail-closed**：已录人脸但引擎不可用 ⇒ 503 `FACEID_ENGINE_UNAVAILABLE`，不会静默退回其它登录方式。
- **敏感操作再确认闸门**：录入与删除都必须携带 `confirmToken`（经 `/api/auth/reconfirm` 用当前链值换取，
  用途 `faceid-enroll` / `faceid-delete`、绑本人与票据）；确认失败不计登录失败次数，走独立的再确认节流。

> ⚠️ **活体判定默认关闭**（`PadEnabled=false`）。这意味着默认配置下**举着静态照片也可能通过**。
> PAD 模型 MiniFASNetV2 已内置（阈值 0.70）：需要反欺骗时设 `AUTHBASELINE_FACEID_PAD_ENABLED=true`；
> 多脸默认拒绝（`RejectMultipleFaces=true`），测试照片时可设 `AUTHBASELINE_FACEID_ALLOW_MULTI_FACE=true`
> 放行并取最大框。活体与多脸开关的真实状态请查启动日志（启动日志会如实打印这两项配置）。

> ⚠️ **口径**：LFW 3000 对上 acc@0.5 = **96.83%**、EER 1.87%、TAR@FAR=1e-4 = 97.93%。
> 这些是**离线简单集**（正脸、光照正常）上的数字，**不是线上通过率**，更不是 PAD 或识别认证的结论。

## 七、测试用例

> 以下用例均已在开发机上实测验证，全部符合预期（实测记录见第十一章第 6 节）。

### 自动化校验（不必手动点）

上面这些用例是给人看的；下面这些是给机器跑的，**改动后先跑它们**：

| 命令 | 覆盖 | 说明 |
|---|---|---|
| `dotnet test AuthServer.Tests/AuthServer.Tests.csproj` | **330 项** | `TimeGuard`（锁定/窗口/拨钟边界）、OTP 纯逻辑（`OtpVerifier` 链推导与 5%/1% 契约、`OtpChallengeKey`/`OtpChallengeStore` 挑战签名与 TTL、`OtpConfirmStore` 用途绑定、`OtpReconfirmThrottle` 节流与过期回收、`OtpOptions`）、`PasswordHasher`（遗留格式纯逻辑）、`FacePose`，以及 FaceId 纯逻辑（`FaceIdDecision` 双模型 AND 与灰区边界、`FaceIdQuality`、`FaceIdCodes`、`FaceIdOptions`、Stub 引擎与活体）。不连库、不碰摄像头 |
| `cd AuthClient && npm run lint` | 0 error / 0 warning | 只开"真 bug 类"规则 |
| `python tools/privacy_scan.py --no-history --gate` | 新增命中 0 | 只对 `tools/privacy_baseline.json` 之外的新增命中失败 |
| `python tools/face_fixture_check.py AuthServer/bin/Debug/net8.0/AuthServer.exe` | 每个 fixture 一条 | 重放录制画面，比对 `passed` / `businessCode`（需先录，见下） |

四类都在 GitHub Actions 里跑（`.github/workflows/ci.yml`）：后端编译+单测 / 前端 lint+构建 /
脱敏门禁 / 发布产物布局（模型不能被单文件打包器吞掉）。
需要真实库与真机的探针**不**进 CI —— 它们跑一次十几分钟且会写库，红着的门禁等于没有门禁。

**人脸动作挑战的回归**（需要摄像头，录一次即可反复用）：

```bash
# 录：坐在摄像头前，按提示把头转向一侧再转回正对镜头
AuthServer/bin/Debug/net8.0/AuthServer.exe --face-record tools/fixtures/face/left-ok left
# 回放：不需要摄像头，输出 FACE_REPLAY_RESULT={...}
python tools/face_fixture_check.py AuthServer/bin/Debug/net8.0/AuthServer.exe
```

⚠️ `tools/fixtures/` 里是真人的脸，已在 `.gitignore` 中，不要提交。


### 正常测试

| 步骤 | 操作 | 预期结果 |
|------|------|----------|
| 1 | 注册普通用户 `alice`，密码 `Hello123` | 注册成功，状态为 Pending |
| 2 | 用 `admin` / `Admin123` 登录 | 登录成功，进入管理员控制台 |
| 3 | 管理员审核通过 `alice` | alice 状态变为 Enabled |
| 4 | 用 `alice` / `Hello123` 登录 | 登录成功 |
| 5 | alice 修改密码为 `World456` | 修改成功 |
| 6 | 用 `alice` / `World456` 登录 | 登录成功 |
| 7 | 用 `alice` / `Hello123` 登录 | 旧密码失效，登录失败 |

### 异常测试

| 步骤 | 操作 | 预期结果 |
|------|------|----------|
| 1 | 注册重复用户名 `alice` | 拒绝，提示“用户名已存在” |
| 2 | 使用错误旧口令派生的链值修改密码 | 拒绝（401 统一提示），旧链不变、新口令同样无法登录 |
| 3 | 输入空用户名/空密码 | 拒绝，提示字段不能为空 |
| 4 | 注册密码 `123` | 拒绝，提示密码复杂度不足 |

### 攻击测试

| 步骤 | 操作 | 预期结果 |
|------|------|----------|
| 1 | 连续 3 次用 `alice` / 错误密码 登录 | 第 3 次后账号锁定 |
| 2 | 锁定期间用 `alice` / 正确密码 登录 | 拒绝，提示账号锁定 |
| 3 | 3 分钟后再次用正确密码登录 | 登录成功（自动解锁） |
| 4 | 或管理员手动点击“解锁” | 立即解锁，可用正确密码登录 |
| 5 | 错 2 次 → 停止操作 3 分钟以上 → 再错 1 次 | **不锁定**，提示「还剩 2 次机会」（窗口已过期，计数从 1 重开） |
| 6 | 错 2 次 → 把系统时间前拨 3 分钟 → 再错 1 次 | **仍然锁定**（窗口按单调时钟判，拨钟不能让它提前作废） |

### 治理测试（沉睡账号）

| 步骤 | 操作 | 预期结果 |
|------|------|----------|
| 1 | 把系统时间前拨 90 天以上，刷新用户列表 | 长期未登录账号出现在「沉睡候选」 |
| 2 | 对候选账号点「冻结」 | 置为 `Disabled`，登录被拒（`ACCOUNT_DISABLED`），账号**未删除** |
| 3 | 用户管理员点「解除冻结」 | 恢复 `Enabled`，可正常登录 |
| 4 | 对比管理账号 | 不参与自动判定，审计记 `DORMANT_PROTECTED_ROLE` |

> 更多自动化验证脚本见 `tools/`：OTP 链登录与续期（`otp_p2_probe.py` 等 `otp_p*` 系列）、
> 挑战签名防小数攻击（`otp_challenge_proof_probe.py`）、OTP 再确认与链重建（`otp_p6_probe.py` / `otp_p8_probe.py`）、
> 角色分离（`role_separation_test.py`）、时间回拨（`lockout_clock_probe.py`）、票据哈希化（`ticket_hash_probe.py`）、
> 口令 pepper 与遗留迁移（`pepper_probe.py`）、沉睡账号（`dormant_account_probe.py`）、
> 用户管理批量处置（`batch_action_probe.py`）、审计链独立复算（`verify_chain_independent.py`）。
> 完整清单与分类索引见 [`tools/README.md`](tools/README.md)。

## 八、数据库状态观察

打开 MongoDB Compass，查看 `AuthBaselineDb` 数据库：

- `Users` 集合：观察 `status`、`failedLoginAttempts`、`lockoutEnd` 字段变化，
  以及沉睡治理用到的 `lastLoginAt` / `dormantFrozenAt`。**这里看不到 `passwordHash` 字段**
  （纯链账号不存在该字段；口令链状态单独存于 `OtpChains`）。
- `OtpChains` 集合：OTP 哈希链状态（`r` / `v` / `k` / `length` / `generation` 等 12 个字段，均不含口令明文，也无法由 `v` 反推出当前链格）。
- `AuditLogs_yyyyMM` 集合：按月分片的审计日志，观察每次操作的状态流转证据。
- `AuditChainHeads` 集合：哈希链的头部锚点。
- `Sessions` 集合：会话票据（**只存哈希**，看不到明文票据）。
- `EmailCodes` 集合：邮箱验证码（带有效期与使用标记）。
- `FaceTemplates` 集合：人脸第二因子特征模板（**密文**，含 nonce / tag / 维度；明文特征只在本机内存中短暂存在）。
- `FaceIdTemplates` 集合：纯人脸登录双模型模板（每张模板含 ArcFace 密文 `cipher` 与 SFace 密文 `cipher2`）。

典型的状态流转链：

```
待审核（Pending） → 启用（Enabled） → 锁定（Locked） → 启用（Enabled）
                                 ↘ 冻结（Disabled） → 启用（Enabled）
```

> 本项目**没有** `DeletedUsers` 之类的回收站集合 —— 注销不可逆，这是刻意的设计而非遗漏。

## 九、接口清单

> 下表为后端当前实际暴露的全部接口（共 **37** 个，与各控制器 `[Http*]` 路由一一对应）。
> 鉴权自「角色分离」改造起改为**服务端签发的 Bearer 票据**（`Authorization: Bearer <ticket>`），
> 不再使用早期的 `?adminUsername=xxx` 由客户端自证身份的方式。
> 鉴权失败会写入一条 `AUDIT_ACCESS_DENIED` 事件，使越权尝试可追溯。
>
> 控制器按业务域拆分（`AuthController` / `OtpController` / `AccountController` / `UserAdminController` /
> `AuditController` / `FaceIdController` / `HealthController`，共享基类 `AuthControllerBase`）。

### 1. 认证、OTP 链与传输（`api/auth`）

| 方法 | 路径 | 鉴权 | 说明 |
|------|------|------|------|
| POST | `/api/auth/login` | 匿名（凭链格与挑战） | 提交 `{username, otpCode, challengeToken}`（**不含口令明文**），服务端验 `SHA256(otpCode) == v` 并 CAS 推进链。成功返回会话票据；**若该账号已录入人脸第二因子，此处不签发票据**，改为返回 `FACE_REQUIRED` 与一次性人脸挑战 |
| POST | `/api/auth/login/challenge` | 匿名 | OTP 登录第一步：下发 `{challengeToken, proof, r, k, n, algorithm, kdf, iterations, expiresInSeconds}`（TTL 默认 120s）。对不存在 / 无链 / 冻结账号也返回同形状随机参数（防枚举）；客户端须**先验 `proof`（HMAC-SHA256）且确认 `k>0`** 才计算链格 |
| POST | `/api/auth/reconfirm` | 需票据 + 当前链格 | 敏感操作再确认：提交 `{purpose, target, otpCode}` 核销一格链值，换取一次性确认凭据 `confirmToken`（绑 `userId` + 用途 + 目标，TTL 120s）。再确认失败**不进登录失败计数**，但独立按 **5 次 / 5 分钟**节流（超限 429） |
| GET | `/api/auth/otp/status` | 需票据 | 查询自己的 OTP 链状态（`enabled` / `enrolled` / `remaining` 剩余格数等） |
| POST | `/api/auth/login/face` | 匿名（凭人脸挑战） | 人脸第二因子：请求体只有一次性挑战 token，**不含画面或特征**（采集在服务端完成），通过后才签发票据 |
| POST | `/api/auth/logout` | 需票据 | 注销当前会话（吊销票据） |
| GET | `/api/auth/transport` | 匿名 | 传输层状态：当前链路是否加密（TLS）、证书主题与到期日。**刻意不做鉴权** —— 状态栏在登录页就要显示，且内容属于公钥信息 |

### 2. 账号与口令（`api/auth`）

| 方法 | 路径 | 鉴权 | 说明 |
|------|------|------|------|
| POST | `/api/auth/register` | 匿名 | 用户注册（校验复杂度与邮箱验证码，服务端以初始口令建链；创建后状态为待审核） |
| POST | `/api/auth/send-email-code` | 匿名 | 发送邮箱验证码（注册与重置口令共用）；对不存在的邮箱返回与真实发信**逐字一致**的响应，防账号枚举 |
| POST | `/api/auth/reset-password` | 匿名（凭邮箱验证码） | 忘记密码：校验邮箱验证码、账号邮箱匹配及状态闸门后，**用新口令重建 OTP 链**并清零失败计数/锁定（不签发会话票据；锁定/冻结/待审核账号拒绝重置） |
| POST | `/api/auth/change-password` | 匿名（凭旧链格） | 修改口令：凭旧口令派生的 `oldOtpCode` + `oldChallengeToken` 证明旧口令知情，服务端以新口令**重建链**、清锁定并吊销全部旧票据；「新旧口令不同」由客户端判定 |

### 3. 人脸识别（`api/auth`）—— 全部为**可选**能力

> 人脸是**账号级可选**的登录第二因子。**不录入人脸的账号（含全部管理员）行为与改造前逐字一致**，
> 照常凭 OTP 口令登录。下面 4 条自助接口都需要本人票据；其中**录入与删除**除票据外还必须携带
> 一次性 `confirmToken`（先经 `/api/auth/reconfirm` 用当前链格换取，服务端核销时才消费）。
> 最后一条（识别画面）是**匿名**的例外，它的凭据是一张一次性挑战，不是票据。

| 方法 | 路径 | 鉴权 | 说明 |
|------|------|------|------|
| GET | `/api/auth/face` | 需票据 | 查询自己的人脸状态（是否已录、模板数、引擎是否就绪）。**只读，不写审计** |
| POST | `/api/auth/face/enroll` | 需票据 + confirmToken | 录入人脸第一步：校验 `confirmToken`（用途 `face-enroll`，绑本人）后签发**一次性**录入挑战 |
| POST | `/api/auth/face/enroll/complete` | 需票据（凭挑战） | 录入人脸第二步：凭挑战完成采集与入库；挑战**用途绑定**，不可挪用于登录 |
| POST | `/api/auth/face/delete` | 需票据 + confirmToken | 删除自己的人脸模板（用途 `face-delete` 的确认凭据；**真删**，不留可复原数据） |
| GET | `/api/auth/face/preview` | 匿名（凭一次性挑战） | 识别画面：返回一帧**由服务端采集、检测并画好框**的 JPEG（状态随 `X-Face-State` / `X-Face-Score` 响应头下发）。门禁绑在挑战上 —— token 过期 / 被消费 / 采集结束即失效；**只出图像，不下发关键点坐标** |

### 4. 纯人脸登录（`api/faceid`）—— 可选的**第二种登录方式**

> 与上一节的第二因子**完全独立**（不同集合、不同特征模型、不同控制器），可同时启用。
> 前 3 条自助接口需要票据，其中**录入与删除都必须携带 `confirmToken`**（经 `/api/auth/reconfirm` 用当前链格换取）；
> 最后一条是**匿名**的登录接口。

| 方法 | 路径 | 鉴权 | 说明 |
|------|------|------|------|
| GET | `/api/faceid/status` | 需票据 | 查询自己的录入状态（模板数 / 可用数 / 模型身份 / 双模型判定阈值）。**只读，不写审计** |
| POST | `/api/faceid/enroll` | 需票据 + confirmToken | 录入：校验 `confirmToken`（用途 `faceid-enroll`）后**单步**采集（本模块无动作挑战），取第一张过闸门的帧入库 |
| POST | `/api/faceid/delete` | 需票据 + confirmToken | 删除自己的人脸模板（用途 `faceid-delete` 的确认凭据；**真删**，不留可复原数据） |
| POST | `/api/faceid/login` | **匿名** | 用户名 + 人脸登录（ArcFace 与 SFace **双模型 AND**）。请求体 `{"username": "..."}`，**不含画面或特征**；失败时回传相似度便于判断是光线还是脸不对 |

### 5. 用户管理（`api/auth`）

| 方法 | 路径 | 鉴权 | 说明 |
|------|------|------|------|
| GET | `/api/auth/users` | 用户管理员 | 获取用户列表（含沉睡候选与受保护标记） |
| GET | `/api/auth/dormant-users` | 用户管理员 | 沉睡账号候选：超过阈值天数未登录、且角色不受保护的账号 |
| POST | `/api/auth/approve` | 用户管理员 | 审核通过待审核用户 |
| POST | `/api/auth/unlock` | 用户管理员 | 手动解锁被锁定的账号，也用于**解除冻结**（`Disabled → Enabled`） |
| POST | `/api/auth/freeze-user` | 用户管理员 | 冻结沉睡账号（置 `Disabled`），**可解冻、绝不删除** |
| POST | `/api/auth/delete-user` | 用户管理员 | 注销账号（按 `CanBeManagedBy` 判定处置范围：Admin 可注销除自己外的任意账号，UserAdmin 只能注销 User/UserAdmin；**不能注销自己**） |
| POST | `/api/auth/create-account` | 管理员 + confirmToken | 创建**普通用户 / 用户管理员 / 审计管理员**（不可建 `Admin`）；**邮箱可选**，`confirmToken` 签发给操作者且 `target` 绑定新用户名（用途 `create-account`） |
| POST | `/api/auth/set-role` | 管理员 + confirmToken | 任免用户角色（含 AuditAdmin），需携带用途 `set-role`、`target` 为目标用户名的 `confirmToken` |
| POST | `/api/auth/reset-face` | 用户管理员 | 重置指定账号的**两套人脸**（第二因子模板 + 纯人脸登录模板），用于本人丢失人脸后的恢复；两条链路各写一条审计（`FACE_TEMPLATE_RESET` / `FACEID_TEMPLATE_RESET`）；复用既有 `CanBeManagedBy` 授权出口（含自我豁免） |
| POST | `/api/auth/batch` | 用户管理员 | **批量处置**：`action` ∈ `approve / unlock / freeze / delete / reset-face / set-role`，`usernames` 为目标列表（上限 **200**）。内部**循环调用上方单条入口**，因此权限、自我豁免、审计语义与单条完全一致；**部分成功是正常结果**，逐条返回 `success / code / message`。业务码：全部处理完 `OK`、有成功有失败 `BATCH_PARTIAL`、一个都没处理 `BATCH_ALL_FAILED`（400）。`set-role` 仅 `Admin` 可用，且通过 `confirmTokens`（目标用户名 → 各自确认凭据的字典）为每个目标单独提供 `confirmToken` |

### 6. 审计日志

| 方法 | 路径 | 鉴权 | 说明 |
|------|------|------|------|
| GET | `/api/audit/logs` | 审计读 | 分页查询审计日志，支持按分片 / 关键词 / 动作 / 结果筛选 |
| GET | `/api/auth/logs` | 审计读 | 兼容旧路径，内部转调同一套分页逻辑 |
| GET | `/api/audit/verify` | 审计读 | 哈希链完整性校验，返回断点序号与所在分片 |
| GET | `/api/audit/shards` | 审计读 | 分片清单与各片规模 |
| GET | `/api/audit/stats` | 审计读 | 概览统计：总数、失败数、篡改告警数 |
| GET | `/api/audit/sod` | 审计读 | 职责分离绕过线索：把「管理员造出审计管理员再借它读日志」还原成可枚举的归因链（见 [角色分离设计](docs/design/ROLE-SEPARATION-DESIGN.md) §4.6） |

> ⚠️ **审计域没有任何写接口**。控制器只暴露上述 6 个 GET（其中 `sod` 是只读推导，不写库），后端不存在删除或修改审计
> 日志的路径；界面上的「重置筛选」只是清空查询条件，与日志本体无关。

### 7. 健康检查（`api/health`）

| 方法 | 路径 | 鉴权 | 说明 |
|------|------|------|------|
| GET | `/api/health` | 匿名 | 服务与审计写入健康度：返回 `status`（`ok` / `degraded`）、累计审计写入失败数 `auditWriteFailures` 与最近失败时间。用于把「审计旁路静默失败」变成可探测信号 |

### 8. 角色与权限模型

角色为**互斥枚举**，避免出现非法权限组合：

| 角色 | 管理用户 | 分配角色 | 读取审计 |
|------|:---:|:---:|:---:|
| `User` | — | — | — |
| `UserAdmin` | 仅普通用户 | — | — |
| `Admin` | ✓ | ✓（含 AuditAdmin） | — |
| `AuditAdmin` | — | — | ✓ |

**职责分离**：`Admin` 能管理用户与分配角色，但**不能读取审计日志**；`AuditAdmin`
能读取审计日志，但**不能管理用户**。两者权限互斥，任何单一角色都无法同时篡改数据与
掩盖痕迹。

**账号创建入口**：建号只有 `Admin` 能做（`UserAdmin` 能管账号但**不能造账号**），
可建 `User` / `UserAdmin` / `AuditAdmin`，**不能建 `Admin`**（不允许管理员自我复制）。
邮箱在创建时**可选**：留空即只凭口令登录（登录标识是用户名、不是邮箱，所以照样能登），
代价是该账号用不了「忘记密码」；填写则登记为已验证，随后即可自助找回密码。

## 十、鲁棒性设计

- 用户名统一转小写并去除首尾空格，避免大小写重复。
- 口令复杂度**由服务端裁决**并留痕：前端不做提交门禁，否则「反复提交弱口令」这类
  安全事件在后端完全看不见。
- 所有写操作均记录审计日志，便于追溯攻击与异常。
- 锁定状态优先于口令校验，确保暴力破解期间即使撞对口令也无法进入。
- 锁定期同时记录墙钟与单调时钟（`Environment.TickCount64`），偏离超过容差时以单调时钟
  为准并写 `CLOCK_ANOMALY` —— 回拨系统时间这条最廉价的绕过路径被堵死且留痕
  （口径：堵死且留痕，不是「不可绕过」）。
- 口令不以任何形式落库：登录与再确认提交的是哈希链上的一格一次性值，服务端只存公开链状态（`r`/`v`/`k` 等），
  链根经 PBKDF2-HMACSHA256 派生以抵御拖库后的离线爆破。历史 BCrypt+pepper 代码仅用于 `--rechain` 迁移工具
  校验遗留 `passwordHash`（pepper 存于本机 DPAPI 保护的文件，已与在线登录解耦）。
- 响应使用统一格式 `{ success, code, message, data }`，前端易于处理。
- 审计日志写入做了异常兜底：日志记录失败不会阻断注册/登录等主流程。
- 数据库中的会话票据只保存哈希（无盐 SHA-256 + Base64Url），明文票据仅在签发时返回一次。
- 防账号枚举：`send-email-code` 对不存在的邮箱返回与真实发信**逐字一致**的响应，
  而审计侧仍如实记为失败。

## 十一、常见问题排查

### 1. 注册总是提示“注册失败”，但看不出原因

第一步先确认**后端是否在运行**（最常见的原因）：

- 在 VS2022 中按 `F5` 启动 `AuthServer`，或命令行执行 `dotnet run`。
- 浏览器访问 `http://localhost:5007/`，打不开就说明后端没跑起来。
- 界面左下角状态栏会实时显示「后端已连接 / 后端未连接」。

前端已把错误分成三类，便于快速定位：

| 提示 | 含义 |
|------|------|
| “无法连接后端服务。请确认 MongoDB 已启动…” | 后端进程没运行，或端口不对 |
| “服务器返回 HTTP 500” | 后端内部异常，查看 VS 输出窗口的异常堆栈 |
| 具体中文提示（如“密码必须至少8位…”） | 业务逻辑正常拦截，按提示修改输入即可 |

### 2. MongoDB 里看不到任何数据

- **MongoDB Compass 只是客户端，不自带数据库服务**，必须另外启动 MongoDB Server，
  默认监听 `127.0.0.1:27017`。
- 数据库名为 `AuthBaselineDb`，集合为 `Users`、`Sessions`、`EmailCodes`、
  `AuditLogs_yyyyMM`（按月分片）与 `AuditChainHeads`。
- 只有后端成功启动并收到请求后才会写入数据。首次启动会自动建唯一索引并预置管理员 `admin`
  （`MongoDbService` 是**懒构造**：迁移发生在第一个真正触库的请求上）。
- Compass 里看不到时，点一下刷新按钮。

### 3. 已知坑：审计日志字段必须是 string

`AuditLog` 的 `request` / `response` 字段若声明为 `object`，MongoDB 的
`ObjectSerializer` 会拒绝序列化 `ApiResponse<T>` 这类自定义类型，抛出
`BsonSerializationException`，导致**整个请求返回 500**。

典型症状：用户数据其实已经写进 `Users` 集合，但接口返回 500，前端只能显示兜底的“注册失败”。

本项目已改为 `string`（写入前用 `JsonSerializer.Serialize` 序列化成 JSON 字符串），
并对日志写入加了 try-catch —— 审计日志属于旁路记录，失败绝不能拖垮主流程。

### 4. 所有接口都返回 500，且响应体是空的

最常见的原因是**数据库里的用户文档带了当前版本不认识的字段**：C# 驱动的模型绑定遇到
未知字段会抛 `FormatException`（不忽略），于是在管理员种子阶段就失败，
连不需要鉴权的 `/api/auth/transport` 也会 500。

典型触发场景：换了新版本的库，却还在跑旧版编译产物。**处置方式是重新发布并
安装当前版本**，不要靠改库去迁就旧二进制。

### 5. 端口被占用

若 `5007` 被占用，修改 `AuthServer/Properties/launchSettings.json` 中的
`applicationUrl` 即可。

### 6. 实测记录

以下流程已用 curl 实测全部通过：

| 场景 | 结果 |
|------|------|
| 注册合规密码 | 200，状态 `Pending` |
| 注册弱密码 `123` | 400，`WEAK_PASSWORD` |
| 未审核账号登录 | 401，`PENDING_APPROVAL` |
| 管理员登录 / 审核通过 | 200，状态转 `Enabled` |
| 连续 3 次错误密码 | 401，锁定并写入 `lockoutEnd` |
| **锁定期间提交正确凭据** | 401，`ACCOUNT_LOCKED`（锁定优先于凭据校验） |
| 管理员解锁 | 200，`Locked → Enabled`，失败次数清零 |
| 修改密码 | 200，旧密码立即失效 |
| 审计日志落库 | 含 `statusBefore/After`、`operatorId`、时间戳 |

### 7. 纯人脸登录提示「引擎不可用」

先看 `AuthServer/face-models/` 里有没有 `face_recognition_arcface_w600k_r50.onnx` ——
这个权重**不入库**（174 MB，许可仅限非商业研究），需按该目录下 `README.md` 自行下载并核对 sha256。

缺文件时：`/api/faceid/status` 报 `engineReady=false`，登录与录入一律 **503（fail closed）**；
而**人脸第二因子仍然可用**（它用 SFace，已随仓库提供）。这是两个模块刻意不共用的结果，不是故障。

## 十二、贡献指南

欢迎 issue 与 pull request。

**报告问题**：请附上复现步骤、期望行为与实际行为，以及环境信息（.NET 版本、MongoDB
版本、是否桌面端）。与审计链、口令存储或传输层相关的现象，请一并给出对应的审计
`reasonCode` 或错误码。

**提交代码**：

1. Fork 本仓库并从 `main` 切出特性分支（如 `feat/session-rotation`）。
2. 一个提交聚焦一件事，提交信息使用 Conventional Commits 前缀
   （`feat` / `fix` / `docs` / `test` / `chore`），并在正文说明动机与影响面。
3. 改动涉及前端时，请用 `python tools/build_all.py frontend` 构建并确认两条产物链路
   逐字节一致；涉及接口或权限模型时，请跑一遍 `tools/` 下对应的验证脚本。
4. 发起 PR，描述变更内容、验证方式与已知限制。

**安全漏洞**：请勿通过公开 issue 披露。审计链、口令存储、传输层与权限模型均属于
安全敏感面，请私下联系维护者并给出一段可复现的说明。

## 十三、许可证

本项目基于 [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) 发布，版权所有 (c) 2026 Ruiyan Diao。
该协议在 MIT 条款基础上，将 Anthropic, PBC 及其关联方排除在授权范围之外（详见 LICENSE 第 2 节）。
