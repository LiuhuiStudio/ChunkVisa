# ChunkVisa Core v1.0.0 — 零信任跨代理签名传送与多服联邦系统

> **基于非对称 Ed25519 与原版 1.20.5+ Transfer Cookie 的跨群组服/跨 Velocity 安全传送插件：零共享密钥、零 NMS、原生支持 Paper 1.20.5–26.4.1 & Velocity 3.3/3.4+，内置 9 国语言开箱即用。**

**开源协议：MIT** · **支持版本：Minecraft 1.20.5–26.4.1** · **平台：Paper | Purpur | Velocity** · **运行时：Java 21 & 25** · **语言：内置 9 国语言 + 自动识别**

---

## 为什么群组服和合作服需要 ChunkVisa？

Minecraft `1.20.5+`（协议号 `>= 766`）原生引入了 `Transfer` 跨服传送与 `Cookie` 数据包，让玩家无需退回多人游戏列表即可在两套完全独立的服务器或 Velocity 代理之间直连切换。

但直接把 Velocity 或 Paper 的 `accepts-transfers = true` 打开，很快就会遇到两个现实运维难题：

1. **无鉴权传送入口暴露**：只要开了 `accepts-transfers = true`，互联网上任意第三方服务器都可以把玩家直接 `transfer` 进你的入口，你既无法验证玩家是否真的来自合作服，也无法确认对方是否通过了你的准入条件。
2. **共享对称密钥风险太大**：传统跨节点桥接常常把同一份对称 `forwarding.secret` 分发给多个合作服或分区分组；一旦任意一个合作节点配置泄漏，整张网络的后端信任边界就会同时失守。

**ChunkVisa Core** 利用 **非对称 Ed25519 数字签名 + Minecraft 原生 Transfer Cookie** 彻底解决这两个问题：

- **零共享秘密**：签发端（Paper）私钥永远只留在本地（`0600` 权限保护）；合作方校验端（Velocity）只需配置一段 Base64 公钥，哪怕校验端泄露也绝对无法伪造任何签发票据。
- **同 Tick 原子签发（JIT）**：玩家触发 `/cvisa go` 或传送门执行 `/cvisa send` 时，Paper 在同一主线程 Tick 内即时签发短生命周期票据（默认 `15 秒`，硬上限 `30 秒`），紧接着连续下发 `player.storeCookie(...)` 与 `player.transfer(...)`。
- **Login 阶段原生 Netty 校验**：Velocity 校验端在玩家 **Login 阶段**（尚未进入后端服）就通过原生 Cookie 请求/响应帧（`0x05` / `0x04`）完成验签与准入裁决，并经 Netty `PARANOID` 最高级别内存泄漏检测验证零泄漏。
- **防重放满载安全拒入**：每张票据携带 128-bit 密码学随机 Nonce，一次核销即失效；防重放缓存永不提前驱逐未过期记录，触达上限自动安全拒入（Fail-Closed）。

---

## 核心特性一览

### 1. 非对称零信任安全架构
- **纯 JDK 21 原生 Ed25519（JEP 339）**：无需外挂任何第三方加解密 JAR，内置 29 字节固定 ASCII 域分离标签（`CHUNKVISA-TRANSFER-TICKET-V1\0`），杜绝跨协议签名复用。
- **按节点对派生的 Cookie Key**：基于 `HMAC-SHA256(issuerPublicKey, targetAud)` 生成 `chunkvisa:tk_<16位hex>`，多个合作服互访绝不互相覆盖客户端 Cookie。
- **严格校验顺序防侧信道**：先验 Ed25519 签名再查过期时间、目标 `server-id`、连接主机/端口、用户名、以及可选网段指纹（支持 `NONE` / IPv4 `/24` + IPv6 `/64` / `STRICT_IP`，并处理 IPv4-mapped IPv6 一致性）。

### 2. 默认正版安全 + 细粒度联邦治理
- **默认 `MOJANG_STRICT` 严格模式**：所有默认配置与预设模板出厂均启用 `MOJANG_STRICT`，保留完整的 Mojang 正版在线认证，同时叠加签名来源校验、信任等级（`SELF` / `ALLY` / `GUEST`）、访客配额与定时开放控制。
- **可控的合作服治理能力**：
  - 按合作服独立限制并发访客人数（`max-concurrent-visitors`）
  - 支持按星期与时段配置开放窗口（如 `Sat 16:00-23:59 UTC`）
  - 指定到站自动落入的合作访客专用后端（`target-backend-server`）
  - 支持双向友好互联与 `/cvisa return` 签名回程，一键安全返回原服
- **接收端 OP 提权防护（`PaperReceiverGuard`）**：可选在后端 Paper 上启用轻量伴随护栏，启动时自动只读巡检 `server.properties`（`accepts-transfers` / `enforce-secure-profile`），并在玩家进服时自动撤销带联邦前缀访客的意外 OP 权限（白名单除外）。
- **私有自建集群委托会话双锁机制**：针对自建私服联邦场景提供的 `FEDERATED_DELEGATED` 模式默认硬锁定，必须管理员显式开启 `operator-eula-compliance-confirmed: true` 双锁确认后方可启用，并强制启用命名空间 UUIDv5 隔离、16 字符确定性前缀截断（默认 `~`，避开 Floodgate 的 `.`）、`ops.json` 与正版用户名防撞车保护。

### 3. 群组服高频实用能力与多端兼容
- **声明式服务器分组与轮询分发**：将多个活动服/建筑服编入 `groups`，玩家输入 `/cvisa go event-servers` 即可自动轮询分流；也可通过 `/cvisa send <玩家> <目标|分组>` 轻松对接传送门、NPC、菜单插件或 `ChunkSlate`。
- **权限组白名单与防刷冷却**：支持按 `chunkvisa.group.<组名>` 控制不同玩家组可访问的跨服目标，并内置独立离境冷却时间。
- **低版本 Java 客户端友好兜底**：通过 Paper 原生协议号检测 + 零依赖反射桥接 `ViaVersion`，识别低于 `1.20.5`（协议号 `< 766`）的客户端时不会把玩家踢下线，而是给出清晰的本地化直连提示。
- **基岩版 / Geyser / Floodgate 零依赖兼容**：通过零导入 `MethodHandle` 反射自动识别 Floodgate 会话，绝不向基岩版玩家误发 Java 传送包；配置 `bedrock-host:bedrock-port` 后会自动提示基岩版直连地址。

---

## 多版本与运行环境兼容矩阵

全模块采用 `--release 21 -Werror` 编译（Java 21 字节码 `major=65`），Paper 端声明 `api-version: '1.20.5'`，零 NMS、零 CraftBukkit、零 `velocity-proxy` 内部类依赖，一份 JAR 跨版本通用：

| 平台 / 端侧 | 支持版本范围 | Java 运行时 | 角色与说明 |
| :--- | :--- | :--- | :--- |
| **Paper / Purpur** | `1.20.5 – 1.20.6`、`1.21.0 – 1.21.11`、`26.4.1` | Java 21 & Java 25 | 支持 `ISSUER`（签发端）、`RECEIVER`（接收端护栏）、`DUAL`（双向一体）三种模式 |
| **Velocity** | `3.3.0+` & `3.4.0+` | Java 21 & Java 25 | Login 阶段零信任校验端 + `/cvisa return` 签名回程端（需开启 `accepts-transfers = true`） |
| **Java 客户端** | `1.20.5 – 26.4.1`（协议号 `>= 766`） | — | 完整支持原生签名 Cookie 跨服传送 |
| **低版本 Java / 基岩版** | Java `<= 1.20.4` / Geyser + Floodgate | — | 自动识别并弹出本地化直连引导，无需额外前置依赖 |

---

## 内置 9 国语言 + `locale: auto` 自动识别

开箱内置 **9 套完整本地化语言包**（100% 键名与占位符一致性自检通过，使用 Adventure MiniMessage 富文本格式）：

- `auto` — 自动根据服务器 JVM 系统区域选择语言（`zh_TW`/`zh_HK`/`zh_MO`/`zh-Hant` -> `zh_TW`，其他 `zh*` -> `zh_CN`，`ja*` -> `ja_JP`，`ko*` -> `ko_KR`，`es*` -> `es_ES`，`pt*` -> `pt_BR`，`ru*` -> `ru_RU`，`de*` -> `de_DE`，其余回落 `en_US`）
- `zh_CN`（简体中文）· `zh_TW`（繁體中文）· `en_US`（English）· `ja_JP`（日本語）· `ko_KR`（한국어）· `es_ES`（Español）· `pt_BR`（Português）· `ru_RU`（Русский）· `de_DE`（Deutsch）

首次启动会自动将 9 份默认语言文件无损释放到 `plugins/ChunkVisa/lang/`（Paper）与 `plugins/chunkvisa/lang/`（Velocity），已修改的自定义文案绝不会被覆盖。

---

## 3 分钟快速部署

1. **放入插件 JAR**：
   - 将 `ChunkVisa-Paper-1.0.0.jar` 放入源服务器（Paper/Purpur）的 `plugins/` 目录。
   - 将 `ChunkVisa-Velocity-1.0.0.jar` 放入目标代理（Velocity）的 `plugins/` 目录，并在 `velocity.toml` 中将 `accepts-transfers = true` 打开。
2. **生成非对称 Ed25519 密钥**：
   - 启动 Paper（首次启动自动生成密钥对）或执行 `/cvisa keygen`。
   - 复制控制台打印出的 `public-key-ed25519` Base64 公钥字符串（**切勿外传 `.key` 私钥文件**）。
3. **在 Velocity 端粘贴公钥信任**：
   - 打开 `plugins/chunkvisa/config.yml`，把公钥粘贴到 `issuers:` 下，并确认 `server-id` 与 Paper 端目标配置里的 `target-aud` 一致。
   - 两端分别执行 `/cvisa reload`，进服输入 `/cvisa go <目标|分组>` 即可体验签名跨服！

**随包附带 3 套开箱即用的拓扑配置预设（`presets/`）**：
- `01_oneway_stealth_bridge` — 单向展示/活动服桥接（大厅 -> 合作活动服）
- `02_bidirectional_paired` — 双服姐妹社区双向互访（`/cvisa go` 出发 + `/cvisa return` 签名回程）
- `03_multiserver_group_mesh` — 多区分组轮询网（权限组准入、并发配额、定时活动开放窗口）

---

## 指令与权限速查

| 指令 | 生效端 | 权限节点 | 默认权限 | 功能说明 |
| :--- | :--- | :--- | :--- | :--- |
| `/cvisa go <目标\|分组>` | Paper | `chunkvisa.go` | `true` | 玩家主动触发签名跨服（支持分组自动轮询） |
| `/cvisa groups` | Paper / Velocity | `chunkvisa.go` / `chunkvisa.admin` | `true` / `op` | 查看当前可前往的跨服目标与服务器组 |
| `/cvisa send <玩家> <目标\|分组>` | Paper | `chunkvisa.admin` | `op` | 后台/管理员/传送门/NPC/菜单触发签名传送 |
| `/cvisa return` | Velocity | 活跃联邦访客 | `true` | 签发回程票据并返回来源合作服 |
| `/cvisa visitors` | Velocity | `chunkvisa.admin` | `op` | 查看当前在线的已验证联邦访客列表 |
| `/cvisa keygen [--force]` | Paper / Velocity | `chunkvisa.admin` | `op` | 生成或轮换 Ed25519 密钥并输出 YAML 片段 |
| `/cvisa status` | Paper / Velocity | `chunkvisa.admin` | `op` | 查看运行模式、节点 ID、`kid` 指纹、活跃防重放数等 |
| `/cvisa reload` | Paper / Velocity | `chunkvisa.admin` | `op` | 热重载配置、Ed25519 密钥与多语言文件 |

*双端命令提示*：当 Paper 运行在 Velocity 后方时，Velocity 会自动将 `/cvisa go`、`/cvisa send` 和普通玩家的 `/cvisa groups` 透传给 Paper；直接使用 Paper 别名 `/cvgo` 或 `/pvisa` 则始终直达 Paper。

---

## 开源协议与工程透明度

- **MIT 开源协议**：源码与二进制协议规范（`PROTOCOL_SPEC.md`）完整公开，方便群组服主自行审计。
- **零内置 GPL / 零 NMS / 零侵入**：发行 JAR 不打包任何第三方 GPL 依赖，不依赖 `net.minecraft.*`、`CraftBukkit` 或 `velocity-proxy` 内部类；可选的 `ViaVersion` / `Floodgate` 仅在运行时通过反射安全探测。
- **7 道自动化构建审计门禁**：每次发版均通过静态合规扫描、Java 21 零警告编译、`jdeps` + 常量池字节码审计以及 Netty `PARANOID` 零泄漏安全自测。

---

## 常见问题（FAQ）

**Q：两个群组服互联需要共享各自的 `forwarding.secret` 吗？**
不需要。每个 Velocity 代理继续独占管理自己的 `forwarding.secret` 与后端节点，跨服信任完全只依赖 Ed25519 公钥。

**Q：安装后会影响原有的 Mojang 正版验证机制吗？**
不会。默认策略为 `MOJANG_STRICT`，保留完整的 Mojang 正版在线校验，同时为你补齐原版 `accepts-transfers` 缺失的来源验签、访客配额、开放时间与防重放保护。

**Q：1.20.4 老版本客户端或基岩版（Geyser / Floodgate）玩家点击传送门会报错掉线吗？**
不会。插件会自动识别低版本协议号与基岩版会话，安全跳过原版 Java 传送包，并向玩家发送清晰的中文（或对应语种）直连引导提示。

**Q：一份 JAR 能在 Paper 1.20.5、1.21.4、1.21.11 和 26.4.1（Java 25）上通用吗？**
可以。`ChunkVisa-Paper-1.0.0.jar` 采用 `api-version: '1.20.5'` 与 Java 21 字节码编译，仅调用 Paper `1.20.5+` 公开稳定的 `storeCookie` / `transfer` API，在 Java 21 和 Java 25 环境下均可直接运行。

---

> **免责声明**：本产品非 Minecraft 官方产品，未获 Mojang 或 Microsoft 批准，亦与 Mojang 或 Microsoft 无关联。
