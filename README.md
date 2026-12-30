# ChunkVisa Core v1.0.0

**Zero-Trust Cross-Proxy Signed Transfer & Server Federation for Minecraft 1.20.5–26.4.1**
**零信任跨代理签名传送与多服联邦系统（支持 Paper 1.20.5–26.4.1 & Velocity 3.3/3.4+）**

**License: MIT** · **Java: 21 & 25** · **Paper: 1.20.5–26.4.1** · **Velocity: 3.3 / 3.4+** · **i18n: 9 Bundled Languages + Auto**

---

## Why ChunkVisa? / 为什么需要 ChunkVisa？

Modern Minecraft (`1.20.5+`, protocol `>= 766`) introduced native `Transfer` and `Cookie` packets, enabling players to hop seamlessly between completely separate servers or Velocity proxies. However, turning on `accepts-transfers = true` without cryptographic verification creates two operational problems:

1. **Unauthenticated Transfer Ingress**: Any external server can trigger a client transfer straight into your `accepts-transfers = true` endpoint without proving where the player came from or whether they passed your departure gates.
2. **Symmetric Secret Blast Radius**: Traditional multi-proxy bridges often share a single symmetric `forwarding.secret` across communities or regions—if one node leaks, every connected server is compromised.

**ChunkVisa Core** solves both using **asymmetric Ed25519 transfer tickets** carried inside Minecraft's native transfer cookies:
- **Zero shared secrets**: Issuers keep their private Ed25519 key locally; partner Velocity verifiers only import the public key.
- **Same-tick JIT issuance**: Paper issuers sign a short-lived (default `15s`, hard cap `30s`) binary ticket and invoke `player.storeCookie(...)` + `player.transfer(...)` atomically in the same server tick.
- **Login-state Netty verification**: Velocity verifiers fetch the HMAC-derived cookie (`0x05` / `0x04`) *before* Login completes, validating signature, domain separation tag, audience, virtual host/port, username, optional subnet hash, federation policy, and atomic one-time nonce consumption.
- **Safe by default (`MOJANG_STRICT`)**: Preserves full Mojang online-mode verification out of the box, while adding trust tiers (`SELF`, `ALLY`, `GUEST`), per-issuer visitor quotas, scheduled open windows, and OP-escalation sandboxing.

---

## Architecture Overview / 架构概览

```text
+----------------------------------+          +--------------------------------------------+
|   Server A (Paper 1.20.5-26.4.1) |          |   Server B (Velocity 3.3/3.4+ Verifier)    |
|   ChunkVisa Paper Issuer         |          |   accepts-transfers = true                 |
|                                  |          |                                            |
| 1. Gate checks (perm/group/cd)   |          | 4. Login-state Cookie Request (0x05)       |
| 2. Sign V1 binary ticket (Ed25519|          |    key = chunkvisa:tk_<HMAC(pub, aud)>     |
|    DST + 15s TTL + 16B nonce)    |          | 5. Receive Cookie Response (0x04)          |
| 3. Same-tick atomic dispatch:    |          | 6. Verify Ed25519 + aud + vhost + subnet   |
|    storeCookie() -> transfer()   |          | 7. Atomic consumeOnce(nonce) (fail-closed) |
+----------------+-----------------+          | 8. Policy gates (quota, tier, schedule)    |
                 |                            +---------------------+----------------------+
                 | Client reconnects with                           |
                 | Transfer Intent + Cookie                         | Standard Velocity
                 +------------------------------------------------->| forwarding to own
                                                                    | isolated backends
                                                                    v
                                              +--------------------------------------------+
                                              |   Server B Backend (Paper 1.20.5-26.4.1)   |
                                              |   ChunkVisa Receiver Companion (optional)  |
                                              |   - server.properties startup diagnostics  |
                                              |   - Auto-deop unexpected prefixed visitors |
                                              +--------------------------------------------+
```

---

## Compatibility Matrix / 兼容性矩阵

`ChunkVisa-Paper-1.0.0.jar` declares `api-version: '1.20.5'` and targets Java 21 bytecode (`--release 21`, classfile major `65`) with zero NMS, zero CraftBukkit, and zero version-locked internals.

| Component | Supported Versions | Java Runtime | Role & Notes |
| :--- | :--- | :--- | :--- |
| **Paper / Purpur** | `1.20.5 – 1.20.6`, `1.21.0 – 1.21.11`, `26.4.1` | Java 21 & Java 25 | Issuer (`ISSUER`), Receiver Guard (`RECEIVER`), or both (`DUAL`). Uses public Bukkit/Paper `Player#storeCookie` + `Player#transfer` API (`1.20.5+`). |
| **Velocity** | `3.3.0+` & `3.4.0+` | Java 21 & Java 25 | Zero-trust Login-state Verifier + JIT `/cvisa return` signer (`accepts-transfers = true` in `velocity.toml`). |
| **Java Clients** | `1.20.5 – 26.4.1` (Protocol `>= 766`) | — | Full native signed transfer cookie flow (`storeCookie` + `transfer`). |
| **Legacy Java Clients** | `<= 1.20.4` (Protocol `< 766`) | — | Detected via native `Player#getProtocolVersion()` + optional zero-import `ViaVersion` reflection; displays localized direct-connect guidance instead of disconnecting. |
| **Bedrock / Geyser / Floodgate** | All Geyser/Floodgate versions | — | Detected via optional zero-import `FloodgateApi` `MethodHandle` bridge; never invokes raw Java transfer packets, showing configured `bedrock-host:bedrock-port` guidance instead. |

---

## Bundled Localization (9 Languages + Auto) / 内置 9 国语言

ChunkVisa ships with **9 built-in Minecraft server localizations** (`resources/lang/*.yml`) with 100% key and `{placeholder}` parity, verified in automated self-tests:

| Locale Code | Language | Support |
| :--- | :--- | :--- |
| `auto` | Automatic JVM locale detection | `zh_TW`/`zh_HK`/`zh_MO`/`zh-Hant` -> `zh_TW`, `zh*` -> `zh_CN`, `ja*` -> `ja_JP`, `ko*` -> `ko_KR`, `es*` -> `es_ES`, `pt*` -> `pt_BR`, `ru*` -> `ru_RU`, `de*` -> `de_DE`, else `en_US` |
| `en_US` | English | Default bundled language |
| `zh_CN` | 简体中文 (Simplified Chinese) | Bundled |
| `zh_TW` | 繁體中文 (Traditional Chinese) | Bundled |
| `ja_JP` | 日本語 (Japanese) | Bundled |
| `ko_KR` | 한국어 (Korean) | Bundled |
| `es_ES` | Español (Spanish) | Bundled |
| `pt_BR` | Português (Brazilian Portuguese) | Bundled |
| `ru_RU` | Русский (Russian) | Bundled |
| `de_DE` | Deutsch (German) | Bundled |

On first startup, all 9 default YAML files are non-destructively extracted into `plugins/ChunkVisa/lang/` (Paper) and `plugins/chunkvisa/lang/` (Velocity). Existing operator edits are never overwritten and layer cleanly over the bundled defaults.

---

## 3-Minute Quickstart / 3 分钟快速上手

### Requirements
- **Java 21 or Java 25** (uses JDK standard library Ed25519 — JEP 339, zero external crypto JARs)
- **Paper / Purpur `1.20.5 – 26.4.1`** (Issuer / Receiver Companion)
- **Velocity `3.3 / 3.4+`** (Verifier with `accepts-transfers = true` in `velocity.toml`)

### Step 1 — Pick a Ready-to-Use Preset / 选择预设模板
Copy the matching `issuer_config.yml` and `verifier_config.yml` from `presets/`:

| Preset | Topology | Best For |
| :--- | :--- | :--- |
| [01_oneway_stealth_bridge](presets/01_oneway_stealth_bridge/README.md) | One-Way Bridge (`A -> B`) | Sending hub players to a partner showcase/event server without sharing `forwarding.secret` |
| [02_bidirectional_paired](presets/02_bidirectional_paired/README.md) | Bidirectional Pair (`A <-> B`) | Two sister communities visiting each other with `/cvisa go` and `/cvisa return` |
| [03_multiserver_group_mesh](presets/03_multiserver_group_mesh/README.md) | Multi-Server Group Mesh | Regional hubs, round-robin server groups, permission-group gates, and scheduled partner events |

### Step 2 — Generate Asymmetric Ed25519 Keys / 生成非对称密钥
1. Drop `ChunkVisa-Paper-1.0.0.jar` into your Paper server's `plugins/` folder and start the server (auto-generates `plugins/ChunkVisa/keys/issuer_ed25519.key` + `.pub` on first boot), or run `/cvisa keygen`.
2. Copy the printed `public-key-ed25519` Base64 string (never share the `.key` private file).

### Step 3 — Trust the Public Key on Velocity / 在 Velocity 校验端信任公钥
1. Drop `ChunkVisa-Velocity-1.0.0.jar` into Velocity's `plugins/` folder and enable `accepts-transfers = true` in `velocity.toml`.
2. Paste the issuer's `public-key-ed25519` under `issuers:` in `plugins/chunkvisa/config.yml`, ensuring `server-id` matches the issuer's `target-aud`.
3. Restart or reload both servers, then run `/cvisa go <target|group>` in-game!

---

## Commands & Permissions (Paper & Velocity) / 命令与权限

| Command | Platform | Permission | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `/cvisa go <target\|group>` | Paper | `chunkvisa.go` | `true` | Player-initiated JIT signed transfer (supports round-robin server groups) |
| `/cvisa groups` | Paper / Velocity | `chunkvisa.go` / `chunkvisa.admin` | `true` / `op` | Lists accessible transfer targets & server groups |
| `/cvisa send <player> <target\|group>` | Paper | `chunkvisa.admin` | `op` | Console/admin/portal hook (works with portals, NPCs, pressure plates, `ChunkSlate`) |
| `/cvisa return` | Velocity | Federated session | `true` | Issues a JIT signed return ticket back to the player's originating partner proxy |
| `/cvisa visitors` | Velocity | `chunkvisa.admin` | `op` | Lists active verified federated visitor sessions by issuer |
| `/cvisa keygen [--force]` | Paper / Velocity | `chunkvisa.admin` | `op` | Generates Ed25519 keypair and prints copy-paste YAML trust snippet |
| `/cvisa status` | Paper / Velocity | `chunkvisa.admin` | `op` | Displays mode, issuer/server ID, `kid` fingerprint, active nonces, and receiver guard status |
| `/cvisa reload` | Paper / Velocity | `chunkvisa.admin` | `op` | Reloads `config.yml`, Ed25519 keys, and localization bundle cleanly |

**Optional group whitelist permission**: When a target configures `allowed-player-groups: [builders]`, players must hold `chunkvisa.group.builders`.

**Dual-stack command aliases**: When running behind Velocity, Velocity automatically forwards `/cvisa go`, `/cvisa send`, and non-admin `/cvisa groups` to Paper. The Paper aliases `/cvgo` and `/pvisa` always target Paper directly.

---

## Store Listings & Protocol Documentation / 商店文案与协议文档

- [PROTOCOL_SPEC.md](PROTOCOL_SPEC.md) — Normative Binary Wire Format V1, Ed25519 domain separation, and anti-replay contract
- [docs/STORE_LISTING_EN.md](docs/STORE_LISTING_EN.md) — Public launch listing for Modrinth, Polymart, SpigotMC & BuiltByBit
- [docs/STORE_LISTING_ZH.md](docs/STORE_LISTING_ZH.md) — 中文社区与群组服上架文案（MineBBS 等平台可直接粘贴）
- [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) — CompileOnly dependency & licensing boundaries

---

## License & Dependency Boundary / 开源协议与依赖边界

- Licensed under the **MIT License** ([LICENSE](LICENSE)).
- **Zero bundled/shaded GPL-3.0 dependencies**: Release JARs never shade or bundle Paper classes, `velocity-proxy` internals, `ViaVersion`, `PlaceholderAPI`, `PacketEvents`, `CraftBukkit`, or `net.minecraft.*`. `chunkvisa-paper` compiles strictly against host-provided `io.papermc.paper:paper-api` (`GPL-3.0-only` upstream) as a `compileOnly` public Bukkit/Paper API boundary. Optional integrations (`FloodgateApi`, `ViaVersion`) are resolved strictly via runtime `Class.forName` + `MethodHandle` bridges.

---

> **Disclaimer**: NOT AN OFFICIAL MINECRAFT PRODUCT. NOT APPROVED BY OR ASSOCIATED WITH MOJANG OR MICROSOFT.  
> **免责声明**：本产品非 Minecraft 官方产品，未获 Mojang 或 Microsoft 批准，亦与 Mojang 或 Microsoft 无关联。
