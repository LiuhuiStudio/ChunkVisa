# ChunkVisa Core v1.0.0 — Zero-Trust Cross-Proxy Signed Transfers & Server Federation

> **Cryptographically verified Minecraft 1.20.5–26.4.1 transfers across independent Paper servers and Velocity proxies — with zero shared secrets, zero NMS, and 9 built-in languages.**

**License: MIT** · **Minecraft: 1.20.5–26.4.1** · **Platforms: Paper | Purpur | Velocity** · **Java: 21 & 25** · **i18n: 9 Bundled Languages + Auto**

---

## Why ChunkVisa?

Minecraft `1.20.5+` introduced native `Transfer` and `Cookie` packets, letting players travel seamlessly between completely separate servers and Velocity proxies without leaving the game.

Enabling `accepts-transfers = true` without cryptographic verification, however, exposes two major security and operations gaps:

1. **Open Transfer Ingress**: Any external server on the internet can transfer arbitrary players straight into your `accepts-transfers = true` proxy without proving where the player came from or whether they passed your departure checks.
2. **Symmetric Secret Blast Radius**: Linking regional proxies or partner communities by sharing a single `forwarding.secret` means one compromised node exposes every connected network.

**ChunkVisa Core** eliminates both risks using **asymmetric Ed25519 transfer tickets** embedded inside native Minecraft `1.20.5+` transfer cookies:

- **Zero Shared Secrets**: Each issuer keeps its Ed25519 private key strictly local (`0600`). Partner Velocity verifiers only import the Base64 public key.
- **Same-Tick Atomic JIT Issuance**: On Paper, `/cvisa go` and `/cvisa send` mint a short-lived (`1–30s`, default `15s`) signed binary ticket and dispatch `player.storeCookie(...)` + `player.transfer(...)` back-to-back in the exact same server tick.
- **Pre-Login Netty Cookie Verification**: On Velocity, ChunkVisa fetches and verifies the HMAC-derived cookie (`0x05` / `0x04`) during the **Login** state *before* authentication finishes or backend routing begins—tested with zero ByteBuf leaks under Netty's `PARANOID` detector.
- **Fail-Closed Anti-Replay Guard**: Every ticket carries a 128-bit CSPRNG nonce consumed atomically until expiry. Unexpired nonces are never evicted; if the replay store reaches capacity, the verifier fails closed rather than weakening security.

---

## Key Features

### Cryptographic Zero-Trust Federation
- **JDK Standard Ed25519 (JEP 339)**: Zero external cryptography libraries, zero reflection hacks on crypto providers, and an explicit 29-byte ASCII domain separation tag (`CHUNKVISA-TRANSFER-TICKET-V1\0`).
- **Deterministic Per-Pair Cookie Keys**: Derives `chunkvisa:tk_<HMAC-SHA256(pubKey, targetAud)>` so multiple issuers and partner networks never overwrite each other's client cookies.
- **Full Binding Verification**: Validates Ed25519 signature first (preventing oracle leaks), then enforces issuer trust/revocation, clock-skew-bounded TTL (`<= 5s` skew), audience (`server-id`), canonical virtual host/port, username, and optional IP subnet binding (`NONE`, `SUBNET_V4_24_V6_64`, or `STRICT_IP` with IPv4-mapped IPv6 parity).

### Safe-by-Default Governance & Sandboxing
- **`MOJANG_STRICT` Default Policy**: Every preset and fresh install preserves full Mojang online-mode authentication on arrival while enforcing signed origin verification, trust tiers (`SELF`, `ALLY`, `GUEST`), visitor quotas, and schedules.
- **Granular Federation Controls**: Configure per-issuer concurrent visitor caps (`max-concurrent-visitors`), UTC/timezone scheduled open windows (including day-of-week specs like `Sat 16:00-23:59 UTC`), source group whitelists, and backend routing (`target-backend-server`).
- **Bidirectional `/cvisa return`**: Visitors arriving from an authorized partner network can return seamlessly with a freshly signed Velocity return ticket.
- **Receiver Companion OP Sandbox (`PaperReceiverGuard`)**: Optional backend companion runs read-only `server.properties` diagnostics on startup and automatically revokes unexpected OP status from prefixed federated visitors unless explicitly allowlisted.
- **Private-Network Delegated Sessions (Double-Locked)**: Optional `FEDERATED_DELEGATED` mode for self-hosted private networks stays hard-locked until `operator-eula-compliance-confirmed: true` is explicitly set, enforcing deterministic namespace UUIDv5 isolation, 16-character prefixed usernames (`~`), `ops.json` / online-mode collision protection, and strict MiniMessage sanitization.

### Server Groups, Portals & Multi-Client Gracefulness
- **Declarative Server Groups & Round-Robin**: Group backend hubs (`event-servers`, `creative-ring`, `partner-hubs`) and route players with `/cvisa go <group>` or hook portals, NPCs, pressure plates, and command panels via `/cvisa send <player> <target|group>`.
- **Permission-Group Gating**: Gate specific targets to permission groups (`chunkvisa.group.<name>`) with per-player departure cooldowns.
- **Legacy Java (`<= 1.20.4`) Fallback**: Uses native `Player#getProtocolVersion()` plus an optional zero-import `ViaVersion` `MethodHandle` bridge to show a clean localized direct-connect guide instead of kicking older clients.
- **Bedrock / Geyser / Floodgate Fallback**: Uses an optional zero-import `FloodgateApi` `MethodHandle` bridge so Bedrock players never receive raw Java transfer packets and instead get guided to your configured `bedrock-host:bedrock-port`.

---

## Multi-Version Compatibility Matrix

Built with `--release 21 -Werror` (Java 21 bytecode, major `65`), `api-version: '1.20.5'`, zero NMS, zero CraftBukkit, and zero `velocity-proxy` internals.

| Platform | Supported Versions | Java Runtime | Verified Role |
| :--- | :--- | :--- | :--- |
| **Paper / Purpur** | `1.20.5`, `1.20.6`, `1.21.0 – 1.21.11`, `26.4.1` | Java 21 & Java 25 | Issuer (`ISSUER`), Receiver Companion (`RECEIVER`), or Dual (`DUAL`) |
| **Velocity** | `3.3.0+` & `3.4.0+` | Java 21 & Java 25 | Login-state Verifier & JIT `/cvisa return` Signer (`accepts-transfers = true`) |
| **Java Clients** | `1.20.5 – 26.4.1` (Protocol `>= 766`) | — | Full native signed transfer cookie flow |
| **Older Java & Bedrock** | Java `<= 1.20.4` / Geyser + Floodgate | — | Graceful localized fallback guidance (zero hard dependencies) |

---

## 9 Bundled Languages + `locale: auto`

ChunkVisa ships with **9 complete, Minecraft-native localizations** out of the box—every file automatically extracted to `lang/` on first boot without overwriting operator edits:

- `auto` — Automatically detects the host JVM locale (`zh_TW`/`zh_HK`/`zh_MO`/`zh-Hant` -> `zh_TW`, other `zh*` -> `zh_CN`, `ja*` -> `ja_JP`, `ko*` -> `ko_KR`, `es*` -> `es_ES`, `pt*` -> `pt_BR`, `ru*` -> `ru_RU`, `de*` -> `de_DE`, otherwise `en_US`)
- `en_US` (English) · `zh_CN` (简体中文) · `zh_TW` (繁體中文) · `ja_JP` (日本語) · `ko_KR` (한국어) · `es_ES` (Español) · `pt_BR` (Português Brasileiro) · `ru_RU` (Русский) · `de_DE` (Deutsch)

All translations use Adventure MiniMessage formatting and are verified for 100% key and placeholder parity on every build.

---

## 3-Minute Quickstart

1. **Install the JARs**:
   - Place `ChunkVisa-Paper-1.0.0.jar` in your Paper server's `plugins/` directory.
   - Place `ChunkVisa-Velocity-1.0.0.jar` in your Velocity proxy's `plugins/` directory and set `accepts-transfers = true` in `velocity.toml`.
2. **Generate Keys on Paper**:
   - Start Paper (keys auto-generate on first boot) or run `/cvisa keygen`.
   - Copy the printed `public-key-ed25519` Base64 string (never share the private `.key` file).
3. **Trust the Public Key on Velocity**:
   - Paste the Base64 public key under `issuers:` in `plugins/chunkvisa/config.yml`, ensuring `server-id` matches your Paper target's `target-aud`.
   - Reload with `/cvisa reload` on both sides and test `/cvisa go <target|group>`!

**Three Ready-to-Use Topology Presets Included**:
- `01_oneway_stealth_bridge` — One-way hub-to-partner showcase or event bridge
- `02_bidirectional_paired` — Two sister communities linked with `/cvisa go` and `/cvisa return`
- `03_multiserver_group_mesh` — Multi-region server groups, round-robin dispatch, permission gates, and scheduled windows

---

## Commands & Permissions

| Command | Platform | Permission | Default | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `/cvisa go <target\|group>` | Paper | `chunkvisa.go` | `true` | Initiate a signed transfer to a target or round-robin server group |
| `/cvisa groups` | Paper / Velocity | `chunkvisa.go` / `chunkvisa.admin` | `true` / `op` | View available transfer targets and server groups |
| `/cvisa send <player> <target\|group>` | Paper | `chunkvisa.admin` | `op` | Trigger a signed transfer from console, portals, NPCs, or panels |
| `/cvisa return` | Velocity | Active visitor | `true` | Return to your originating partner network via signed return ticket |
| `/cvisa visitors` | Velocity | `chunkvisa.admin` | `op` | Inspect active verified federated visitors |
| `/cvisa keygen [--force]` | Paper / Velocity | `chunkvisa.admin` | `op` | Generate or rotate Ed25519 keypair and print YAML trust snippet |
| `/cvisa status` | Paper / Velocity | `chunkvisa.admin` | `op` | Inspect mode, node ID, key `kid`, routes, nonces, and receiver guard |
| `/cvisa reload` | Paper / Velocity | `chunkvisa.admin` | `op` | Hot-reload config, Ed25519 keys, and language bundles |

*Dual-stack note*: When Velocity sits in front of Paper, Velocity automatically forwards `/cvisa go`, `/cvisa send`, and non-admin `/cvisa groups` to Paper. `/cvgo` and `/pvisa` always target Paper directly.

---

## Open-Source Licensing & Engineering Guarantees

- **MIT Licensed**: Clean, transparent, audit-friendly source code and normative protocol specification (`PROTOCOL_SPEC.md`).
- **Zero Shaded GPL / Zero NMS**: Release JARs bundle zero third-party GPL code, zero CraftBukkit/NMS references, and zero `velocity-proxy` internals. Optional integrations (`ViaVersion`, `Floodgate`) load strictly via runtime `Class.forName` + `MethodHandle` bridges.
- **Automated 7-Gate Build & Audit Pipeline**: Every release passes static compliance scans, strict `-Xlint:all -Werror` Java 21 compilation, `jdeps` + constant-pool bytecode verification, and Netty `PARANOID` zero-leak adversarial self-tests.

---

## FAQ

**Does ChunkVisa require sharing `forwarding.secret` between two Velocity proxies?**
No. That is the core reason ChunkVisa exists. Each Velocity proxy keeps its own completely isolated `forwarding.secret` for its own backends. Cross-proxy trust relies strictly on Ed25519 public keys.

**Does ChunkVisa weaken Mojang online-mode authentication?**
No. ChunkVisa defaults strictly to `MOJANG_STRICT` across all fresh configs and presets, preserving full Mojang online-mode authentication on arrival while adding cryptographic origin verification, trust tiers, visitor quotas, and access schedules.

**What happens if a player joins from Bedrock (Geyser/Floodgate) or Minecraft 1.20.4?**
ChunkVisa detects Bedrock sessions (via zero-import Floodgate reflection) and legacy Java protocols (`< 766`), safely skipping transfer packets and sending a clear localized guide with your optional direct-connect address.

**Can I use one JAR across Paper 1.20.5, 1.21.x, and 26.4.1?**
Yes. `ChunkVisa-Paper-1.0.0.jar` declares `api-version: '1.20.5'`, compiles against `--release 21`, and uses only stable public Bukkit/Paper transfer and cookie APIs available across `1.20.5` through `26.4.1` on both Java 21 and Java 25.

---

> **Disclaimer**: NOT AN OFFICIAL MINECRAFT PRODUCT. NOT APPROVED BY OR ASSOCIATED WITH MOJANG OR MICROSOFT.
