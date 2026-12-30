# Preset 03: Multi-Server Group Mesh

**Use Case**: Run a multi-proxy federation mesh with declarative server groups (`event-servers`, `creative-ring`, `partner-hubs`), round-robin group dispatch, permission-group gating (`chunkvisa.group.<name>`), per-issuer visitor quotas, and scheduled partner access windows—without ever sharing symmetric `forwarding.secret` across proxies or regions.

## 3-Minute Setup

1. **Deploy Issuer + Receiver Guard on Hub Nodes**:
   - Copy `issuer_config.yml` to your Paper hub (`plugins/ChunkVisa/config.yml`).
   - Customize `groups:` and `targets:` (`host`, `port`, `target-aud`, `allowed-player-groups`, and optional `bedrock-host`/`bedrock-port`).
   - Run `/cvisa keygen` on each hub node to obtain its Ed25519 public key.
2. **Deploy Verifiers on Each Edge Velocity Proxy**:
   - Set `accepts-transfers = true` in each edge Velocity `velocity.toml`.
   - Copy `verifier_config.yml` to each edge proxy (`plugins/chunkvisa/config.yml`), setting a unique `server-id` matching each target's `target-aud` (`event-01`, `event-02`, `creative-eu`, etc.).
   - Paste trusted hub & partner public keys under `issuers:`.
3. **Wire Portals & Group Permissions**:
   - Grant `chunkvisa.group.builders` or `chunkvisa.group.verified-members` via your permission plugin.
   - Players run `/cvisa go event-servers` (auto round-robins across enabled nodes) or `/cvisa groups` to see accessible destinations.
   - Portals, NPCs, `ChunkSlate`, or pressure plates can invoke `/cvisa send <player> event-servers`.
   - Behind Velocity, `/cvisa go`, `/cvisa send`, and non-admin `/cvisa groups` are automatically forwarded to Paper; `/cvgo` and `/pvisa` always target Paper directly.

## Security Defaults
- All trusted issuers default to `upstream-session-policy: MOJANG_STRICT` and `operator-eula-compliance-confirmed: false`.
- Every proxy maintains its own isolated `forwarding.secret` to its own backends; cross-proxy trust relies strictly on Ed25519 public keys, audience binding, subnet binding, and one-time nonce consumption.
