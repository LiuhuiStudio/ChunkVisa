# Preset 02: Bidirectional Paired Networks

**Use Case**: Link two independent Velocity + Paper communities (**Community Alpha** and **Community Beta**) for mutual visits with `/cvisa go` outbound and `/cvisa return` back home, while keeping each network's `forwarding.secret` and backend permissions completely isolated.

## 3-Minute Setup

1. **Install JARs on Both Networks**:
   - Paper Hub (Alpha & Beta): `ChunkVisa-Paper-1.0.0.jar` (`mode: DUAL` enables both issuer and receiver OP guard).
   - Velocity Proxy (Alpha & Beta): `ChunkVisa-Velocity-1.0.0.jar` (with `accepts-transfers = true` in `velocity.toml`).
2. **Use Decoupled IDs & Generate Keys on Both Paper Hubs AND Both Velocity Proxies**:
   - **Alpha**: Velocity `server-id: community-alpha`, Paper hub `issuer-id: community-alpha-hub` (target `beta`, `target-aud: community-beta`).
   - **Beta**: Velocity `server-id: community-beta`, Paper hub `issuer-id: community-beta-hub` (target `alpha`, `target-aud: community-alpha`).
   - Decoupling Paper hub IDs (`*-hub`) from Velocity proxy IDs prevents key collisions between `/cvisa go` and `/cvisa return`.
   - Boot both Paper hubs (or run `/cvisa keygen` on Paper) to obtain each hub's Ed25519 public key.
   - On **both Velocity proxies**, run `/cvisa keygen` followed by `/cvisa reload` to generate and activate each proxy's `return-signing` keypair (`keys/private.key` + `keys/public.key`).
3. **Exchange Public Keys Only (Two Entries per Partner)**:
   - Copy `verifier_config.yml` to **Beta Velocity** (`server-id: community-beta`) and paste BOTH Alpha public keys under `issuers:`:
     - `community-alpha-hub`: Alpha Paper hub public key (`<PASTE_COMMUNITY_ALPHA_HUB_PUBLIC_KEY_BASE64>`)
     - `community-alpha`: Alpha Velocity proxy return-signing public key (`<PASTE_COMMUNITY_ALPHA_PROXY_PUBLIC_KEY_BASE64>`)
   - Mirror `verifier_config.yml` on **Alpha Velocity** (`server-id: community-alpha`) with `community-beta-hub` and `community-beta` public keys.
   - Reload both Velocity proxies with `/cvisa reload`.
4. **Verify**:
   - From Alpha, run `/cvisa go beta` -> arrives on Beta's `lobby`.
   - From Beta, run `/cvisa return` (or `/cvisa go alpha`) -> Velocity signs a valid Ed25519 return ticket back to Alpha.

## Dual-Stack Command Aliases
- When running behind Velocity, Velocity automatically forwards `/cvisa go`, `/cvisa send`, and non-admin `/cvisa groups` to Paper.
- `/cvgo` and `/pvisa` always target the Paper plugin directly without Velocity command interception.

## Security Defaults
- Both sides default to `upstream-session-policy: MOJANG_STRICT` and `operator-eula-compliance-confirmed: false`.
- `PaperReceiverGuard` automatically strips unexpected OP status from prefixed federated visitors unless explicitly allowlisted.
