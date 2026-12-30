# Preset 01: One-Way Stealth Bridge

**Use Case**: Send players one-way from **Server A** (your Paper hub) to **Server B** (a partner showcase, event, or community Velocity proxy) without sharing any `forwarding.secret` or exposing Server B's backend ports.

## 3-Minute Setup

1. **Install JARs**:
   - Place `ChunkVisa-Paper-1.0.0.jar` in **Server A** `plugins/`.
   - Place `ChunkVisa-Velocity-1.0.0.jar` in **Server B** `plugins/`.
2. **Configure Server A (Issuer)**:
   - Copy `issuer_config.yml` to Server A `plugins/ChunkVisa/config.yml`.
   - Set `targets.showcase.host` and `port` to Server B's public Velocity address.
   - Start Server A (or run `/cvisa keygen`). Copy the printed `public-key-ed25519` Base64 string.
3. **Configure Server B (Verifier)**:
   - In Server B's `velocity.toml`, set `accepts-transfers = true`.
   - Copy `verifier_config.yml` to Server B `plugins/chunkvisa/config.yml`.
   - Paste Server A's `public-key-ed25519` under `issuers.server-a-hub`.
   - Confirm `target-backend-server` matches a backend registered in `velocity.toml`.
4. **Verify**:
   - On Server A, run `/cvisa go showcase` (or bind `/cvisa send %player% showcase` to a portal/NPC).
   - Server B verifies the Ed25519 signature, subnet hash, audience, and one-time nonce before login completes—with zero shared symmetric secrets.

## Security Defaults
- `upstream-session-policy: MOJANG_STRICT` and `operator-eula-compliance-confirmed: false` are enabled by default.
- Unsigned transfer packets aimed at Server B's `accepts-transfers=true` listener are rejected immediately.
