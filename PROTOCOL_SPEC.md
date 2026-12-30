# ChunkVisa Transfer Ticket Protocol Specification (V1)

- **Version**: `1.0.0` (Wire Format `0x01`)
- **Status**: Normative
- **Scope**: Zero-Trust Cross-Proxy Signed Transfer & Server Federation for Minecraft Java Edition `1.20.5`–`26.4.1` (Protocol `>= 766`)
- **License**: MIT

---

## 1. Design Goals

ChunkVisa V1 authenticates native Minecraft `Transfer` connections (`accepts-transfers = true`) across independent Velocity proxies and Paper servers without sharing symmetric secrets (such as Velocity's `forwarding.secret`).

Security invariants:
1. **Asymmetric trust**: Only Ed25519 public keys cross trust boundaries. Compromise of a verifier cannot forge tickets for any issuer.
2. **Same-tick JIT issuance**: Tickets are minted on demand immediately before `storeCookie` + `transfer` on the primary server thread, keeping lifetimes short (`1..30s`, default `15s`).
3. **Domain separation**: All signatures bind an explicit 29-byte ASCII domain separation tag (`CHUNKVISA-TRANSFER-TICKET-V1\0`).
4. **Fail-closed anti-replay**: Every ticket contains a 16-byte CSPRNG nonce consumed atomically until expiry; unexpired nonces are never evicted.
5. **Pre-login verification**: Velocity verifiers fetch and validate the cookie during the Minecraft **Login** protocol state before authentication completion or backend routing.

---

## 2. Cryptographic Primitives

| Component | Algorithm / Format |
| :--- | :--- |
| Signing & Verification | **Ed25519** (RFC 8032 / JDK 21 JEP 339 `Signature.getInstance("Ed25519")`) |
| Public Key Encoding | X.509 SubjectPublicKeyInfo (DER), Base64-encoded in YAML/PEM |
| Private Key Encoding | PKCS#8 (DER), Base64-encoded, stored locally with owner-only permissions (`0600`) |
| Key Identifier (`kid`) | First **8 bytes** of `SHA-256(X.509_SPKI_public_key_DER)` |
| Domain Separation Tag (`DST`) | Exact 29 US-ASCII bytes: `CHUNKVISA-TRANSFER-TICKET-V1\0` (`0x43 0x48 ... 0x31 0x00`) |
| Cookie Key Derivation | `HMAC-SHA256(key = X.509_SPKI_public_key_DER, msg = UTF8(lowercase(trim(targetAud))))` |
| Nonce Generation | 16 bytes from `java.security.SecureRandom` |
| Subnet Fingerprint | First **8 bytes** of `SHA-256(masked_ip_bytes)` (or 8 zero bytes when unbound) |

---

## 3. Deterministic Cookie Key Derivation

To avoid static global cookie names and prevent cross-issuer or cross-audience overwrites in the Minecraft client's cookie store, both Issuer and Verifier derive the exact same namespaced cookie identifier:

```text
namespace  = "chunkvisa"
norm_aud   = target_aud.trim().toLowerCase(Locale.ROOT)
hmac_bytes = HMAC-SHA256(key = issuer_public_key.getEncoded(), data = UTF8(norm_aud))
key_path   = "tk_" + lowercase_hex(hmac_bytes)[0..15]      # 19 chars total
full_key   = namespace + ":" + key_path                    # e.g. "chunkvisa:tk_9f3a1c0b74e28d11"
```

Properties:
- Always conforms to Minecraft `ResourceLocation` / `NamespacedKey` syntax (`[a-z0-9_.-]+:[a-z0-9_./-]+`).
- Distinct per `(issuer_public_key, target_aud)` pair.
- Verifier iterates its configured `issuers` for its own `server-id` (`target_aud`) to request candidate cookies in Login state.

---

## 4. Binary Wire Format V1

All multi-byte integers are encoded in **big-endian** (network byte order).
Total wire frame length MUST satisfy: `128 <= wire_length <= 512` bytes.

### 4.1 Signed Body (`bodyBytes`, offsets relative to byte 0)

| # | Field | Type / Size | Constraints & Semantics |
| :-: | :--- | :--- | :--- |
| 1 | `version` | `uint8` (1B) | MUST equal `0x01` (`MAGIC_VERSION_V1`). |
| 2 | `flags` | `uint8` (1B) | Bitmask: `0x01` `FLAG_UPSTREAM_VERIFIED` (informational attestation metadata set by the issuer indicating the player was verified upstream; never substitutes for verifier `SessionPolicy`), `0x02` `FLAG_SUBNET_BOUND`, `0x04` `FLAG_ALLOW_RETURN`. |
| 3 | `kid` | `bytes[8]` (8B) | `SHA-256(issuer_pub_spki)[0..7]`. Used for fast issuer lookup. |
| 4 | `nonce` | `bytes[16]` (16B) | 128-bit CSPRNG one-time anti-replay token. |
| 5 | `issued_at_sec` | `int64` (8B) | Unix epoch timestamp (UTC seconds, strictly `> 0`) when minted. |
| 6 | `expires_at_sec` | `int64` (8B) | Unix epoch expiry (UTC seconds). MUST satisfy `1 <= (expires_at_sec - issued_at_sec) <= 30`. |
| 7 | `source_id` | `uint8 len` + UTF-8 (`1..32B`) | Logical issuer ID matching `^[a-zA-Z0-9._-]{1,32}$`. |
| 8 | `target_aud` | `uint8 len` + UTF-8 (`1..32B`) | Target verifier `server-id` matching `^[a-zA-Z0-9._-]{1,32}$`. Lowercase normalization (`trim().toLowerCase(Locale.ROOT)`) is recommended for cookie-key derivation and comparison. |
| 9 | `target_host` | `uint8 len` + ASCII (`1..128B`) | Canonical normalized virtual host (lowercase, no NUL/query suffix, no trailing dots, printable ASCII `0x21..0x7E`). |
| 10 | `target_port` | `uint16` (2B) | Target port (`1..65535`). |
| 11 | `username` | `uint8 len` + UTF-8 (`1..16B`) | Originating Minecraft username (printable ASCII `0x21..0x7E`, `1..16` chars). |
| 12 | `upstream_uuid` | `int64 msb` + `int64 lsb` (16B) | Originating player UUID on the issuer server. |
| 13 | `group_count` | `uint8` (1B) | Number of attached group tags (`0..8`). |
| 14 | `group_tags[i]` | repeated `uint8 len` + UTF-8 (`1..16B`) | Safe policy tags matching `^[a-z0-9_-]{1,16}$`. |
| 15 | `badge_id` | `uint8 len` + UTF-8 (`0..16B`) | Optional badge identifier: empty or `^[a-z0-9_-]{1,16}$` (zero raw formatting tags). |
| 16 | `subnet_hash` | `bytes[8]` (8B) | Network fingerprint (all-zero when unbound; `SHA-256(masked_ip)[0..7]` when bound). |

### 4.2 Signature Trailer (`64B`)

| # | Field | Type / Size | Semantics |
| :-: | :--- | :--- | :--- |
| 17 | `signature` | `bytes[64]` (64B) | `Ed25519.Sign(private_key, DST || bodyBytes)` |

Trailing bytes beyond `bodyBytes.length + 64` are strictly forbidden and MUST cause immediate frame rejection.

### 4.3 Subnet Fingerprint Masking Rules

| `IpBindingMode` | Mask Applied Before `SHA-256` | Output |
| :--- | :--- | :--- |
| `NONE` | None | `0x00 * 8` |
| `SUBNET_V4_24_V6_64` | IPv4: `raw[3] = 0` (`/24`); IPv6: `raw[8..15] = 0` (`/64`) | `SHA-256(raw)[0..7]` |
| `STRICT_IP` | Full 4-byte IPv4 or 16-byte IPv6 address | `SHA-256(raw)[0..7]` |

---

## 5. Login-State Netty Frame Flow (`0x05` / `0x04`)

Minecraft `1.20.5+` (protocol `>= 766`) defines Login-state Cookie packets so a proxy can retrieve transfer cookies *before* Login completes:

```text
Client (1.20.5+)                                 Velocity Verifier (Login State)
  |                                                        |
  |--- Handshake (next_state = 3: Transfer) -------------->|
  |--- Login Start (0x00: username, uuid) ---------------->|
  |                                                        |  [1] Recognize transfer intent
  |                                                        |  [2] Derive expected cookie key(s)
  |<-- Login Cookie Request (0x05: chunkvisa:tk_...) ------|      chunkvisa:tk_<HMAC(pub, server-id)>
  |--- Login Cookie Response (0x04: key, present, wire) -->|
  |                                                        |  [3] Parse & validate Binary V1 frame
  |                                                        |  [4] Resolve issuer by kid & source_id
  |                                                        |  [5] Verify Ed25519(DST || body)
  |                                                        |  [6] Check time window, aud, vhost/port,
  |                                                        |      username, subnet_hash
  |                                                        |  [7] Atomic consumeOnce(issuer, nonce)
  |                                                        |  [8] Enforce TrustTier, quota, window,
  |                                                        |      SessionPolicy double-lock
  |<-- Encryption Request / Login Success -----------------|  (or Login Disconnect 0x00 on denial)
```

### Same-Tick Issuance Requirement (Issuer Side)
On the Paper issuer, `player.storeCookie(cookieKey, wireBytes)` and `player.transfer(host, port)` MUST be executed back-to-back on the primary server thread in the **same server tick** so no intervening tick or disconnect can orphan a live signed cookie.

---

## 6. Verification Order & Strict Anti-Replay Contract

Verifiers MUST enforce the following checks before accepting a transfer ticket:

1. **Frame Integrity**: Length in `[128, 512]`, `version == 0x01`, strict UTF-8 / canonical ASCII decoding, `1 <= expires_at_sec - issued_at_sec <= 30`, zero trailing bytes.
2. **Issuer Resolution & Revocation**: Look up `kid` via `KeyDirectorySpi`; verify `source_id` matches the trusted `IssuerTrustSpec` and `!isRevoked(source_id, kid)`.
3. **Cryptographic Signature**: Verify 64-byte Ed25519 signature over `DST || bodyBytes` against the issuer's pinned `PublicKey`.
4. **Temporal Validity**: Let `skew = min(configured_skew, 5)` seconds. Reject if `now_sec + skew < issued_at_sec` or `now_sec - skew > expires_at_sec`.
5. **Audience & Endpoint Binding**:
   - `ticket.targetAud` MUST equal verifier's `server-id` (both lowercase-normalized via `trim().toLowerCase(Locale.ROOT)` at configuration/derivation time).
   - `ticket.targetHost` MUST equal `IdentityIsolator.normalizeVirtualHost(clientHandshakeHost)`.
   - `ticket.targetPort` MUST match the connection port (or configured `localServerPort` fallback when `checkVirtualHostPort` is enabled; port `<= 0` fails closed).
6. **Identity Binding**: `ticket.username` MUST match the Login Start username (case-insensitive check per policy, exact preservation in profile).
7. **Network Binding**: If issuer policy requires `SUBNET_V4_24_V6_64` or `STRICT_IP`, compute the incoming client's masked subnet hash and compare in constant time (`MessageDigest.isEqual`).
8. **Session Policy Double-Lock**:
   - `MOJANG_STRICT` (default): Mojang online-mode authentication remains enforced; the ticket provides verified origin, trust tier, routing, and quota enforcement.
   - `FEDERATED_DELEGATED`: Active **ONLY** when BOTH `upstream-session-policy: FEDERATED_DELEGATED` AND `operator-eula-compliance-confirmed: true` are explicitly configured. Otherwise fail closed with `DENIED_COMPLIANCE_UNCONFIRMED`.
9. **Atomic One-Time Nonce Consumption (`NonceStoreSpi`)**:
   - Keyed by `(issuerId, lowercaseHex(nonce))`, retained until `expiresAtSec + skew`.
   - **Never evict unexpired nonces**: If the store reaches its configured memory ceiling after pruning expired entries, it MUST return `CAPACITY_EXHAUSTED_FAIL_CLOSED` and reject the arrival rather than dropping active anti-replay records.
   - Duplicate consumption MUST return `REPLAY` and reject immediately.

---

## 7. Federated Identity Isolation & 16-Character Deterministic Truncation

When operating in isolated federated visitor mode, visitor identities are separated from local player data:

1. **Deterministic Namespace UUIDv5**:
   - Namespace UUID: `UUID.nameUUIDFromBytes("com.mrgratitudemc.chunkvisa:namespace:v1")`
   - Input name: `sourceId + ":" + username.toLowerCase(Locale.ROOT)`
   - Formatted strictly per RFC 4122 Section 4.3 (SHA-1, version nibble `5`, variant `10xx`).
2. **16-Character Username Isolation (`IdentityIsolator.isolateUsername`)**:
   - Minecraft usernames have a hard 16-character protocol limit.
   - If `prefix.length() + rawUsername.length() <= 16`: output `prefix + rawUsername` (e.g., `~Alex`).
   - If `prefix.length() + rawUsername.length() > 16`:
     1. Compute `digest = SHA-256(UTF8(sourceId + ":" + rawUsername.toLowerCase(Locale.ROOT)))`.
     2. Extract 15 bits from the first 2 bytes: `bits = ((digest[0] & 0xFF) << 8) | (digest[1] & 0xFF)`.
     3. Encode 3 lowercase Base32 (`abcdefghijklmnopqrstuvwxyz234567`) characters from bits `[15..11]`, `[10..6]`, `[5..1]` -> `hash3`.
     4. Retain `keep = max(1, 16 - prefix.length() - 4)` leading characters of `rawUsername`.
     5. Output `prefix + rawUsername.substring(0, keep) + "_" + hash3` (guaranteed `<= 16` characters and deterministic per `(sourceId, rawUsername)`).
3. **Receiver-Side OP Sandbox (`PaperReceiverGuard`)**:
   - On backend Paper servers running the Receiver Companion, any joining player whose name starts with `federated-prefix` and unexpectedly holds OP is automatically de-opped (`player.setOp(false)`) unless explicitly listed in `explicit-federated-admins`.
