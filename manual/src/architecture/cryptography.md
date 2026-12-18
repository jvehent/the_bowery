# Cryptography, Identity & Envelope Wire Format

Every network message, membership grant, peer revocation, alert silence, edge telemetry batch, and response audit entry in The Bowery is cryptographically authenticated. All cryptographic primitives live in `crates/bowery-crypto` and `crates/bowery-whisper`, built exclusively on pure-Rust / `ring` implementations (`ed25519-dalek`, `curve25519-dalek`, `ring`, `sha2`, `subtle`, `zeroize`) so every binary cross-compiles statically to `aarch64-unknown-linux-musl` without OpenSSL.

---

## 1. Ed25519 Identities & Fingerprints (`bowery-crypto`)

### 1.1 Non-Cloneable Signing Keys

Every principal in the system — mesh agent, edge agent, bridge agent, `bowery-dropbox` broker, and human operator — holds an `Identity` (`crates/bowery-crypto/src/lib.rs`) wrapping a single `ed25519_dalek::SigningKey` generated from the OS CSPRNG (`OsRng`):

- **Single In-Memory Copy**: `Identity` deliberately does **not** implement `Clone`. Private key bytes exist in exactly one allocation in RAM and are wiped on drop via `ed25519-dalek`'s `zeroize` feature.
- **Universal 32-Byte Fingerprint**: A principal's permanent name is `Fingerprint([u8; 32])`, defined as `Fingerprint = SHA-256(verifying_key_bytes[32])`.
  Rendered as 64 lowercase hexadecimal characters (`to_hex()`), this fingerprint keys gossip node IDs, mTLS SPKI pins, replay-guard tables, operator manifests (`peers.toml`), edge SQLite mirror filenames (`<edge_fp>.db`), and revocation stores.
- **Strict RFC 8032 Verification**: Every signature check in The Bowery calls `VerifyingKey::verify_strict` (RFC 8032 §5.1.7), rejecting malleable scalar components (`s >= L`) and small-order torsion points `R`. Because audit chains and deduplication caches index or chain signatures, rejecting signature malleability guarantees a valid message cannot be re-encoded with a distinct signature byte sequence.

### 1.2 Atomic `0600` Key Files

On disk, `Identity` is stored as a versioned TOML `IdentityFile`:

```toml
version = 1
algorithm = "ed25519"
fingerprint = "25781c94907396bd..."
public_key = "base64-32-bytes..."
private_key = "base64-32-bytes..."
```

- **Atomic Creation**: `Identity::save` creates `<filename>.tmp` using `OpenOptions::create_new(true)` with Unix mode `0o600`, writes and `sync_all()`s the file, and atomically `rename`s it into place — refusing to overwrite an existing key (`Error::AlreadyExists`).
- **Load Validation**: `Identity::load` refuses any file whose permissions have group or world bits set (`mode & 0o077 != 0` → `Error::InsecurePermissions`), checks `version == 1` and `algorithm == "ed25519"`, reconstructs the `VerifyingKey` from the 32-byte seed, and asserts that the recomputed SHA-256 fingerprint matches the stored `fingerprint` field.

---

## 2. Recipient-Bound `WhisperEnvelope` Wire Format

All QUIC streams between agents, bridges, dropboxes, and operators carry length-prefixed (`u32` big-endian, capped at `MAX_FRAME_BYTES = 64 KiB`) Protocol Buffer `WhisperEnvelope` messages (`crates/bowery-proto/src/lib.rs`, `crates/bowery-whisper/src/envelope.rs`).

### 2.1 Protobuf Schema

| Field Tag | Name | Type | Description |
|---|---|---|---|
| `1` | `sender_fingerprint` | `bytes` (32 B) | `SHA-256(sender_verifying_key)` |
| `2` | `nonce` | `uint64` | Monotonic per-sender counter seeded from `current_unix_ms()` at process start |
| `3` | `ts_unix_ms` | `uint64` | Sender wall-clock timestamp in Unix milliseconds |
| `4` | `payload` | `bytes` | Encoded `WhisperPayload` protobuf (`oneof Body`) |
| `5` | `signature` | `bytes` (64 B) | Ed25519 signature over the canonical v2 signing input |

*(Note: `WhisperPayload` tags `10` and `11` are permanently retired; active tags span `1..=9` and `12..=17`.)*

### 2.2 Implicit Recipient Binding (Cross-Peer Replay Defense)

A naive signed envelope (`sign(sender || nonce || ts || payload)`) allows a malicious peer B who receives a legitimate message from A to forward that exact envelope verbatim to peer C, impersonating A to C.

To make cross-recipient forwarding cryptographically impossible without adding wire bloat, `Sealer::seal_for(&recipient_fp, payload)` signs a canonical v2 buffer containing **`recipient_fp`**, which is **never transmitted on the wire**:

```text
┌──────────────────────────────────┬───────────────────┬─────────────────┬──────────────┬──────────────┬───────────────┐
│ "bowery/whisper/envelope/v2"     │ recipient_fp      │ sender_fp       │ nonce_be64   │ ts_be64      │ payload_bytes │
│ (26 bytes)                       │ (32 bytes, LOCAL) │ (32 bytes)      │ (8 bytes)    │ (8 bytes)    │ (N bytes)     │
└──────────────────────────────────┴───────────────────┴─────────────────┴──────────────┴──────────────┴───────────────┘
```

When recipient C runs `Verifier::open`, it substitutes its **own** `self_fp` into slot 2 before calling `verify_strict`. Any envelope originally sealed for B fails immediately on C with `Error::BadSignature`.

### 2.3 Six-Stage Verification Pipeline & Sliding-Window Replay Guard

`Verifier::open` (`crates/bowery-whisper/src/envelope.rs`, `replay.rs`) enforces strict ordering so unauthenticated bytes never touch stateful maps:

1. **Structural Check**: Decode `WhisperEnvelope`; assert `sender_fingerprint.len() == 32` and `signature.len() == 64`.
2. **Trust Resolution**: Look up `VerifyingKey` for `sender_fingerprint` via `FingerprintResolver` (`KnownNeighbors` + `[operators]`). Unknown senders fail immediately (`Error::UnknownSender`).
3. **Strict Signature Verification**: Reconstruct canonical v2 input using `self_fp` and run `vk.verify_strict`.
4. **Clock Skew Gate**: Require `|local_unix_ms - env.ts_unix_ms| <= 5 minutes` (`DEFAULT_SKEW`), bounding the lifetime of any captured packet.
5. **128-Bit Sliding-Window `ReplayGuard`**:
   - Tracks `PerSenderState { highest: u64, bitmap: u128 }` per authenticated sender (bounded in memory by `max_pinned_peers = 1024` + configured operators).
   - Because QUIC delivers independent streams out of order, a strict monotonic check would drop valid concurrent RPCs. Bit `i` (`0..=127`) of `bitmap` records whether nonce `highest - i` has been seen:
     - If `nonce > highest`: shift `bitmap` left by `nonce - highest` (or reset to `1` if `shift >= 128`), set `highest = nonce`.
     - If `highest - nonce >= 128`: reject with `Replay::TooOld`.
     - If `(bitmap >> (highest - nonce)) & 1 == 1`: reject with `Replay::AlreadySeen`.
     - Otherwise set the bit and accept.
   - Seeding `Sealer`'s atomic nonce counter from `current_unix_ms()` at startup ensures a restarted agent's nonces jump ahead of its pre-crash `highest` rather than colliding with `Replay::TooOld` (provided message rate stayed below 1,000 msg/sec sustained).
6. **Payload Decode**: Decode inner `WhisperPayload` only after all five authenticity and freshness checks pass.

---

## 3. Asymmetric Payload Sealing (`SealedBox`)

Untrusted `[edge]` agents push telemetry through `bowery-dropbox`, which sits in an exposed DMZ and must hold **zero** decryption keys. `crates/bowery-crypto/src/seal.rs` implements an ephemeral-static X25519 + HKDF-SHA256 + ChaCha20-Poly1305 construction (`SealKey`, `SealPublicKey`, `SealedBox`).

### 3.1 Encryption Construction (`SealPublicKey::seal(aad, plaintext)`)

1. **Ephemeral X25519 Key Agreement**:
   - Sample fresh 32-byte `eph_secret` and 12-byte `nonce` from `OsRng`.
   - Compute `ephemeral_pk = X25519(eph_secret, basepoint)` and `shared_secret = X25519(eph_secret, recipient_pk)`.
   - **Constant-Time Small-Subgroup Check**: Compare `shared_secret` against `[0u8; 32]` using `subtle::ConstantTimeEq` (RFC 7748 §6.1), rejecting low-order points.
2. **Domain-Separated HKDF-SHA256 Key Derivation**:
   - Construct 96-byte input keying material binding both public keys to prevent public-key substitution attacks:
     ```text
     IKM = shared_secret[32] || ephemeral_pk[32] || recipient_pk[32]
     ```
   - Extract and expand with `SEAL_KDF_SALT = b"bowery/crypto/x25519-seal/salt/v1"` and `SEAL_KDF_INFO = b"bowery/crypto/x25519-seal/key/v1"` to derive a 32-byte AEAD key.
   - Immediately `zeroize` `eph_secret`, `shared_secret`, `IKM`, and the raw 32-byte AEAD key buffer once loaded into `ring::aead::LessSafeKey`.
3. **ChaCha20-Poly1305 AEAD**:
   - Encrypt `plaintext` with the 12-byte `nonce` and caller-supplied Associated Authenticated Data (`aad`).
   - For Edge Diode batches, `aad` binds sender, recipient bridge, and batch sequence number:
     ```text
     bowery/edge-seal/v1|<edge_fp_hex>|<bridge_fp_hex>|<seq>
     ```
     Even a root-compromised `bowery-dropbox` broker cannot splice a `SealedBox` into another sender's stream, redirect it to another bridge, or alter its sequence number without failing Poly1305 tag verification.

### 3.2 `SealedBox` Wire Layout (`HEADER_LEN = 45` bytes, minimum valid frame `61` bytes)

```text
┌──────────────┬──────────────────────┬──────────────────┬───────────────────────┬────────────────────┐
│ version 0x01 │ ephemeral_pk (X25519)│ nonce            │ ciphertext            │ Poly1305 tag       │
│ (1 byte)     │ (32 bytes)           │ (12 bytes)       │ (N bytes)             │ (16 bytes)         │
└──────────────┴──────────────────────┴──────────────────┴───────────────────────┴────────────────────┘
```

---

## 4. Forward-Secure Hash Chain & Key Ratchet (`ratchet.rs`)

If an attacker compromises an `[edge]` host at time `T`, dumping process memory yields the agent's long-term Ed25519 `Identity`. With a plain signature scheme, the attacker could rewrite or forge historical batches `0 .. n-1` still buffered inside `bowery-dropbox` awaiting bridge drain.

`crates/bowery-crypto/src/ratchet.rs` prevents retroactive forgery and silent deletion via `EdgeChainSigner` and `EdgeChainVerifier`:

### 4.1 Sender State Evolution (`EdgeChainSigner`)

At boot, the edge agent samples a random 16-byte `boot_id` and a random 32-byte symmetric seed `K_0`, setting `seq = 0` and `prev_digest = [0u8; 32]`. For each batch `n`:

1. **Hash-Chain Link**:
   ```text
   D_n = SHA-256("bowery/edge-batch-digest/v1" || boot_id[16] || seq_be64[8] || D_{n-1} || SHA-256(content_n))
   ```
2. **Per-Batch Ratchet MAC**:
   ```text
   M_n   = SHA-256("bowery/edge-ratchet-mac/v1" || K_n)
   tag_n = HMAC-SHA256(M_n, D_n)
   ```
   (`M_n` is zeroized immediately after computing `tag_n`.)
3. **One-Time Seed Delivery**: Only batch `seq == 0` includes `ratchet_seed = Some(K_0)` inside the X25519 `SealedBox` encrypted for the bridge. Subsequent batches (`seq > 0`) transmit `ratchet_seed = None`.
4. **One-Way Forward Ratchet & Erasure**:
   ```text
   K_{n+1} = SHA-256("bowery/edge-ratchet-step/v1" || K_n)
   ```
   The previous state `K_n` is **overwritten and zeroized in memory immediately**. Compromising the edge host at batch `n` reveals `K_n`, which cannot be inverted to recover `K_0 .. K_{n-1}`.

### 4.2 Bridge Verification & `ChainAnomaly` Taxonomy (`EdgeChainVerifier`)

When the internal `[bridge]` drains batches, `EdgeChainVerifier::verify_and_advance` validates continuity without allowing an injected bad frame to desynchronize state (non-authentic frames leave verifier state untouched, while every anomaly raises a `suspicion = 1.0` `evade.edge_chain_anomaly` alert):

| `ChainAnomaly` Variant | `authentic` | Meaning & Forensic Interpretation |
|---|---|---|
| `SessionReset` | `true` | New `boot_id` observed with valid `seq == 0` + `K_0`. Surfaces an edge daemon restart — or an attacker who stole `identity.key` and started a parallel instance. |
| `UnanchoredSession` | `true` | Bridge first observed `boot_id` at `seq > 0` (e.g., `seq 0` rotated out of dropbox ring before bridge came online). Tracks hash chain (`prev_digest`) without HMAC anchor. |
| `SequenceGap { missed_batches }` | `true` | `0 < seq - expected_seq <= 4096` (`DEFAULT_MAX_SKIP`), and fast-forwarding `K` by `delta` steps **matches** `ratchet_tag`! Proves the genuine boot session produced batch `seq`, while `delta` intermediate frames were dropped by network outage or dropbox ring rotation. |
| `Rollback` | `false` | `seq < expected_seq` within the same `boot_id` (replay or rollback attempt). Batch rejected. |
| `GapTooLarge` | `false` | `seq - expected_seq > 4096` (bounds fast-forward hashing CPU DoS). Batch rejected. |
| `DigestMismatch` | `false` | Contiguous `seq == expected_seq`, but `prev_digest != expected_prev_digest` (tampered history). Batch rejected. |
| `InvalidRatchetTag` | `false` | HMAC tag fails against `K_expected` (post-compromise attacker attempting to splice or forge frames without the boot session's ratcheted key). Batch rejected. |

---

## 5. Cryptographic Domain-Separation Registry

Because Bowery reuses Ed25519 operator and agent identities across multiple protocol layers, every signed or hashed structure prepends a unique ASCII domain-separation string so a valid signature for one purpose can never be reinterpreted as valid for another:

| Domain Prefix String | Purpose & Crate |
|---|---|
| `bowery/whisper/envelope/v2` | Recipient-bound `WhisperEnvelope` wire signatures (`bowery-whisper`) |
| `bowery/whisper/tier1/v1` | 8-byte Tier-1 privacy fingerprint truncation (`bowery-whisper`) |
| `bowery/mesh/membership-grant/v1` | Operator-signed `GrantRole::MeshPeer` enrollment grants (`bowery-whisper`) |
| `bowery/mesh/membership-grant/v2` | Role-bound `GrantRole::EdgeIngress` grants (`bowery-whisper`) |
| `bowery/mesh/revocation/v1` | Permanent peer identity revocations (`bowery-whisper`) |
| `bowery/mesh/alert-silence/v1` | Operator-signed CRDT alert silences (`bowery-analysis`) |
| `bowery/mesh/log-report/v1` | Gossiped `events.db` high-water `seq` tamper witnesses (`bowery-mesh`) |
| `bowery/operator-authorization/v1` | Multi-agent `--fanout` and `--via` reverse-SQL command delegation (`bowery-whisper`) |
| `bowery/audit/envelope/v1` | Hash-chained active-response `AuditEnvelope` v2 JSONL records (`bowery-response`) |
| `bowery/crypto/x25519-seal/salt/v1` & `.../key/v1` | Ephemeral-static X25519 HKDF salt and info (`bowery-crypto`) |
| `bowery/edge-seal/v1\|<edge>\|<bridge>\|<seq>` | Edge Diode `SealedBox` ChaCha20-Poly1305 AAD (`bowery-agent`) |
| `bowery/edge-batch-digest/v1`, `...-step/v1`, `...-mac/v1` | Forward-secure edge hash chain and key ratchet (`bowery-crypto`) |
| `bowery/ht-host/v1\0`, `bowery/ht-lure/v1`, `bowery/ht-blind/v1\0` | Split-key honeytoken host seeds, HKDF lure streams, and blinded SQL hashes (`bowery-honeytokens`) |
