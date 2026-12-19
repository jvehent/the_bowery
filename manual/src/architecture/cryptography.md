# Chapter 2: Cryptography, Identity & Envelope Wire Format

In most distributed systems, identity starts with a Certificate Authority (CA), DNS names, and TLS certificate chains that expire on a holiday weekend. In a peer-to-peer security tool with no central server, a central CA would reintroduce the exact single point of catastrophic compromise we set out to eliminate: whoever steals the root CA private key can impersonate every server and every operator at once.

The Bowery replaces hierarchical PKI with **direct cryptographic key pinning**, **recipient-bound signed envelopes**, **zero-knowledge X25519 payload sealing**, and a **forward-secure symmetric key ratchet**. Every cryptographic primitive in `crates/bowery-crypto` and `crates/bowery-whisper` is pure Rust or `ring`—meaning zero OpenSSL dependencies and effortless static builds for `aarch64` Raspberry Pis.

---

## 1. An Agent Is a Keypair, Not a Hostname

Hostnames collide, IP addresses change when DHCP leases renew, and `/etc/hostname` is writable by anyone with root. In The Bowery, every principal—an agent, a `bowery-dropbox` broker, or you as the human operator—is an **Ed25519 keypair**.

When you install `bowery` on your laptop, your very first act is minting your operator identity:

```bash
$ mkdir -p ~/.bowery && chmod 0700 ~/.bowery
$ bowery key generate --out ~/.bowery/operator.key
$ bowery key info ~/.bowery/operator.key
```

```text
fingerprint: 8a4e91c0d7f23b18e65a9c0412f7d8b349c1a0e2f5b678d901c2e3f4a5b6c7d8
public_key:  MCowBQYDK2VwAyEA7x9K2mPqR4vL8nWzY1cT5jF0hB3gD6sA9eU2iO4pQ7w=
```

That 64-character hex **fingerprint** is simply `SHA-256(verifying_key_bytes)`. It is your permanent cryptographic name everywhere in the system. On disk, `operator.key` (and every agent's `/var/lib/bowery/identity.key`) is a human-readable TOML file written atomically with strict `0600` permissions:

```toml
version = 1
algorithm = "ed25519"
fingerprint = "8a4e91c0d7f23b18e65a9c0412f7d8b349c1a0e2f5b678d901c2e3f4a5b6c7d8"
public_key = "df1f4ada63ea478bcbf275b3635713e63174841de00fa..." # base64
private_key = "..."                                              # base64, 32B
```

Three small implementation choices in `bowery-crypto` prevent common key-handling bugs:
- **Never `Clone`able in RAM**: The `Identity` struct deliberately omits Rust's `Clone` trait and derives `ZeroizeOnDrop`. Private key bytes exist in a single heap/stack location for the process lifetime and are wiped when dropped.
- **Refuses loose permissions or overwrites**: `Identity::save` uses `create_new(true)` on a mode-`0600` temp file before `fsync` + `rename` so you can never accidentally clobber an existing identity. `Identity::load` refuses to start if `chmod` ever widened the file past `0600`, and re-derives the public key and SHA-256 fingerprint on load to catch file corruption.
- **Strict RFC 8032 signature verification**: Standard Ed25519 implementations sometimes accept "malleable" signatures where an attacker tweaks high-order scalar bits to create a second distinct 64-byte signature over the same message. Because Bowery chains signatures together in audit logs, every check uses `verify_strict` (RFC 8032 §5.1.7) so one signed message has exactly one valid byte representation.

---

## 2. Inside a `WhisperEnvelope`: Stopping Cross-Peer Replay

Whenever two agents whisper—or when your CLI sends a SQL query—the message rides inside a Protocol Buffer `WhisperEnvelope` capped at `64 KiB` on the wire.

Suppose Agent A sends a valid signed command or heartbeat to Agent B, and Agent B has been compromised by an attacker. What stops Agent B from taking that exact signed packet and forwarding it verbatim to Agent C, pretending Agent A sent it to C?

If the envelope simply signed `(sender_fp || nonce || timestamp || payload)`, Agent C would verify Agent A's signature and accept the replayed packet! Adding a `recipient_fp` field on the wire solves the problem, *or* we can do one better: **sign the recipient's fingerprint without sending it on the wire at all**.

```text
What goes over the QUIC stream (WhisperEnvelope):
┌────────────────────┬──────────────┬──────────────┬────────────────────┬────────────────────┐
│ sender_fingerprint │ nonce (u64)  │ ts_unix_ms   │ payload (protobuf) │ signature (64 B)   │
└────────────────────┴──────────────┴──────────────┴────────────────────┴────────────────────┘

What Ed25519 actually signs and verifies in memory:
┌──────────────────────────────┬────────────────────────┬───────────────┬─────────┬─────────┬─────────┐
│ "bowery/whisper/envelope/v2" │ recipient_fp (32 B)    │ sender_fp     │ nonce   │ ts_ms   │ payload │
│ (domain separator)           │ (SUPPLIED LOCALLY!)    │ (32 B)        │ (8 B)   │ (8 B)   │ (N B)   │
└──────────────────────────────┴────────────────────────┴───────────────┴─────────┴─────────┴─────────┘
```

When Agent A seals a message for Agent B (`sealer.seal_for(&b_fp, payload)`), it includes `b_fp` in the bytes it signs. When Agent C receives a packet, `Verifier::open` plugs **its own fingerprint (`c_fp`)** into slot 2 before verifying the signature. A packet sealed for B fails signature verification on C immediately—saving 32 bytes on every frame while making cross-peer forwarding cryptographically impossible.

### Surviving Out-of-Order QUIC Streams Without Replays

Once the signature verifies, `Verifier::open` checks two freshness gates before decoding the inner payload:

1. **5-Minute Clock Skew Window**: Packets older or further in the future than 5 minutes (`DEFAULT_SKEW`) are dropped (`Error::ClockSkew`).
2. **128-Bit Sliding-Window Replay Guard**: Over QUIC, five concurrent bidirectional streams opened at the same millisecond (`nonces 101..=105`) often arrive out of order (`103, 101, 105, 102, 104`). A naive `nonce > last_seen` counter would falsely drop `101`, `102`, and `104`!
   Instead, each authenticated sender gets a `u128` bitmap anchored at `highest`: bit `i` records whether `highest - i` has already arrived. Out-of-order packets within 128 nonces of the front land cleanly, duplicates fail with `Replay::AlreadySeen`, and ancient packets fail with `Replay::TooOld`. And because `Sealer` initializes its nonce counter from `current_unix_ms()` at process startup, restarting `bowery-agent` jumps its nonces forward in time rather than resetting to `0` and tripping neighbors' replay guards.

---

## 3. Sealing Telemetry Across an Untrusted DMZ (`SealedBox`)

Inside your trusted mesh, QUIC mTLS encrypts traffic hop-by-hop between peers. Across the **Edge Diode**, however, there is a deliberate middleman: `bowery-dropbox`, sitting on an exposed DMZ host (`UDP/443`).

Think of `bowery-dropbox` as a **steel dead-drop locker in a train station**. Untrusted edge servers drop packages into the locker; an internal bridge server comes by every half-second to pick them up. If the train station is raided—if an attacker gets `root` on the DMZ dropbox—they must not be able to read a single process execution, alert, or command argument sitting in memory.

To achieve that, your internal bridge holds a static **X25519 keypair** (`bridge-seal.key`), generated with `bowery key generate-seal`:

```bash
# Run once on your internal bridge server:
$ sudo bowery key generate-seal --out /var/lib/bowery/bridge-seal.key
$ sudo bowery key seal-info /var/lib/bowery/bridge-seal.key
```

```text
algorithm:  x25519
public_key: k9xL2vQpM8nR4tYwZ1cE5fH0jB3gD6sA9eU2iO4pQ7w=
```

You place only that `public_key` (`bridge_seal_pubkey_b64`) into your untrusted edge hosts' `/etc/bowery/agent.toml`. For every batch `seq`, the edge host runs an ephemeral-static encryption (`crates/bowery-crypto/src/seal.rs`):

1. Generates a one-time random X25519 keypair (`eph_secret`, `ephemeral_pk`) and a random 12-byte nonce, rejecting low-order Curve25519 points in constant time.
2. Runs `HKDF-SHA256` over all three 32-byte values (`shared_secret || ephemeral_pk || bridge_seal_pk`) under domain `"bowery/crypto/x25519-seal/..."` to derive a one-time 32-byte key, then immediately zeroizes the intermediate secrets.
3. Encrypts the signed inner envelope with **ChaCha20-Poly1305**, binding sender, bridge, and sequence number as Associated Authenticated Data (AAD):
   ```text
   AAD = "bowery/edge-seal/v1|<edge_fp_hex>|<bridge_fp_hex>|<seq>"
   ```

Why does that `AAD` string matter? Because even if a root attacker on `bowery-dropbox` swaps two `SealedBox` blobs between Edge Host 1 and Edge Host 2, or tries to renumber batch `seq = 12` as `seq = 13`, the bridge reconstructs the expected AAD from the metadata and Poly1305 authentication fails immediately.

---

## 4. The Forward-Secure Ratchet: Protecting the Past When an Edge Host Falls

Public-key sealing blinds the DMZ broker, but what happens when the **edge host itself** gets rooted?

Follow the timeline of a real break-in on a public bastion:
- At `14:00:00.000`, the intruder exploits a web vulnerability and spawns a shell (`batch seq = 41`). The edge agent seals and pushes `batch 41` to `bowery-dropbox`.
- At `14:00:00.300`, the intruder escalates to `root`, pauses the internal bridge's network path (or races its `500ms` poll), dumps `/var/lib/bowery/identity.key` from disk/RAM, and pushes a *forged, benign* `batch 41` to overwrite their tracks!

If batches were only protected by the edge agent's static Ed25519 `identity.key`, an attacker who steals `identity.key` at `14:00:00.300` could forge valid signatures for `14:00:00.000`.

`EdgeChainSigner` (`crates/bowery-crypto/src/ratchet.rs`) closes that window using a **one-way symmetric key ratchet**:

```text
Boot (seq = 0):
  Sample random 16-byte boot_id and random 32-byte K_0
  Send K_0 ONLY inside seq=0's X25519 SealedBox (only the internal bridge can ever decrypt K_0!)
         │
         ▼
  Sign batch 0 with HMAC(K_0, D_0) ──► Ratchet K_1 = SHA-256(".../edge-ratchet-step/v1" || K_0)
                                       ZEROIZE K_0 IN RAM IMMEDIATELY!
         │
         ▼
  Sign batch 1 with HMAC(K_1, D_1) ──► Ratchet K_2 = SHA-256(".../edge-ratchet-step/v1" || K_1)
                                       ZEROIZE K_1 IN RAM IMMEDIATELY!
         │
        ... (at seq = 42, only K_42 exists in edge RAM; K_0..K_41 no longer exist anywhere on the edge host!)
```

Because SHA-256 is one-way and every prior key `K_0 .. K_{n-1}` is overwritten in memory microseconds after sealing its batch, an attacker who dumps root memory at `batch 42` **cannot compute a valid ratchet HMAC for `batch 41`**. And if the attacker kills and restarts `bowery-agent` (or clones `identity.key` onto another VM to start a fresh `seq = 0` chain), the bridge sees a new `boot_id` and immediately raises an **`evade.edge_chain_anomaly` (`suspicion = 1.0`)** alert!

### How the Bridge Interprets Ratchet Anomalies

Even better, the ratchet lets the internal bridge distinguish **benign network packet loss** from **active tampering**:

- **Dropped frames (`SequenceGap`)**: Suppose the DMZ link blips and batches `41..=44` are lost, so `batch 45` arrives next after `batch 40`. The bridge fast-forwards its copy of `K_41` five SHA-256 steps (`up to DEFAULT_MAX_SKIP = 4096`) and checks `batch 45`'s HMAC tag. Because it **matches**, the bridge knows with cryptographic certainty that the same unbroken daemon session produced `batch 45` while 4 batches were lost in transit—raising an informational `SequenceGap` alert while accepting `batch 45`'s telemetry.
- **Tampering or forgery (`InvalidRatchetTag` / `Rollback` / `DigestMismatch`)**: If someone injects a forged frame or replays an old sequence number, verification fails, the bridge leaves its ratchet state untouched (so an attacker cannot desynchronize the stream!), drops the bogus frame, and raises a `1.0` tamper alert.

---

## 5. Reference: Domain-Separation Prefixes

Whenever one Ed25519 key signs multiple data types—envelopes, membership grants, revocations, alert silences, audit logs—an attacker might try a *cross-protocol confusion* attack, feeding a signature meant for a log report into a grant verifier. Bowery prevents this globally by prepending a unique ASCII domain tag to every signed or hashed byte buffer:

| Domain Tag | Where It Is Used |
|---|---|
| `bowery/whisper/envelope/v2` | Recipient-bound `WhisperEnvelope` signatures over QUIC |
| `bowery/whisper/tier1/v1` | 8-byte Tier-1 privacy fingerprint hashing for Bloom adverts |
| `bowery/mesh/membership-grant/v1` | Operator-signed `MeshPeer` enrollment grants (`--role mesh`) |
| `bowery/mesh/membership-grant/v2` | Role-locked `EdgeIngress` grants (`--role edge`) |
| `bowery/mesh/revocation/v1` | Permanent peer identity revocations (`bowery trust revoke`) |
| `bowery/mesh/alert-silence/v1` | Operator-signed CRDT alert silences (`bowery alerts silence`) |
| `bowery/mesh/log-report/v1` | Gossiped `events.db` sequence high-water tamper witnesses |
| `bowery/operator-authorization/v1` | Multi-agent `--fanout` and `--via` reverse-SQL command delegation |
| `bowery/audit/envelope/v1` | Hash-chained active-response `AuditEnvelope` v2 records |
| `bowery/crypto/x25519-seal/...` | Ephemeral-static X25519 HKDF salt and key info |
| `bowery/edge-seal/v1\|<edge>\|<bridge>\|<seq>` | ChaCha20-Poly1305 AAD binding for DMZ `SealedBox` frames |
| `bowery/edge-batch-digest/v1` (`-step`, `-mac`) | Forward-secure edge hash chain and symmetric ratchet |
| `bowery/ht-host/v1\0`, `ht-lure/v1`, `ht-blind/v1\0` | Split-key honeytoken host seeds, HKDF lures, and blinded SQL hashes |
