# Chapter 2: Post-Quantum Cryptography, Identity & Envelope Wire Format

In most distributed systems, identity starts with a Certificate Authority (CA), DNS names, and TLS certificate chains that expire on a holiday weekend. In a peer-to-peer security tool with no central server, a central CA would reintroduce the exact single point of catastrophic compromise we set out to eliminate: whoever steals the root CA private key can impersonate every server and every operator at once. Worse, classical elliptic-curve primitives (Ed25519, X25519, ECDSA) are vulnerable to Shor's algorithm under a cryptographically relevant quantum computer — including "harvest-now, decrypt-later" capture of encrypted DMZ diode traffic or QUIC peer streams.

The Bowery replaces hierarchical PKI and classical elliptic curves with a **pure post-quantum cryptographic suite**: **direct ML-DSA-65 key pinning**, **recipient-bound ML-DSA-65 signed envelopes**, **zero-knowledge ML-KEM-768 + 256-bit ChaCha20-Poly1305 payload sealing**, **post-quantum QUIC TLS 1.3 mTLS**, and a **forward-secure 256-bit symmetric key ratchet**. Every cryptographic primitive in `crates/bowery-crypto` and `crates/bowery-whisper` is pure `#![deny(unsafe_code)]` Rust (`fips204`, `fips203`, `sha2`) or `ring`—meaning zero OpenSSL/CMake dependencies, full compatibility with systemd `MemoryDenyWriteExecute=yes`, and effortless static builds for `aarch64` Raspberry Pis.

---

## 1. An Agent Is an ML-DSA-65 Keypair, Not a Hostname

Hostnames collide, IP addresses change when DHCP leases renew, and `/etc/hostname` is writable by anyone with root. In The Bowery, every principal—an agent, a `bowery-dropbox` broker, or you as the human operator—is a **NIST FIPS 204 ML-DSA-65 keypair** (NIST Security Category 3, equivalent to AES-192 against both classical and quantum adversaries).

When you install `bowery` on your laptop, your very first act is minting your operator identity:

```bash
$ mkdir -p ~/.bowery && chmod 0700 ~/.bowery
$ bowery key generate --out ~/.bowery/operator.key
$ bowery key info ~/.bowery/operator.key
```

```text
path:        /home/you/.bowery/operator.key
fingerprint: 8a4e91c0d7f23b18e65a9c0412f7d8b349c1a0e2f5b678d901c2e3f4a5b6c7d8
pubkey_b64:  <base64-encoded 1,952-byte ML-DSA-65 verifying key>
```

That 64-character hex **fingerprint** is `SHA-256(verifying_key_bytes)` (128-bit post-quantum collision and preimage resistance against Grover's / BHT quantum search). It is your permanent cryptographic name everywhere in the system. On disk, `operator.key` (and every agent's `/var/lib/bowery/identity.key`) is a human-readable v2 TOML file written atomically with strict `0600` permissions:

```toml
version = 2
algorithm = "ml-dsa-65"
fingerprint = "8a4e91c0d7f23b18e65a9c0412f7d8b349c1a0e2f5b678d901c2e3f4a5b6c7d8"
public_key = "..."  # base64, 1,952 B ML-DSA-65 verifying key
private_key = "..." # base64, 32 B FIPS 204 ξ key-expansion seed
```

Four implementation choices in `bowery-crypto` prevent common key-handling and downgrade bugs:
- **Clean PQC-only cutover**: `Identity::load` accepts only `version = 2` / `algorithm = "ml-dsa-65"` and explicitly rejects legacy `version = 1` / `ed25519` files so classical downgrade is impossible.
- **Never `Clone`able in RAM**: The `Identity` struct deliberately omits Rust's `Clone` trait and implements `Drop` + `Zeroize`. Both the 32-byte `ξ` seed and the expanded 4,032-byte signing key live on the heap in a single allocation and are zeroized on drop.
- **Refuses loose permissions or overwrites**: `Identity::save` uses `create_new(true)` on a mode-`0600` temp file (`O_NOFOLLOW` on Linux) before `fsync` + `rename` so you can never clobber an existing identity. `Identity::load` refuses to start if `chmod` ever widened the file past `0600`, re-expands `(pk, sk)` from the 32-byte seed via `ML-DSA.KeyGen_internal(ξ)`, and cross-checks both `public_key` and `SHA-256(public_key)` to catch corruption or tampering.
- **Hedged signing & FIPS 204 §7.2 non-malleability**: Signatures (`3,309` bytes) use FIPS 204 hedged signing (`OsRng` fresh randomness mixed with the private key and message) to harden against fault-injection attacks, while `ML-DSA.Verify` enforces exact infinity-norm (`||z||_∞ < γ₁ - β`) and canonical hint-vector encoding checks so signatures cannot be malleated.

### Concept Explainer: Why Lattice Signatures (`ML-DSA-65`) Look So Different From RSA & Ed25519

If you have spent your career working with 32-byte Ed25519 keys or 256-byte RSA keys, seeing a **1,952-byte public key** and a **3,309-byte signature** for the first time raises three immediate questions: *Why move away from elliptic curves? Why are the wire artifacts fifty times larger while the private key on disk is still 32 bytes? And what do "hedged signing" and "infinity-norm non-malleability" actually protect against?*

- **The "Harvest-Now, Decrypt-Later" Quantum Problem**: Classical public-key cryptography (RSA, ECDSA, Ed25519, X25519) relies on factoring large integers or solving discrete logarithms on elliptic curves—two problems that Shor's algorithm solves in polynomial time on a sufficiently large quantum computer. For an internet-facing DMZ relay (`bowery-dropbox` on `UDP/443`), an adversary doesn't need a quantum computer *today*; they can passively record encrypted pcaps today and decrypt your historical telemetry years later. **Module-Lattice cryptography** (standardized by NIST in 2024 as **FIPS 204 ML-DSA** for signatures and **FIPS 203 ML-KEM** for key encapsulation) replaces elliptic curves with high-dimensional polynomial lattices (*Module Learning With Errors* and *Module Short Integer Solution*), where finding short secret vectors resists both classical and quantum algorithms.
- **Tiny Seeds on Disk, Polynomial Matrices in RAM**: Even though an expanded ML-DSA-65 signing key is `4,032` bytes of polynomial coefficients, FIPS 204 generates the entire keypair deterministically from a single **32-byte random seed (`ξ`)** using SHAKE-256 extendable-output hashing. Storing only `ξ` in `identity.key` keeps disk management compact while letting `Identity::load` re-derive the full public key at startup and verify that not a single bit of the keyfile corrupted on disk.
- **Hedged Signing Against Physical Fault Attacks**: Purely deterministic signature schemes have a subtle hardware weakness: if an attacker induces a transient CPU glitch (rowhammer, voltage fault, or container-level clock glitch) while a daemon signs the *same* challenge twice, comparing the clean signature against the glitched signature leaks algebraic equations over the private key. **Hedged signing** mixes 32 bytes of fresh OS entropy (`OsRng`) into every signing operation alongside the secret key—so even if `OsRng` ever degraded, signatures remain cryptographically secure, and while `OsRng` works normally, no two signatures over identical inputs ever repeat internal lattice nonces.
- **Why Non-Malleability Matters in Audit Chains**: In lattice signatures, a signature consists of a commitment hash, a vector of small polynomial coefficients (`z`), and a sparse carry "hint" vector. If a verifier accepted oversized coefficients or non-canonical padding in the hint vector, an attacker could tweak a valid signature's bytes to produce a *second, distinct 3,309-byte signature* that still verifies for the exact same message. Because Bowery chains signatures together in audit logs (`prev_sig_hex`), `ML-DSA.Verify` checks strict coefficient bounds (`||z||_∞ < γ₁ - β`) and canonical hint encoding—guaranteeing nobody can mutate signature bytes without invalidating verification.

---

## 2. Inside a `WhisperEnvelope`: Stopping Cross-Peer Replay

Whenever two agents whisper—or when your CLI sends a SQL query—the message rides inside a Protocol Buffer `WhisperEnvelope` capped at `128 KiB` (`MAX_FRAME_BYTES`) on the wire.

Suppose Agent A sends a valid signed command or heartbeat to Agent B, and Agent B has been compromised by an attacker. What stops Agent B from taking that exact signed packet and forwarding it verbatim to Agent C, pretending Agent A sent it to C?

If the envelope simply signed `(sender_fp || nonce || timestamp || payload)`, Agent C would verify Agent A's signature and accept the replayed packet! Adding a `recipient_fp` field on the wire solves the problem, *or* we can do one better: **sign the recipient's fingerprint without sending it on the wire at all**.

```text
What goes over the QUIC stream (WhisperEnvelope):
┌────────────────────┬──────────────┬──────────────┬────────────────────┬───────────────────────┐
│ sender_fingerprint │ nonce (u64)  │ ts_unix_ms   │ payload (protobuf) │ signature (3,309 B)   │
└────────────────────┴──────────────┴──────────────┴────────────────────┴───────────────────────┘

What ML-DSA-65 actually signs and verifies in memory:
┌──────────────────────────────┬────────────────────────┬───────────────┬─────────┬─────────┬─────────┐
│ "bowery/whisper/envelope/v2" │ recipient_fp (32 B)    │ sender_fp     │ nonce   │ ts_ms   │ payload │
│ (domain separator)           │ (SUPPLIED LOCALLY!)    │ (32 B)        │ (8 B)   │ (8 B)   │ (N B)   │
└──────────────────────────────┴────────────────────────┴───────────────┴─────────┴─────────┴─────────┘
```

When Agent A seals a message for Agent B (`sealer.seal_for(&b_fp, payload)`), it includes `b_fp` in the bytes it signs. When Agent C receives a packet, `Verifier::open` plugs **its own fingerprint (`c_fp`)** into slot 2 before verifying the ML-DSA-65 signature. A packet sealed for B fails signature verification on C immediately—saving 32 bytes on every frame while making cross-peer forwarding cryptographically impossible.

### Surviving Out-of-Order QUIC Streams Without Replays

Once the signature verifies, `Verifier::open` checks two freshness gates before decoding the inner payload:

1. **5-Minute Clock Skew Window**: Packets older or further in the future than 5 minutes (`DEFAULT_SKEW`) are dropped (`Error::ClockSkew`).
2. **128-Bit Sliding-Window Replay Guard**: Over QUIC, five concurrent bidirectional streams opened at the same millisecond (`nonces 101..=105`) often arrive out of order (`103, 101, 105, 102, 104`). Each authenticated sender gets a `u128` bitmap anchored at `highest`: bit `i` records whether `highest - i` has already arrived. Out-of-order packets within 128 nonces of the front land cleanly, duplicates fail with `Replay::AlreadySeen`, and ancient packets fail with `Replay::TooOld`. Because `Sealer` initializes its nonce counter from `current_unix_ms()` at process startup, restarting `bowery-agent` jumps its nonces forward in time rather than resetting to `0`.

---

## 3. Post-Quantum QUIC / TLS 1.3 mTLS & Sub-MTU Gossip

Every Bowery QUIC endpoint (`bowery-agent` port `9902`, `bowery-dropbox` port `443`, `bowery` CLI, `bowery-console`, and `bowery-web`) uses a dedicated post-quantum `rustls::crypto::CryptoProvider` (`bowery_whisper::tls::pq_crypto_provider`):

- **Protocol Version**: **TLS 1.3 exclusively**. TLS 1.2 is disabled across the workspace.
- **Certificate & Handshake Authentication**: Self-signed X.509 v3 DER certificates carrying `id-ml-dsa-65` (`OID 2.16.840.1.101.3.4.3.18`, RFC 9881) in `signatureAlgorithm` and `SubjectPublicKeyInfo`, authenticated in TLS 1.3 `CertificateVerify` using IANA `SignatureScheme::ML_DSA_65` (`0x0905`). `PinnedCertVerifier` and `DropboxClientCertVerifier` reject any non-ML-DSA-65 certificate at the SPKI parser boundary.
- **Key Exchange**: Pure **NIST FIPS 203 ML-KEM-768** (`NamedGroup::MLKEM768`, `0x0201`). No classical ECDHE (`X25519`, `secp256r1`, `secp384r1`) is offered or accepted on any Bowery QUIC endpoint.
- **256-Bit Session AEAD**: Session traffic negotiates only **256-bit AEAD** cipher suites (`TLS13_AES_256_GCM_SHA384` and `TLS13_CHACHA20_POLY1305_SHA256`), maintaining >=128-bit symmetric security against Grover's algorithm. (RFC 9001 §5.2's mandatory QUIC v1 `Initial` packet obfuscator is isolated to unencrypted `Initial` headers while 128-bit session packet keys are physically disabled.)
- **External `WebPKI` Clients (`bowery vt`, `bowery notify`, `bowery model fetch`)**: Outbound HTTPS and SMTP connections install `external_webpki_pq_crypto_provider()` and enforce TLS 1.3 minimum, 256-bit AEAD only, and post-quantum key exchange (`MLKEM768` and hybrid `X25519MLKEM768` `0x11ec` with standalone classical `X25519` shares suppressed so classical downgrade cannot occur).
- **Sub-MTU Gossip Framing (`BWG2`)**: Because ML-DSA-65 verifying keys (`2,604` B base64) and signed `MembershipGrant` / `LogReport` values (`~4.5 KB` base64) exceed a single 1,500-byte Ethernet frame, `bowery-mesh` wraps `chitchat` in `ChunkedUdpTransport`, slicing large gossip messages into `<= 1,200`-byte UDP frames (RFC 9000 safe path MTU) so IP fragmentation drops can never stall cluster convergence.

---

## 4. Sealing Telemetry Across an Untrusted DMZ (`SealedBox` v2)

Inside your trusted mesh, QUIC mTLS encrypts traffic hop-by-hop between peers. Across the **Edge Diode**, however, there is a deliberate middleman: `bowery-dropbox`, sitting on an exposed DMZ host (`UDP/443`).

If an attacker gets `root` on the DMZ dropbox—or captures years of encrypted UDP/443 packets for future quantum decryption—they must not be able to read a single process execution, alert, or command argument.

To achieve that, your internal bridge holds a static **NIST FIPS 203 ML-KEM-768 keypair** (`bridge-seal.key`, `version = 2`, 64-byte `(d || z)` seed), generated with `bowery key generate-seal`:

```bash
# Run once on your internal bridge server:
$ sudo bowery key generate-seal --out /var/lib/bowery/bridge-seal.key
$ sudo bowery key seal-info /var/lib/bowery/bridge-seal.key
```

```text
path:            /var/lib/bowery/bridge-seal.key
seal_pubkey_b64: <base64-encoded 1,184-byte ML-KEM-768 encapsulation key>
```

You place only that `seal_pubkey_b64` (`bridge_seal_pubkey_b64`) into your untrusted edge hosts' `/etc/bowery/agent.toml`. For every batch `seq`, the edge host runs ML-KEM-768 encapsulation (`crates/bowery-crypto/src/seal.rs`):

1. Validates the 1,184-byte `ML-KEM-768` encapsulation key (`FIPS 203 §7.2` modulus check), encapsulates a fresh 32-byte shared secret `ss` into a `1,088`-byte KEM ciphertext `kem_ct`, and samples a fresh 12-byte nonce.
2. Runs `HKDF-SHA256` over `ss` with `info = "bowery/crypto/ml-kem-768-seal/key/v2" || SHA-256(kem_ct || recipient_ek)` to derive a one-time 256-bit key (binding both the KEM ciphertext and recipient encapsulation key into key derivation), then zeroizes `ss` and `key` on drop.
3. Encrypts the ML-DSA-65-signed inner envelope with **256-bit ChaCha20-Poly1305** (`0x02 || kem_ct (1,088 B) || nonce (12 B) || ciphertext || tag (16 B)`), binding sender, bridge, and sequence number as Associated Authenticated Data (AAD):
   ```text
   AAD = "bowery/edge-seal/v1|<edge_fp_hex>|<bridge_fp_hex>|<seq>"
   ```

On decryption, `ML-KEM-768.Decaps` uses FIPS 203 constant-time implicit rejection (`z`), so malformed KEM ciphertexts yield a pseudorandom key rejected uniformly by Poly1305 MAC verification without timing side channels.

### Concept Explainer: How Key Encapsulation (`ML-KEM-768`), Context Binding & Implicit Rejection Work

Engineers accustomed to Diffie-Hellman (`X25519` or ECDHE) often expect asymmetric encryption to look like two parties symmetrically multiplying each other's public points (`a * B == b * A`). Post-quantum lattice schemes cannot perform non-interactive symmetric point multiplication cleanly; instead, they expose a cleaner abstraction called a **Key Encapsulation Mechanism (KEM)**:

```text
  Edge Host (has Bridge's 1,184 B public EncapsKey)          Internal Bridge (holds secret DecapsKey + secret z)
┌───────────────────────────────────────────────────┐      ┌───────────────────────────────────────────────────┐
│ 1. ML-KEM.Encaps(EncapsKey)                       │      │ 1. ML-KEM.Decaps(DecapsKey, kem_ct)               │
│    ──► 32-byte random shared_secret (ss)          │      │    • Valid ct?   ──► recovers exact 32-byte ss    │
│    ──► 1,088-byte kem_ct (sent in SealedBox)      │─────►│    • Tampered ct?──► outputs PRF(z || kem_ct)     │
│                                                   │      │      in CONSTANT TIME (no early error branch!)    │
│ 2. key = HKDF(ss, info = domain || H(kem_ct||ek)) │      │ 2. key = HKDF(ss, info = domain || H(kem_ct||ek)) │
│ 3. ChaCha20-Poly1305.Seal(key, nonce, AAD, msg)   │      │ 3. ChaCha20-Poly1305.Open(key, nonce, AAD, ct)    │
└───────────────────────────────────────────────────┘      └───────────────────────────────────────────────────┘
```

Three subtle cryptographic mechanisms inside `SealedBox` v2 are worth understanding:

1. **One-Shot Non-Interactive Sealing**: Unlike TLS (where client and server exchange `ClientHello` and `ServerHello` live), an `[edge]` host never talks directly to the internal `[bridge]`. With `ML-KEM-768`, `Encaps` generates both the fresh 256-bit `shared_secret` and the `1,088`-byte capsule (`kem_ct`) locally in one step using only the bridge's static public key.
2. **KEM Combiner Context Binding (`H(kem_ct || recipient_ek)`)**: In raw lattice KEMs, an attacker who controls the middlebox (`bowery-dropbox`) might attempt a *key-substitution* or *re-encapsulation* edge case if the derived symmetric key depended solely on `ss`. Hashing **both** `kem_ct` and the bridge's exact `1,184`-byte public key into `HKDF-SHA256`'s `info` string binds the symmetric key irrevocably to that exact capsule and intended recipient.
3. **Associated Authenticated Data (AAD) & Implicit Rejection (`z`)**:
   - **AAD** (`"bowery/edge-seal/v1|<edge_fp>|<bridge_fp>|<seq>"`) is cleartext context fed into the Poly1305 authentication tag *without* repeating it inside the ciphertext. If `bowery-dropbox` tries to swap a `SealedBox` from `honeypot-1` into `bastion-2`'s queue—or alter its sequence counter—the bridge computes a different AAD string and Poly1305 rejects the frame before parsing a single protobuf byte.
   - **Implicit Rejection** solves famous adaptive chosen-ciphertext timing attacks (the lattice cousin of RSA's Bleichenbacher oracle). In naive lattice decryption, if an attacker flips bits in `kem_ct` and measures whether the server returns `"KEM Error"` in 12 microseconds versus `"AEAD MAC Error"` in 19 microseconds, thousands of probes can map out the private lattice boundaries! FIPS 203 stores a secret random 32-byte value `z` inside `bridge-seal.key`. Whenever `kem_ct` fails internal re-encryption validation, `Decaps` **does not return an error**—it takes the exact same CPU cycles to return `SHAKE-256(z || kem_ct)`, handing a deterministic bogus key to ChaCha20-Poly1305 so every failure exits through the exact same Poly1305 MAC check in constant time.

---

## 5. The Forward-Secure Ratchet: Protecting the Past When an Edge Host Falls

Public-key sealing blinds the DMZ broker, but what happens when the **edge host itself** gets rooted?

If batches were only protected by the edge agent's static ML-DSA-65 `identity.key`, an attacker who steals `identity.key` at `14:00:00.300` could try to forge valid signatures for `14:00:00.000`. `EdgeChainSigner` (`crates/bowery-crypto/src/ratchet.rs`) closes that window using a **one-way 256-bit symmetric key ratchet** (`SHA-256` + `HMAC-SHA256`, 128-bit post-quantum security):

```text
Boot (seq = 0):
  Sample random 16-byte boot_id and random 32-byte K_0
  Send K_0 ONLY inside seq=0's ML-KEM-768 SealedBox (only the internal bridge can ever decrypt K_0!)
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

Because SHA-256 is one-way and every prior key `K_0 .. K_{n-1}` is overwritten in memory microseconds after sealing its batch, an attacker who dumps root memory at `batch 42` **cannot compute a valid ratchet HMAC for `batch 41`**. And if the attacker restarts `bowery-agent` (or clones `identity.key` onto another VM to start a fresh `seq = 0` chain), the bridge sees a new `boot_id` and immediately raises an **`evade.edge_chain_anomaly` (`suspicion = 1.0`)** alert.

### Concept Explainer: Transport Forward Secrecy vs. On-Host Forward Integrity

Most engineers know **Transport Forward Secrecy** from TLS 1.3: because every QUIC connection generates an ephemeral `ML-KEM-768` keypair and discards it when the socket closes, stealing a server's long-term `identity.key` next month does not let an eavesdropper decrypt last month's pcaps.

On an endpoint security sensor, however, the attacker isn't just sniffing the wire—**they break into the endpoint itself and read its memory as `root`**. That calls for a less familiar cryptographic primitive first formalized by Bellare and Yee for tamper-evident logging (and later made famous in messaging by Signal's symmetric KDF chain): **On-Host Forward Integrity**.

Why isn't signing each batch with `identity.key` enough? Because `identity.key` has to stay on disk so the agent can authenticate itself after a reboot. The moment an intruder escalates to `root`, they possess `identity.key` and can sign *anything* with any backdated timestamp they please!

The symmetric ratchet solves this by creating a **ephemeral secret (`K_0`) that even the edge host forgets**:
1. At daemon boot (`seq = 0`), the edge host generates `K_0` in RAM, locks a copy inside `batch 0`'s `ML-KEM-768` `SealedBox` (which *only* the internal bridge can open—not even the edge host can re-open a `SealedBox` once sealed!), authenticates `batch 0`, overwrites `K_0` with `K_1 = SHA-256(domain || K_0)`, and wipes `K_0` from memory.
2. Ten minutes later, at `batch 2,400`, an intruder roots the server and dumps `/proc/<agent_pid>/mem`. They find `identity.key` and `K_2400`.
3. To rewrite or forge `batch 2,399` (the batch recording their initial webshell command!), they would need `K_2399`—which requires inverting SHA-256. They can control the future from `2,400` onward (or kill the daemon, forcing a new `boot_id`), **never** rewrite the past that already left the box.

---

## 6. Reference: Domain-Separation Prefixes & Non-Cryptographic Parsers

Whenever one ML-DSA-65 key signs multiple data types—envelopes, membership grants, revocations, alert silences, audit logs—an attacker might attempt a *cross-protocol confusion* attack. Bowery prevents this globally by prepending a unique ASCII domain tag to every signed or hashed byte buffer:

| Domain Tag | Where It Is Used |
|---|---|
| `bowery/whisper/envelope/v2` | Recipient-bound ML-DSA-65 `WhisperEnvelope` signatures over QUIC |
| `bowery/whisper/tier1/v1` | 8-byte Tier-1 privacy fingerprint hashing for Bloom adverts |
| `bowery/mesh/membership-grant/v1` | Operator-signed ML-DSA-65 `MeshPeer` enrollment grants (`--role mesh`) |
| `bowery/mesh/membership-grant/v2` | Role-locked ML-DSA-65 `EdgeIngress` grants (`--role edge`) |
| `bowery/mesh/revocation/v1` | Permanent ML-DSA-65 peer identity revocations (`bowery trust revoke`) |
| `bowery/mesh/alert-silence/v1` | Operator-signed ML-DSA-65 CRDT alert silences (`bowery alerts silence`) |
| `bowery/mesh/log-report/v1` | Gossiped ML-DSA-65 `events.db` sequence high-water tamper witnesses |
| `bowery/operator-authorization/v1` | Multi-agent `--fanout` and `--via` reverse-SQL ML-DSA-65 delegation |
| `bowery/audit/envelope/v1` | Hash-chained active-response ML-DSA-65 `AuditEnvelope` v3 records |
| `bowery/crypto/ml-kem-768-seal/...` | ML-KEM-768 `SealedBox` v2 HKDF-SHA256 salt and key info |
| `bowery/edge-seal/v1\|<edge>\|<bridge>\|<seq>` | 256-bit ChaCha20-Poly1305 AAD binding for DMZ `SealedBox` frames |
| `bowery/edge-batch-digest/v1` (`-step`, `-mac`) | Forward-secure 256-bit edge hash chain and symmetric ratchet |
| `bowery/ht-host/v1\0`, `ht-lure/v1`, `ht-blind/v1\0` | Split-key 256-bit honeytoken host seeds, HKDF lures, and blinded SQL hashes |

> **Note on OS Package Provenance (`dpkg` `.md5sums`)**: The `md-5` crate appears strictly inside `bowery-analysis/src/provenance.rs` solely to read Debian/Ubuntu's OS-supplied `/var/lib/dpkg/info/*.md5sums` database format when RPM's SHA-256 header database is absent. MD5 is never used for any Bowery security boundary, identity, baseline key, signature, or wire protocol (all binary baselines and corroboration fingerprints use SHA-256).
