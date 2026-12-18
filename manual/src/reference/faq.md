# Frequently Asked Questions (FAQ) & Glossary

---

## 1. Architecture & Design FAQ

### Q1: Does The Bowery really have no backend server or database cluster?
**Yes.** Every `bowery-agent` maintains its own bounded SQLite `baseline.db` and `events.db` locally on disk, makes detection verdicts locally, whispers directly to peers over mTLS-pinned QUIC, and buffers alerts in a local 72-hour ring. Operator tools (`bowery`, `bowery-console`, `bowery-web`, `bowery notify`) are stateless or local-archive clients that dial any agent directly using an Ed25519 keypair. Even `bowery-dropbox` (optional, for untrusted DMZ hosts only) is a stateless, RAM-only encrypted dead-drop with zero database on disk.

### Q2: If alerts live on each host, can't an attacker who gets `root` just delete their own alerts?
**Not if you run `bowery notify` or `bowery-console`.** An agent's in-memory inbox is explicitly treated as a *delivery buffer*, not a system of record. Both `bowery notify` (run every few minutes from a `systemd` timer on an operator box) and `bowery-console` drain every alert into `~/.bowery/alerts.db` off-host *before* threshold filtering. For untrusted `[edge]` hosts, `[bridge]` agents pull and mirror high-signal events and alerts off-host into `/var/lib/bowery/edge-logs/<edge_fp>.db` within `0ms`–`250ms` of occurrence. Furthermore, truncating `events.db` trips `evade.event_log_rollback` via gossiped `LogReport` sequence witnesses, and stopping the daemon trips `peer.silent` on neighbors.

### Q3: Why does Whisper Q&A confirm alerts when peers have *never* seen a binary (`peers_unseen`), instead of when peers *have* seen it?
Because in endpoint defense, **prevalence argues benignity and absence across role-similar peers argues anomaly**. If 5 web servers all execute a custom internal binary, it is part of your build; if 1 web server executes an unpackaged binary that 4 sibling web servers with mature (>72h) baselines have **never** seen, that quorum confirms a host-specific anomaly.

### Q4: What happens on a single-node deployment with zero peers?
**Every local detection works at full strength.** Rarity, package provenance, lineage (`nginx → sh`), privilege escalation (`sudo`/`pkexec`), file-write & credential-read watches, honeytokens, 5-encoding DLP, local Qwen3 LLM triage, YARA scanning, and SQL queries all execute locally first without waiting for the mesh. Only peer quorum confirmation and cross-host corroboration stand down cleanly.

### Q5: Why does Bowery use `chitchat` over unauthenticated UDP/9901 if security is paramount?
Because separating **discovery** (UDP/9901) from **trust** (mTLS-pinned QUIC UDP/9902 + Ed25519 envelopes) eliminates shared cluster passwords. If discovery required a cluster-wide pre-shared key, compromising one node would leak that key everywhere. Instead, gossip is treated strictly as untrusted routing hints, while every peer pin under `enrollment = "grant"` requires an offline operator-signed `MembershipGrant` bound to that specific peer's Ed25519 public key.

---

## 2. Edge Diode & `bowery-dropbox` FAQ

### Q6: What happens if an attacker compromises `bowery-dropbox` in the DMZ?
They gain **zero plaintext telemetry** and **zero control over internal or edge hosts**:
- Batches are encrypted end-to-end (`SealedBox`: X25519 + HKDF-SHA256 + ChaCha20-Poly1305) to the internal `[bridge]`'s `SealPublicKey`. `bowery-dropbox` does not possess `bridge-seal.key`.
- AAD binds `edge_fp | bridge_fp | seq`, and inner envelopes carry the edge host's Ed25519 signature + forward-ratchet HMAC tag, so the broker cannot forge, modify, reorder, or cross-attribute batches.
- Reverse SQL commands require end-to-end `OperatorAuthorization` verified directly by the `[edge]` host, and `SqlChunk` responses are signed directly by the `[edge]` host for the operator. The worst a compromised dropbox can do is drop traffic (availability DoS, visible immediately via missing heartbeats/cursors).

### Q7: Can an untrusted `[edge]` host pivot into the internal mesh or poison Whisper quorums?
**No.** `[edge]` agents carry `GrantRole::EdgeIngress` (`v2` domain-separated signature), which internal mesh nodes unconditionally reject with `GrantError::RoleMismatch` even if `enrollment = "tofu"`. `[bridge]` agents dial `bowery-dropbox` outbound, never pin `[edge]` keys in `KnownNeighbors`, and send **zero bytes back** when running proxy Whisper Q&A for edge candidates.

### Q8: If an attacker roots an `[edge]` host and steals its `identity.key`, can they rewrite batches pushed 10 seconds earlier?
**No.** `EdgeChainSigner` ratchets its symmetric key `K_{n+1} = SHA-256(step || K_n)` and **zeroizes `K_n` in RAM immediately** after sealing batch `n` (with `K_0` transmitted only inside `seq == 0`'s `SealedBox`). An attacker dumping memory at batch `n` cannot invert SHA-256 to compute valid HMAC ratchet tags for batches `0 .. n-1`, and starting a new process generates a new `boot_id` flagged immediately on the bridge as `ChainAnomaly::SessionReset` (`evade.edge_chain_anomaly`, `suspicion = 1.0`).

---

## 3. Honeytokens & DLP FAQ

### Q9: Why are honeytoken lure files installed with mode `0644` (world-readable) when `/etc/bowery/agent.toml` is `0600`?
Decoys exist to be read by compromised web apps, unprivileged attacker shells, and prompt-injected AI coding agents running under non-root UIDs! If a decoy `.00-deploy.env` were `0600 root:root`, non-root processes could never ingest the poisoned credential (and on non-BPF-LSM hosts wouldn't receive decoy bytes). Conversely, `/etc/bowery/agent.toml` and `/var/lib/bowery/*.seed` **must** be `0600` so unprivileged processes cannot inspect your configuration to learn which files are decoys.

### Q10: How does the 5-encoding Aho-Corasick screener catch Base64-encoded secrets without Base64-decoding `argv`?
Base64 maps 3 raw bytes to 4 characters, meaning a secret embedded inside any larger data structure (`tar`, JSON, full `.env` file) appears in one of **3 deterministic character alignments** (`byte_offset mod 3 ∈ {0, 1, 2}`). Bowery pre-computes the interior quantum-aligned substrings for all three phases (in both standard `+/` and URL-safe `-_` alphabets), plus raw ASCII and lowercase/uppercase hex, compiling all variants into a single linear-time `AhoCorasickKind::DFA`. Regardless of where a token sits inside `cat .env | base64 -w0`, one `O(n)` byte scan catches and redacts it before storage.

### Q11: Can an operator leak live honeytoken secrets by running `SELECT * FROM bowery_honeytokens`?
**Never.** Neither `baseline.db` nor `bowery_honeytokens` stores plaintext tokens; `token_blind_hash` exposes only `hex(SHA-256("bowery/ht-blind/v1\0" || token))`.

---

## 4. Operations, Performance & Compatibility FAQ

### Q12: What is the CPU, RAM, and disk footprint of `bowery-agent`?
- **Without embedded LLM** (default / mock LLM): ~15–40 MiB RSS, <1% CPU on typical server workloads, ~100 MiB bounded `events.db` (500,000 rows) + ~5–15 MiB `baseline.db`.
- **With `Qwen3-0.6B-Q4_K_M` (`--features llm-llama-cpp`)**: ~600–900 MiB RSS (`bowery-agent.service` sets `MemoryHigh=2G`, `MemoryMax=3G`), bursts 1 worker thread for ~0.5–3s only when an alert clears `invocation_threshold = 0.7`.
- **SD-Card / Raspberry Pi Note**: Lower `[eventlog] max_rows` (e.g., `100000`) on wear-sensitive microSD cards.

### Q13: Does Bowery work on Raspberry Pi / ARM64 (`aarch64`) and kernels without BPF-LSM?
**Yes.** All 7 sensor probes (`exec`, `exit`, `connect`, `file`, `module`, `ptrace`, `fork`), `sys_enter_openat` honeytoken basename tripwires, `inotify` self-healing, `pidfd` `process-kill`, local `Qwen3-0.6B`, federated SQL, and Edge Diode run cleanly on `aarch64` kernels with `CONFIG_BPF_LSM=n`. Only kernel-synchronous `-EPERM` / `-EACCES` blocking (`[response] engine = "bpf-lsm"` and the kernel read-block half of `deny-and-kill`) requires `CONFIG_BPF_LSM=y`.

### Q14: Why does `bowery-agent` use C `libyara` instead of pure-Rust `yara-x`?
`bowery-agent.service` enforces `MemoryDenyWriteExecute=yes` (`W^X`). `yara-x` JIT-compiles WASM rules into executable memory pages (`PROT_WRITE` → `PROT_EXEC`), which systemd's seccomp filter forbids. Vendored `libyara` interprets bytecode purely in non-executable data pages.

### Q15: Why can't I query `PRAGMA table_info(processes)` or `INSERT` temp tables in `bowery exec sql`?
`bowery-sql` attaches a strict `SELECT`-only SQLite `set_authorizer` callback that denies all DDL, DML, `ATTACH`, and `PRAGMA` operations to harden the network-reachable SQL surface. Use `bowery tables`, `:schema <table>` in `bowery-console`, or click any table in `bowery-web` to inspect columns.

### Q16: Why is `processes.cmdline` empty (`NULL` / blank) in my SQL query results?
Process command lines routinely contain inline database passwords, bearer tokens (`--token=...`), and sensitive paths. To prevent `--fanout` queries from leaking secrets across hosts (`SECURITY-AUDIT-PHASE9 F-8`), `[sql] expose_cmdline` defaults to `false`. Set `[sql] expose_cmdline = true` in `/etc/bowery/agent.toml` on hosts where full `cmdline` visibility via `processes` is desired. *(Note: `bowery_events.args` is DLP-scrubbed for honeytokens and recorded for `exec` history.)*

### Q17: Can an attacker use prompt injection in a filename or command argument to trick Qwen3 into hiding their alert?
**No.** Model suspicion damping is hard-floored at **40% of the deterministic pre-filter score**, model output is isolated in `model_explanation` (never overwriting the deterministic `rationale`), and `suggested_actions` cannot invoke arbitrary commands.

### Q18: Why does `bowery alerts unsilence` re-issue a silence with `weight = 1.0` instead of deleting the row?
In a peer-to-peer mesh without a central database, deleting a record does not converge reliably across temporarily offline nodes (a peer rejoining later would still hold the old silence). Re-issuing the identical content-addressed `sil-<32hex>` pattern with a newer `issued_unix_ms` timestamp and `weight = 1.0` (multiplier `1.0` = zero suppression) converges deterministically across every multi-hop relay as a state-based CRDT.

### Q19: How do I safely access `bowery-web` on a remote server if it refuses `--listen 0.0.0.0:8787`?
Keep `bowery-web` bound to `127.0.0.1:8787` and tunnel over SSH (`ssh -L 8787:127.0.0.1:8787 user@host`). Because `bowery-web` holds your `operator.key` in memory to sign queries and silences, SSH provides mutual strong authentication without exposing an unauthenticated HTTP port to LAN/WAN scanners.

### Q20: What happens if VirusTotal rate-limits (`HTTP 429`) or is unreachable during `bowery notify`?
**It fails open and emails you the alert.** VirusTotal screening is strictly operator-side, opt-in, hash-only (zero file uploads), and permitted **only** to suppress an alert on a positive known-clean verdict. Unknown hashes, missing keys, spent quotas, and network errors always deliver the alert.

---

## 5. Terminology Glossary

| Term | Definition |
|---|---|
| **Achlioptas `RoleVector`** | 32-dimensional sparse random projection of a host's executable path-prefix distribution, gossiped every `60s` so agents pick cosine-similar peers for Whisper Q&A. |
| **`AlertSilence`** | Operator-signed, cluster-bound, mandatory-expiry, hash-pinned CRDT record (`sil-<32hex>`) that damps or suppresses matching alerts at the `AlertInbox` choke-point while counting `matched` hits. |
| **`bowery-dropbox`** | Standalone, zero-knowledge, RAM-only QUIC `UDP/443` DMZ broker buffering X25519-sealed `EdgeBatch`es in isolated per-sender rings between `[edge]` and `[bridge]` nodes. |
| **`CoverageBar`** | Maturity gate (`min_baseline_binaries = 64` and `min_baseline_age = 72h`) a responder must clear before voting `seen_count = 0`; unmet responders return `Refused`. |
| **Edge Diode (`[edge]` / `[bridge]`)** | Two-hop outbound-only telemetry architecture isolating untrusted public/honeypot hosts from the internal gossip/whisper mesh while preserving off-host SQLite mirroring and 1-way proxy corroboration. |
| **`Episode`** | Logical incident unit grouping an initial pre-filter alert together with its subsequent superseding refinements (Whisper Q&A confirmation, `Familiar`/`Habitual` damping, and 1st/2nd-pass LLM explanations). |
| **`Familiar` / `Habitual`** | Corroboration outcomes indicating peers possess the same package/program at a different build (`Familiar`) or perform the same watched file access on a staggered timer outside the active window (`Habitual`), damping prevalence noise without ever overriding `TAMPER_RULES`. |
| **`Fingerprint`** | 32-byte (`64`-char lowercase hex) `SHA-256` digest of an Ed25519 `VerifyingKey` — the permanent cryptographic identity of every agent, broker, and operator. |
| **`HostSeed` / `OrgMasterSeed`** | Split-key honeytoken secrets: `OrgMasterSeed` stays offline on the operator workstation; `HostSeed = HMAC-SHA256(OrgMasterSeed, domain \|\| agent_fp)` synthesizes deterministic decoys on one host without exposing sibling hosts. |
| **`LogWitness`** | Gossiped peer check verifying each neighbor's signed `events.db` `AUTOINCREMENT` `highest_seq` never steps backward (`evade.event_log_rollback`). |
| **`MembershipGrant`** | Offline operator-signed credential binding `(agent_fp, cluster_id, expiry, GrantRole)` — `MeshPeer` (`v1`) admits internal peers under `enrollment = "grant"`, while `EdgeIngress` (`v2`) admits untrusted edge nodes exclusively to `bowery-dropbox`. |
| **`SealedBox`** | Ephemeral-static X25519 + HKDF-SHA256 + ChaCha20-Poly1305 ciphertext frame (`0x01 \|\| eph_pk \|\| nonce \|\| ct \|\| tag`) encrypting `EdgeBatch`es end-to-end from `[edge]` to `[bridge]`. |
| **`SETTLE` Delay** | `2s` pre-dispatch pause before cross-host corroboration queries so the peer's asynchronous `eBPF → SQLite WAL` writer commits its half of an event before answering, preventing false `Denied` races. |
| **Tier-1 / Tier-2 Fingerprint** | Tier-2 is a binary's full 32-byte `SHA-256`; Tier-1 is an 8-byte domain-separated hash truncation inserted into gossiped `BloomAdvert` filters. |
