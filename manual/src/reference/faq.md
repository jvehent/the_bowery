# Chapter 19: Frequently Asked Questions & Glossary

---

## Architecture & Philosophy

### Is there really no central backend server at all?
Really none. Every `bowery-agent` keeps its own bounded SQLite `baseline.db` and `events.db` on local disk, makes detection decisions locally, whispers directly to peers over mTLS-pinned QUIC, and holds alerts in a 72-hour delivery ring. Operator tools (`bowery`, `bowery-console`, `bowery-web`, `bowery notify`) are pure client binaries authenticated by your `~/.bowery/operator.key`. Even `bowery-dropbox`—used only if you choose to monitor untrusted DMZ/honeypot hosts—is a stateless, RAM-only encrypted dead-drop with zero database on disk.

### If alerts live in each server's RAM, can't a root attacker just restart the agent to wipe their alerts?
They can wipe the server's *in-memory delivery buffer*, which is why `bowery notify` (running every few minutes on a systemd timer on your jumpbox or home server) and `bowery-console` drain every alert off-host into **`~/.bowery/alerts.db`** before applying notification filters. On untrusted `[edge]` hosts, internal `[bridge]` nodes drain alerts and high-signal events off-host within `0ms`–`250ms` into `/var/lib/bowery/edge-logs/<edge_fp>.db`. Meanwhile, wiping `events.db` regresses SQLite's monotonic sequence counter below what neighbors witnessed in gossip (`evade.event_log_rollback`), and stopping the agent trips `peer.silent` on neighbors.

### Does Bowery still work if I install it on just *one* Linux server?
Yes—at full local detection strength. Every eBPF sensor, package provenance check, service lineage rule (`nginx → sh`), `sudo`/`pkexec` escalation detector, 38 file/credential rules, split-key honeytoken tripwire, 5-encoding DLP scrubber, `incident.bundle` multi-rule correlator, optional local `Qwen3.5` analyzer, YARA scanner, and SQL table runs locally first without waiting on any peer. When you add a second and third node later, neighborhood corroboration lights up automatically.

### Why does a Whisper quorum count peers that have *never* seen a binary, rather than peers that *have*?
Because across servers doing the same job, **shared binaries are normal and one-off binaries are suspicious**. If four web servers all run `/opt/app/worker`, it's your deployment. If one web server runs `/var/tmp/.sync` and four mature sibling web servers have **never** seen that hash or package, your neighborhood just spotted an outlier.

---

## Edge Diode & `bowery-dropbox`

### What if an attacker breaks into the DMZ box running `bowery-dropbox`?
They get **zero plaintext** and **zero command authority**:
- Every batch pushed by an `[edge]` host is encrypted with ML-KEM-768 + ChaCha20-Poly1305 (`SealedBox`) to the internal `[bridge]`'s public key. `bowery-dropbox` holds no decryption key.
- Sender, bridge, and batch sequence number are bound into ChaCha20-Poly1305 AAD (`edge_fp|bridge_fp|seq`) plus an inner ML-DSA-65 signature and forward ratchet, so the broker cannot forge, reorder, or swap batches between senders.
- Even during `--via` reverse SQL, the edge host verifies *your* operator ML-DSA-65 signature directly and seals `SqlChunk` rows directly for *your* key. A compromised dropbox can drop packets (availability DoS), nothing more.

### Can an attacker who roots an `[edge]` honeypot pivot through Bowery into my internal mesh?
No. Edge nodes carry `--role edge` (`GrantRole::EdgeIngress`) certificates signed under a separate `v2` cryptographic domain. Internal mesh nodes unconditionally reject `EdgeIngress` grants (`RoleMismatch`) under both `grant` and `tofu` enrollment. Furthermore, internal `[bridge]` nodes dial `bowery-dropbox` **outbound** on `UDP/443`, never pin edge keys into `KnownNeighbors`, and send **zero bytes back** after running proxy Whisper rounds.

---

## Honeytokens & Multi-Encoding DLP

### Why are honeytoken files created `0644` (world-readable) while `agent.toml` is `0600`?
Think about who you are trying to catch! Webshells (`www-data`), compromised containers, and prompt-injected AI coding assistants (`claude`, `codex`, `cursor`) usually run as unprivileged non-root users. Decoys like `/var/opt/runtime/.00-deploy.env` *must* be readable (`0644`) so unprivileged intruders swallow the poisoned token. Conversely, `/etc/bowery/agent.toml` and `/var/lib/bowery/*.seed` are locked to `0600` (`root:root`) so non-root processes cannot peek at your config to see which files are traps—and even *trying* to open `agent.toml` fires `recon.read_bowery_config` (`0.95`) at syscall entry!

### How can Bowery spot a Base64-encoded decoy inside `curl` without Base64-decoding every command line?
Base64 turns every 3 raw bytes into 4 characters. That means a token embedded at *any* byte offset inside a larger `.env` file, tar archive, or JSON payload can only ever appear in **three possible Base64 character alignments** (`offset mod 3` = `0`, `1`, or `2`). Bowery pre-computes the interior characters for all three Base64 alignments (both standard `+/` and URL-safe `-_`), plus raw ASCII and lowercase/uppercase hex, compiling all of them into a single `O(n)` `AhoCorasickKind::DFA`. One fast byte scan catches and redacts `<REDACTED:honeytoken:...>` before anything hits disk.

---

## Daily Operations, Performance & Tuning

### How much RAM, CPU, and disk does `bowery-agent` use?
- **Standard build (no on-host LLM)**: ~15–40 MiB RAM, well under 1% CPU on typical server workloads, ~100 MiB capped `events.db` (500,000 rows) + ~5–15 MiB `baseline.db`.
- **With on-host `Qwen3.5-0.8B-Q4_K_M` (`--features llm-llama-cpp`, Pi / edge)** or **`Qwen3.5-2B-Q4_K_M` (servers / Windows Vulkan GPU)**: ~0.8–1.8 GiB RAM (`bowery.slice` caps at `2G` high / `3G` max; raise to `4G`/`5G` for `>=2B` models on CPU), waking a single background worker thread only when an alert crosses `0.7` suspicion. Everything — including `incident.bundle` correlation — continues to work identically without an LLM configured.
- **On microSD-backed Raspberry Pis**: Lower `[eventlog] max_rows = 100000` in `/etc/bowery/agent.toml` to minimize SD-card write wear.

### Why use vendored C `libyara` instead of pure-Rust `yara-x`?
Because `bowery-agent.service` enforces `MemoryDenyWriteExecute=yes` (`W^X`). `yara-x` JIT-compiles rules into executable memory pages, which `W^X` forbids; `libyara` runs a pure bytecode interpreter in non-executable data memory, keeping the daemon's memory sandbox intact.

### Why is `processes.cmdline` blank in SQL queries while `bowery_events.args` has arguments?
Live daemon command lines in `/proc/<pid>/cmdline` frequently hold long-lived secrets (`--redis-pass=...`). Keeping `[sql] expose_cmdline = false` by default prevents `--fanout` queries from scraping secrets across peers unless you opt a host in. Historical `bowery_events.args` is recorded at `execve` time after passing through the 5-encoding honeytoken DLP scrubber.

### Why does `bowery alerts unsilence` re-push a silence with `weight = 1.0` instead of deleting it?
In a peer-to-peer mesh with no central database, "delete row X" fails whenever a node is rebooting during the push—when it comes back online, it still holds the old silence. Re-signing the identical content-addressed `sil-<32hex>` pattern with a newer timestamp and `weight = 1.0` (multiplier `1.0` = zero damping) converges cleanly across every multi-hop relay like a CRDT!

### What happens if VirusTotal is down or rate-limited (`HTTP 429`) when `bowery notify` runs?
**It fails open and sends you the alert.** VirusTotal lookups happen exclusively on your operator box (never on monitored servers, and never uploading files), and may *only* suppress an alert when engines return a positive known-clean record. Outages, missing keys, spent quotas, and unknown hashes always deliver the alert.

---

## Glossary of Bowery Terms

| Term | Plain-English Meaning |
|---|---|
| **3-Phase Base64 DFA** | Multi-encoding DLP technique that pre-computes all three `offset mod 3` Base64 alignments (`+/`, `-_`), raw ASCII, and lower/upper hex into one `O(1)`-per-byte `AhoCorasickKind::DFA` to scrub honeytokens at wire speed. |
| **Achlioptas `RoleVector`** | A compact 32-float Johnson–Lindenstrauss projection (`{-√3, 0, +√3}`) of a host's executable path prefixes, gossiped every `60s` so sibling servers whisper to peers with matching workloads without manual tags. |
| **`AlertSilence`** | An operator-signed, expiring, hash-pinned CRDT register (`sil-<32hex>`) that mutes or damps a benign alert pattern; `unsilence` converges across offline nodes by re-signing at `weight = 1.0`. |
| **`bowery-dropbox`** | Standalone, zero-knowledge `UDP/443` DMZ locker that holds ML-KEM-768-encrypted edge telemetry in isolated per-sender RAM rings until an internal `[bridge]` drains it. |
| **`BTF` & `BPF-LSM (KRSI)`** | Kernel BPF Type Format (`/sys/kernel/btf/vmlinux`) and Linux Security Module hooks (`file_open`, `bprm_check_security`) enabling zero-dependency struct layout validation and synchronous `-EPERM` access/exec denial. |
| **`BWG2` Sub-MTU Framing** | Authenticated `≤ 1,200`-byte UDP gossip chunking envelope (`crates/bowery-mesh/src/wire.rs`) that carries post-quantum `ML-DSA-65` identities across VPNs and WANs without IP fragmentation blackholes. |
| **`CoverageBar`** | The maturity bar (`64` distinct binaries and `72 hours` of observation) an agent must clear before voting *"never seen it"* in Whisper quorums; younger or blind agents reply `Refused`. |
| **Edge Diode (`[edge]` / `[bridge]`)** | Two-hop outbound-only QUIC architecture enforcing unidirectional flow via RFC 9000 `0`-stream credits and custom X.509 OID `1.3.6.1.4.1.59999.1.1` Zero-RTT capability grants. |
| **`Episode`** | One logical security event across its lifecycle—linking the initial pre-filter alert together with later Whisper confirmations, `Familiar`/`Habitual` damping, and LLM explanations. |
| **`Familiar` & `Habitual`** | Neighbor answers meaning *"we have that same package at another build"* (`Familiar`) or *"we touch that same watched file on a different timer schedule"* (`Habitual`)—damping prevalence noise without ever excusing tampered system binaries. |
| **`Fingerprint`** | `SHA-256` of an ML-DSA-65 public key (64 lowercase hex chars)—the permanent post-quantum cryptographic identity of every agent, dropbox, and operator. |
| **`HostSeed` / `OrgMasterSeed`** | Stateless Juels–Rivest Honeychecker split-key secrets: `OrgMasterSeed` stays offline on your laptop, deriving a unique `HostSeed` per server so rooting Host A reveals zero decoys on Host B. |
| **`LogWitness`** | Neighbor check over gossiped, ML-DSA-65-signed `events.db` sequence numbers that raises `evade.event_log_rollback` if root wipes or truncates a host's event log. |
| **`MembershipGrant`** | Offline operator-signed admission ticket (`bowery trust grant`): `--role mesh` (`v1` domain) admits internal peers; `--role edge` (`v2` domain) admits untrusted DMZ hosts exclusively to `bowery-dropbox`. |
| **`ML-DSA-65` & `ML-KEM-768`** | NIST FIPS 204 / FIPS 203 Module-Lattice post-quantum signature and key-encapsulation primitives protecting every Bowery identity, TLS 1.3 pin, and `SealedBox` against harvest-now/decrypt-later attacks. |
| **`pidfd` Task Pinning** | Linux `pidfd_open(2)` + `pidfd_send_signal(2)` pattern that binds `SIGKILL` to a kernel `struct pid` allocation (verified against `PF_KTHREAD` and `starttime`), eliminating PID-wraparound TOCTOU races. |
| **`SealedBox` & Forward Ratchet** | `ML-KEM-768` + `HKDF-SHA256` + `ChaCha20-Poly1305` envelope (`0x02 \|\| kem_ct \|\| nonce \|\| ciphertext \|\| tag`) paired with an irreversible per-batch `SHA-256` symmetric ratchet for on-host forward integrity. |
| **`SETTLE` Guard** | `2-second` pause before asking a peer to corroborate an inbound connection (whose kernel `NET_RX_SOFTIRQ` context reports `pid = 0`), ensuring the peer's async SQLite WAL writer has committed its outbound half first. |
| **Tier-1 / Tier-2 Fingerprint** | Two-tier `k`-anonymity scheme: Tier-2 is a binary's full 32-byte `SHA-256`; Tier-1 is an 8-byte domain-hashed truncation (`2^192`-to-1 collision space) placed into 65,536-bit Kirsch–Mitzenmacher `BloomAdvert` summaries. |
| **`W^X` (`MemoryDenyWriteExecute`)** | Hardware/seccomp invariant forbidding memory pages that are simultaneously writable and executable—why Bowery pairs `seccomp` `W^X` with `libyara`'s bytecode VM instead of a JIT engine. |
