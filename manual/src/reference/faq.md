# Chapter 19: Frequently Asked Questions & Glossary

---

## Architecture & Philosophy

### Is there really no central backend server at all?
Really none. Every `bowery-agent` keeps its own bounded SQLite `baseline.db` and `events.db` on local disk, makes detection decisions locally, whispers directly to peers over mTLS-pinned QUIC, and holds alerts in a 72-hour delivery ring. Operator tools (`bowery`, `bowery-console`, `bowery-web`, `bowery notify`) are pure client binaries authenticated by your `~/.bowery/operator.key`. Even `bowery-dropbox`—used only if you choose to monitor untrusted DMZ/honeypot hosts—is a stateless, RAM-only encrypted dead-drop with zero database on disk.

### If alerts live in each server's RAM, can't a root attacker just restart the agent to wipe their alerts?
They can wipe the server's *in-memory delivery buffer*, which is why `bowery notify` (running every few minutes on a systemd timer on your jumpbox or home server) and `bowery-console` drain every alert off-host into **`~/.bowery/alerts.db`** before applying notification filters. On untrusted `[edge]` hosts, internal `[bridge]` nodes drain alerts and high-signal events off-host within `0ms`–`250ms` into `/var/lib/bowery/edge-logs/<edge_fp>.db`. Meanwhile, wiping `events.db` regresses SQLite's monotonic sequence counter below what neighbors witnessed in gossip (`evade.event_log_rollback`), and stopping the agent trips `peer.silent` on neighbors.

### Does Bowery still work if I install it on just *one* Linux server?
Yes—at full local detection strength. Every eBPF sensor, package provenance check, service lineage rule (`nginx → sh`), `sudo`/`pkexec` escalation detector, 38 file/credential rules, split-key honeytoken tripwire, 5-encoding DLP scrubber, local `Qwen3-0.6B` analyzer, YARA scanner, and SQL table runs locally first without waiting on any peer. When you add a second and third node later, neighborhood corroboration lights up automatically.

### Why does a Whisper quorum count peers that have *never* seen a binary, rather than peers that *have*?
Because across servers doing the same job, **shared binaries are normal and one-off binaries are suspicious**. If four web servers all run `/opt/app/worker`, it's your deployment. If one web server runs `/var/tmp/.sync` and four mature sibling web servers have **never** seen that hash or package, your neighborhood just spotted an outlier.

---

## Edge Diode & `bowery-dropbox`

### What if an attacker breaks into the DMZ box running `bowery-dropbox`?
They get **zero plaintext** and **zero command authority**:
- Every batch pushed by an `[edge]` host is encrypted with ephemeral-static X25519 + ChaCha20-Poly1305 (`SealedBox`) to the internal `[bridge]`'s public key. `bowery-dropbox` holds no decryption key.
- Sender, bridge, and batch sequence number are bound into ChaCha20-Poly1305 AAD (`edge_fp|bridge_fp|seq`) plus an inner Ed25519 signature and forward ratchet, so the broker cannot forge, reorder, or swap batches between senders.
- Even during `--via` reverse SQL, the edge host verifies *your* operator Ed25519 signature directly and seals `SqlChunk` rows directly for *your* key. A compromised dropbox can drop packets (availability DoS), nothing more.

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
- **With on-host `Qwen3-0.6B-Q4_K_M` (`--features llm-llama-cpp`)**: ~600–900 MiB RAM (`bowery.slice` caps at `2G` high / `3G` max), waking a single background worker thread for ~0.5–3 seconds *only* when an alert crosses `0.7` suspicion.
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
| **Achlioptas `RoleVector`** | A compact 32-float summary of what kinds of directories a server executes binaries from, gossiped every `60s` so web servers automatically whisper to other web servers without manual tags. |
| **`AlertSilence`** | An operator-signed, expiring, hash-pinned rule (`sil-<32hex>`) that mutes or damps a specific benign alert pattern while still counting `matched` hits in `bowery_silences`. |
| **`bowery-dropbox`** | Standalone, zero-knowledge `UDP/443` DMZ locker that holds X25519-encrypted edge telemetry in isolated per-sender RAM rings until an internal `[bridge]` drains it. |
| **`CoverageBar`** | The maturity bar (`64` distinct binaries and `72 hours` of observation) an agent must clear before voting *"never seen it"* in Whisper quorums; younger or blind agents reply `Refused`. |
| **Edge Diode (`[edge]` / `[bridge]`)** | Two-hop outbound-only QUIC architecture that mirrors telemetry from untrusted public/honeypot servers into an internal bridge's `bowery_edge_events` SQLite store with zero inbound firewall holes. |
| **`Episode`** | One logical security event across its lifecycle—linking the initial pre-filter alert together with later Whisper confirmations, `Familiar`/`Habitual` damping, and LLM explanations. |
| **`Familiar` & `Habitual`** | Neighbor answers meaning *"we have that same package at another build"* (`Familiar`) or *"we touch that same watched file on a different timer schedule"* (`Habitual`)—damping prevalence noise without ever excusing tampered system binaries. |
| **`Fingerprint`** | `SHA-256` of an Ed25519 public key (64 lowercase hex chars)—the permanent cryptographic identity of every agent, dropbox, and operator. |
| **`HostSeed` / `OrgMasterSeed`** | Split-key honeytoken secrets: `OrgMasterSeed` stays offline on your laptop, deriving a unique `HostSeed` per server so rooting Host A reveals zero decoys on Host B. |
| **`LogWitness`** | Neighbor check over gossiped, Ed25519-signed `events.db` sequence numbers that raises `evade.event_log_rollback` if root wipes or truncates a host's event log. |
| **`MembershipGrant`** | Offline operator-signed admission ticket (`bowery trust grant`): `--role mesh` admits internal peers; `--role edge` admits untrusted DMZ hosts exclusively to `bowery-dropbox`. |
| **`SealedBox`** | Ephemeral-static X25519 + HKDF-SHA256 + ChaCha20-Poly1305 encrypted frame (`0x01 \|\| eph_pk \|\| nonce \|\| ciphertext \|\| tag`) blinding `bowery-dropbox` to edge telemetry. |
| **`SETTLE` Guard** | `2-second` pause before asking a peer to corroborate an inbound connection, ensuring the peer's async SQLite WAL writer has committed its outbound half first. |
| **Tier-1 / Tier-2 Fingerprint** | Tier-2 is a binary's full 32-byte `SHA-256`; Tier-1 is an 8-byte domain-hashed truncation placed into gossiped `BloomAdvert` summaries. |
