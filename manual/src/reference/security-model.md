# Chapter 17: Security Architecture & Threat Model

When evaluating any security tool, marketing promises matter far less than a straight answer to one question: **"When an attacker breaks into part of this system, what exactly can they do—and what stops them from taking the rest?"**

Because The Bowery has no central SaaS server, its threat model is refreshingly concrete. Let's walk through five progressively stronger adversaries—from a curious neighbor on your subnet all the way up to root compromise on a monitored server or DMZ broker—and end with an honest accounting of what no host-based Linux sensor can prevent.

---

## 1. Trust Principals at a Glance

| Principal | Secrets Held | Blast Radius If Compromised |
|---|---|---|
| **Operator Workstation** | `~/.bowery/operator.key`, `honeytoken-master.seed`, SMTP/VT keys | **High (Root of Administrative Trust).** Can run SQL/YARA, mint grants, sign silences, and revoke peers—*still cannot execute arbitrary shell commands*, because `bowery-agent` exposes zero remote shell/exec RPC! |
| **Standard Mesh Peer** | Local `identity.key`, local `honeytoken.seed`, public `[operators]` keys | **Contained to 1 Host + 1 Quorum Vote.** Cannot forge operator commands, cannot decrypt peer-to-operator SQL chunks, cannot derive sibling honeytokens, and cannot satisfy a `quorum >= 2` alone. |
| **Internal `[bridge]` Peer** | Mesh Peer secrets + `bridge-seal.key` (ML-KEM-768) | Same as Mesh Peer, plus can read telemetry decrypted from its assigned `[edge]` nodes. Never admits `[edge]` nodes into internal gossip/whisper. |
| **DMZ `bowery-dropbox`** | Broker `identity.key` **only** (zero `SealKey`, zero operator keys) | **Zero Confidentiality or Integrity Loss.** Sees only opaque ChaCha20-Poly1305 `SealedBox` ciphertexts in RAM; can drop packets (DoS), **never** decrypt telemetry or forge SQL queries/rows. |
| **Untrusted `[edge]` Host** | Edge `identity.key`, `EdgeIngress` cert grant, current ratchet key `K_n` | **Strictly Isolated.** Cannot join internal gossip (`RoleMismatch`), cannot read internal peer IPs or Whisper answers, cannot evict sibling rings on `bowery-dropbox`, and cannot rewrite pre-compromise batches `0..n-1`. |

---

## 2. Five Attack Scenarios—And How the Architecture Holds

### Scenario 1: An Attacker on the Network Floods or Sniffs Gossip UDP (`9901`)

Suppose a rogue machine on the same VLAN can read and send arbitrary UDP packets to port `9901`.
- **Can they join the mesh?** Under `enrollment = "grant"`, unauthenticated gossip nodes earn zero pins. Even if the attacker captures a legitimate server's base64 `MembershipGrant` off the wire, that grant signs `grant.agent_fp`: presenting it from any other keypair fails immediately with `IdentityMismatch`.
- **Can they poison Whisper confirmations with fake Bloom filters?** No. Whenever `whisper.qa.quorum > 0` (the default), Bloom dial-skipping stands down completely; confirmations are computed exclusively from mTLS-pinned, ML-DSA-65-signed `Answer` envelopes over port `9902`.

### Scenario 2: An Attacker Gets `root` on One Internal Mesh Server

Assume `web-2` is completely owned by an intruder with UID `0`. What happens when they try to cover their tracks or pivot through Bowery itself?
- **Stopping `bowery-agent`**: Neighbors notice `web-2` vanished while the rest of the cluster stayed up, raising **`peer.silent` (`0.85`)** after `peer_grace` (`5m`).
- **Deleting or truncating `/var/lib/bowery/events.db`**: Because `web-2` previously gossiped signed `LogReport` sequence high-water marks to its neighbors, recreating or rolling back `events.db` causes `highest_seq` to drop, raising **`evade.event_log_rollback`** on peers—while earlier alerts were already drained off-host into the operator's `~/.bowery/alerts.db`.
- **Editing `/var/lib/bowery/silences.b64` or `/var/log/bowery/audit.jsonl`**: `silences.b64` re-verifies your operator ML-DSA-65 signature on every load (local edits have zero authority), and deleting lines from `audit.jsonl` breaks the `seq` + `prev_sig_hex` hash chain verified by `bowery audit verify`.
- **Renaming malware with `prctl(PR_SET_NAME, "dpkg")` or `"sshd"`**: Every file/credential exemption ignores `comm` and requires a verified `/proc/<pid>/exe` path *plus* intact `dpkg` checksums. Meanwhile, `DEFAULT_BLOCK_EXEC_DENY_LIST` forbids `block_exec` from ever blacklisting `sshd`, `systemd`, `sudo`, or shells.
- **Snooping on neighbors via Whisper or `--fanout`**: In `--fanout` SQL, each peer encrypts and signs `SqlChunk` envelopes *directly for the operator*, never for the relay. In `net.inbound_connect` and `file.access` corroboration, responders refuse to answer about IPs not owned by the asker or paths outside the built-in watch list. And stealing `web-2`'s `honeytoken.seed` (`HMAC-SHA256(OrgMasterSeed, domain || web2_fp)`) reveals zero decoys on `web-1` or `db-1`.

### Scenario 3: An Attacker Roots Both an `[edge]` Honeypot *and* `bowery-dropbox`

Even in the worst-case DMZ breach where an adversary owns both the edge server and the DMZ dead-drop VM simultaneously:
- Neither machine possesses `bridge-seal.key` (which lives exclusively inside your protected network) or your `operator.key`.
- Historical batches `0 .. n-1` already drained—or even still sitting in `bowery-dropbox`—cannot be decrypted by the dropbox or forged retroactively by the edge host (keys `K_0 .. K_{n-1}` were zeroized step-by-step in edge RAM).
- The pair still cannot open a single inbound packet into your internal network, cannot enumerate internal fleet IPs, and cannot inject fake edge hosts (because the internal `[bridge]` re-verifies your operator signature on every `EdgeIngress` grant end to end).

### Scenario 4: Hostile Strings Attack Your LLM, Terminal, Browser, or Email Client

Every process argument, filename, and rationale coming off a monitored machine is treated as hostile user input:
- **Against the local LLM**: Damping is floored at **40% of the deterministic score** (prompt injection cannot hide an alert), model prose is quarantined in `model_explanation`, `disposition` is constrained to a 3-value enum (`benign_admin` | `needs_review` | `likely_malicious`), `suggested_actions` are restricted to known enum IDs via GBNF grammar + parser filtering, and zero-FP honeytokens bypass the LLM path completely.
- **Against your terminal (`bowery` / `bowery-console`)**: `sanitize_terminal_cell` strips all 7-bit ANSI CSI/OSC/DCS/APC escapes (neutralizing OSC 52 clipboard hijacking and fake OSC 8 clickable links), 8-bit C1 controls, and Unicode Bidirectional (`RLO`) filename-spoofing characters.
- **Against your browser (`bowery-web`) & mail client (`bowery notify`)**: `bowery-web` binds strictly to `127.0.0.1`, bundles 100% of CSS/JS in the binary (zero external CDNs), and never uses `innerHTML`. `bowery notify` builds email `Subject:` headers strictly from local `peers.toml` nicknames + integer counts, caps field lengths *before* HTML entity escaping, and includes zero remote images or stylesheets.
- **Against DLP self-leaks**: The 5-encoding Aho-Corasick DFA redacts raw, 3-phase Base64, and hex honeytokens to `<REDACTED:honeytoken:...>` *before* events touch SQLite, logs, or prompts.

---

## 3. Honest Boundaries: What Bowery Cannot Stop

No security engineering manual is complete without naming the attacks that sit outside its boundary:

1. **Kernel-Level Rootkits (`Ring 0`)**: Once an attacker loads malicious code into the Linux kernel itself—via a kernel zero-day or an unsigned/vulnerable kernel module after escalating to root—the kernel can lie to its own eBPF ring buffers. Your best signals at that point are the *transition* alert (`persist.kernel_module_untrusted` at `0.95` as the module loads) and *external* neighborhood witnesses (`peer.silent`, `evade.event_log_rollback`, `corroborate.net_inbound_connect` denials from healthy peers, and `evade.edge_chain_anomaly` on bridges).
2. **Application-Layer Tunneling Over Existing Connections (`ATT&CK T1572`)**: Because the `connect` probe hooks TCP socket state transitions rather than running deep packet inspection on TLS payloads, data tunneled inside an already-established connection to a >72-hour-old destination is outside Bowery's visibility—and is explicitly marked `Uncovered` in `ATTACK-COVERAGE.md`.
3. **`io_uring` Opens on Non-LSM Kernels**: On standard cloud/server kernels with `CONFIG_BPF_LSM=y`, `lsm/file_open` catches honeytoken opens even through `io_uring`. On ARM/Raspberry Pi kernels compiled with `CONFIG_BPF_LSM=n`, file monitoring relies on `sys_enter_openat`, which `IORING_OP_OPENAT` bypasses.
4. **Trojanized `.deb` Maintainer Scripts**: If an attacker compromises an upstream apt repository whose GPG key your host trusts, `dpkg` running the package's `postinst` script inside a real upgrade transaction looks indistinguishable from legitimate package maintenance—which is why conffile housekeeping *damps* (`0.15x`) rather than erases events, preserving the full trail in `bowery_events`.
