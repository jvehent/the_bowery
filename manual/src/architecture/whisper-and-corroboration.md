# Chapter 4: Whisper Q&A & Cross-Host Corroboration

Asking your neighbors *"is this normal?"* sounds simple on a whiteboard. On a real Linux fleet—where servers run mixed `x86_64` and `aarch64` CPUs, where newly provisioned VMs have empty baselines, where systemd deliberately staggers `apt upgrade` timers across days of the week, and where a fast network question can outrun a neighbor's SQLite disk commit by 80 milliseconds—getting an **honest** answer takes careful engineering.

This chapter tells the story of how The Bowery's two peer-to-peer protocols—**Whisper Q&A** (binary prevalence) and **Cross-Host Corroboration** (`net.inbound_connect` and `file.access`)—turn raw neighborhood observations into high-confidence findings without drowning you in false alarms.

---

## 1. Whisper Q&A: The Subtlety of Quorum Polarity

Whenever a process executes and its local pre-filter suspicion reaches `[whisper.qa] threshold` (default `0.6`), the agent initiates a Whisper Q&A round with up to `fanout` (`5`) role-similar peers.

Here is the first mental flip every new Bowery operator has to make: **what confirms an alert?**

In distributed consensus protocols like Raft, nodes vote *"yes, I agree"* to commit a value. In anomaly detection, **agreement means the artifact is ordinary**:
- If `web-1` runs an unfamiliar binary `/opt/bin/log-shipper` and four sibling web servers reply *"yes, we've each executed that exact SHA-256 fifty times,"* that binary is part of how your fleet is built.
- Conversely, if four mature sibling web servers reply **"we have never seen that binary in our lives,"** `web-1` is doing something the rest of its neighborhood does not do.

Therefore, **quorum confirmation counts `peers_unseen`—the peers that have *never* seen the binary**. By default (`quorum = 2`), at least two comparable, mature neighbors must actively report zero sightings before an alert earns the red **`CONFIRMED`** badge. Silence (timeouts or unreachable hosts) **never** counts toward a quorum; otherwise unplugging a switch would manufacture confirmed incidents across every host.

### Why the Bloom Pre-Filter Stands Down Under Quorum

Agents periodically gossip an 8 KiB Bloom filter (`[bloom] bit_count = 65536, k = 6`) summarizing 8-byte truncated **Tier-1 fingerprints** (`SHA-256("bowery/whisper/tier1/v1" || binary_sha256)[0..8]`) of their baseline, so peers can learn roughly what exists without exposing full SHA-256 hashes on UDP gossip.

Originally, askers used a neighbor's Bloom filter to *skip* dialing peers whose filter said *"definitely not present."* Look closely at what happens if you combine that shortcut with quorum confirmation:
1. You would skip dialing the exact peers whose *"never seen it"* answers are required to reach `quorum`!
2. Worse, Bloom filters ride unauthenticated UDP gossip. If an asker trusted a gossiped Bloom filter as quorum evidence, an attacker on port `9901` could broadcast all-zero Bloom filters and trick your servers into confirming every alert!

Because of both properties, Bowery **automatically disables Bloom dial-skipping whenever `whisper.qa.quorum > 0`**. Every quorum vote comes exclusively from a live, mTLS-pinned, ML-DSA-65-signed `Answer` envelope. (If you set `quorum = 0` to gather context without confirmations, the Bloom optimization re-engages automatically.)

### Concept Explainer: Two-Tier Privacy Fingerprints & Double-Hashed Bloom Filters

Why go to the trouble of computing an 8-byte **Tier-1 fingerprint** and packing it into a **Bloom filter** when every binary already has a 32-byte SHA-256 hash?

Think about what happens if fifty servers broadcast lists of their raw SHA-256 hashes over gossip. SHA-256 is deterministic over public files: an attacker who compromises *one* low-value server (or sniffs UDP/9901) can precompute the SHA-256 hashes of every vulnerable Debian/Ubuntu package ever released—say, `sudo 1.9.5p1` (Baron Samedit) or an unpatched `openssh-server`—and instantly look up which servers in your estate haven't patched yet! In security engineering, publishing exact hashes creates a **vulnerability enumeration oracle**.

Bowery breaks that oracle using two layered probabilistic structures:

1. **Intentional `2^192`-to-1 Collisions (Tier-1 Truncation)**:
   Instead of gossiping the 256-bit SHA-256 hash (*Tier-2*, kept strictly local or exchanged only inside rate-limited, recipient-bound QUIC rounds after an anomaly already fired), gossip adverts use only the first **64 bits (8 bytes)** of `SHA-256("bowery/whisper/tier1/v1" || tier2_sha256)`. Across the 256-bit hash space, `2^192` distinct hypothetical binaries map to the exact same 8-byte Tier-1 hint—enough precision to ask *"could you plausibly know about this?"* without proving *"you are definitely running vulnerable package X."*
2. **Kirsch–Mitzenmacher Double-Hashed Bloom Filters**:
   A Bloom filter represents an entire host's software inventory inside a fixed **65,536-bit (`8 KiB`) bit array** initialized to zeroes. Normally, inserting an item into a `k = 6` Bloom filter would require running six separate hash functions. Bowery uses the **Kirsch–Mitzenmacher optimization**: it splits the 64-bit Tier-1 fingerprint in half into two 32-bit integers (`h1 = high32(fp)`, `h2 = low32(fp)`) and sets six bit positions using simple modular arithmetic:
   ```text
   bit_pos(i) = (h1 + i * h2) mod 65536     for i in 0..6
   ```
   Mathematically, those six linear combinations behave just as well as six independent hash functions at zero extra CPU cost:
   - **Zero False Negatives**: If *any* of the 6 bits is `0`, that server has **100% never** executed that binary.
   - **Tunable ~1% False Positives & Irreversibility**: Even with 6,800 distinct binaries inserted, ~99% of non-member lookups still hit at least one `0` bit, while overlapping `1` bits from thousands of binaries blend irreversibly so nobody can invert the 8 KiB bitmask back into a list of programs.

---

## 2. Two Field Failures That Taught the Mesh Humility

Two real incidents on The Bowery's reference fleet (`otter1` on Ubuntu `x86_64`, plus `legolas` and `dartagnan` on `aarch64` Raspberry Pis) shaped how responders answer Whisper questions today.

> **From the Field #1 — The Two Blind Witnesses:**
> Early on, `legolas` and `dartagnan` booted without their eBPF kernel object installed, silently falling back to a no-op event source while still gossiping and answering Whisper RPCs. Because they observed zero events, their `baseline.db` tables were completely empty. Every time `otter1` ran a new command—including `/usr/bin/ssh`—and asked the mesh *"have you seen this?"*, both Pis truthfully checked their empty databases and answered `seen_count: 0`! Two blind hosts were unanimously confirming `/usr/bin/ssh` as an active intrusion.

That failure produced **`CoverageBar` (Responder Standing)**. Today, before any agent is allowed to answer `seen_count = 0`, it checks two maturity thresholds on its own baseline:
- Has it observed at least **`min_baseline_binaries` (`64`)** distinct executables? (A host with a working sensor clears 64 binaries within minutes; a blind sensor never clears it.)
- Is its oldest baseline observation at least **`min_baseline_age` (`72h`)** old? (A server deployed this morning hasn't run its nightly or weekly cron jobs yet; its *"never seen it"* reflects youth, not anomaly.)

If a responder has not cleared *both* bars (and hasn't positively seen the hash), it replies **`Refused`** instead of `0`. Refusals appear in `peers_refused` and never count toward a quorum. Newly deployed hosts watch and alert locally from second one, and automatically join neighborhood voting three days later.

> **From the Field #2 — Zero Shared Hashes Across Architectures:**
> Once all three sensors were healthy and 72 hours old, `otter1` (`x86_64`) executed `/usr/bin/dash` and asked `legolas` and `dartagnan` (`aarch64`). Both Pis answered `seen_count: 0`, confirming `/usr/bin/dash` (`✓2/2`)! Checking the baselines explained why: across 366 binaries on `otter1` and ~100 on each Pi, **`x86_64` and `aarch64` shared zero SHA-256 hashes**. The exact same C program compiled for ARM is a completely different file.

That failure produced **Platform Comparability and `Familiar` Package Recognition**:
1. Every `Question` now carries the asker's `platform` (`"x86_64/linux"`), owning package name (`"dash"`, architecture suffix stripped from `dpkg`), and `exe_path`.
2. Every responder checks **both** its executed `Baseline` *and* its installed `dpkg` package index (so utilities installed on disk that haven't been executed yet are still recognized!).
3. If the responder doesn't have the exact SHA-256, **does** have the `dash` package installed at an ARM build, it replies **`Familiar`** (`peers_familiar`). `Familiar` breaks the denial quorum and proportionally damps the alert's suspicion by up to 60% (`~2/2` in the console)—**unless** local provenance detected binary tampering (`integrity.packaged_modified`), where prevalence is strictly forbidden from overriding a modified system binary!
4. If the binary is unpackaged *and* the responder runs a different CPU architecture, the reply lands in **`peers_incomparable`** (`?0/2` / *"could not check"*), never falsely confirming an alert it couldn't possibly share.

### Configuring Whisper Q&A

```toml
# /etc/bowery/agent.toml
[whisper.qa]
threshold             = 0.6     # Ask peers when local pre-filter suspicion >= 0.6
fanout                = 5       # Ask top 5 most role-similar pinned peers
timeout               = "5s"    # Per-peer QUIC bidi stream timeout
min_similarity        = 0.0     # Minimum Achlioptas cosine similarity (-1.0..=1.0)
quorum                = 2       # Comparable "never seen" votes needed to CONFIRM
max_concurrent_rounds = 4       # Shed excess rounds during exec storms
min_baseline_binaries = 64      # Abstain ("Refused") below 64 observed binaries
min_baseline_age      = "72h"   # Abstain ("Refused") until baseline is 3 days old
```

---

## 3. Cross-Host Corroboration: Questions Only Two Hosts Can Answer

Binary prevalence is only one question neighbors can ask. Bowery also ships a **generic cross-host corroboration engine** (`[whisper.corroboration]`) where one host asks another to verify a specific historical claim over a time window.

Two built-in corroboration kinds run out of the box today.

### 3.1 `net.inbound_connect`: "Did You Actually Connect to Me?"

When Linux accepts an incoming TCP handshake (`TCP_SYN_RECV → TCP_ESTABLISHED`), the transition runs inside softirq interrupt context—meaning the kernel cannot tell the accepting server which remote process initiated the connection, and if the source server's sensor was killed by an attacker (or its IP was spoofed), the accepting host sees only an ordinary socket.

When `otter1` accepts an inbound TCP connection from an IP belonging to a pinned mesh peer (say, `legolas` at `100.64.0.11`), `otter1` whispers a `net.inbound_connect` query directly to `legolas`: *"Did you open an outbound TCP connection to `100.64.0.10:22` within `±5 minutes` of `14:32:10`?"*

- **If `legolas` finds the outbound row in its `events.db`**: It replies **`Corroborated`** along with `[pid, comm, exe_path, ts_unix_ms]`, enriching `otter1`'s record with the exact remote process that initiated the SSH session. No alert is raised.
- **If `legolas` covers that time window and has NO record of connecting**: It replies **`Denied`**, and `otter1` fires **`corroborate.net_inbound_connect` (`suspicion = 0.85`)**! Either `legolas`'s sensor has been blinded/subverted, or someone on your network is spoofing `legolas`'s IP.
- **Privacy Guard**: `legolas` refuses to answer unless the target IP in the question actually belongs to `otter1` in `legolas`'s own mesh view—preventing a compromised node from probing who *else* `legolas` talks to.

> **From the Field #3 — Why the Asker Waits 2 Seconds (`SETTLE`) Before Asking:**
> The very first time we SSH'd from `legolas` to `otter1` to watch `net.inbound_connect` run live, **`legolas` falsely denied making the connection and raised a `0.85` alert!** Inspecting the timestamps revealed a classic distributed race: both kernels saw the TCP handshake 93ms apart, and `otter1` asked `legolas` 83ms later—while `legolas`'s outbound connect event was still sitting in its async SQLite WAL writer queue waiting to commit! Today, the corroboration engine sleeps `SETTLE` (`2 seconds`) before dispatching a query so the peer's event log always finishes committing its half of history first.

### 3.2 `file.access` & `Habitual`: Taking a False Alarm Back

Every file-watch rule fires locally *first and always* (so single-node installs and partitioned hosts never wait on the network). Right after raising a local watched-file alert—say, `dpkg` rewriting `/etc/sudoers` or a custom daemon reading `/etc/ssl/private/app_key`—the agent asks up to three neighbors (`file.access`): *"Does this binary also read/write this watched path on your host?"*

What if your fleet uses `unattended-upgrades`, where systemd deliberately randomizes upgrade timers by hours or days so every server doesn't reboot at once? When `otter1` upgrades `sudo` on Thursday at 04:00, its peers upgraded `sudo` on Tuesday—so inside Thursday's window, every peer says *"not recently."*

To solve staggered schedules, before a responder answers `Denied`, it checks its **entire** retained `events.db` for habitual behavior (`file_access_habit`). If it sees the same package touching that path routinely on another schedule, it replies **`Habitual`** (reporting how many times and when it last happened):
- **`Corroborated` (inside the window)** supersedes the local alert down to `explained_suspicion = 0.15`.
- **`Habitual` (staggered schedule)** feeds `peers_familiar` damping—quieting routine maintenance noise without ever deleting the underlying event, and triggering a **second, peer-informed LLM pass** so `model_explanation` incorporates what the neighborhood reported.

### Checking Corroboration Health With SQL

Wondering why `corroborate.net_inbound_connect` shows zero fires in `bowery_detections`—is nothing connecting, or are all your inbound SSH logins coming from your laptop (which isn't a mesh peer)? Check `bowery_corroboration_status`:

```bash
$ bowery exec sql --operator-key ~/.bowery/operator.key ... --format table \
    --sql "SELECT kind, raised, no_audience, deduped, rounds, corroborated, denied, habitual, refused
           FROM bowery_corroboration_status"
```

```text
kind                 raised  no_audience  deduped  rounds  corroborated  denied  habitual  refused
-------------------  ------  -----------  -------  ------  ------------  ------  --------  -------
net.inbound_connect  91      87           2        2       2             0       0         0
file.access          14      0            3        11      4             0       7         0
```

Look how clearly that table reads: 87 inbound connections came from external workstations (`no_audience`, dropped cleanly without network traffic), 2 came from mesh peers and were `corroborated`, and 11 file-access alerts were explained by neighbors (`4` simultaneously, `7` habitually on staggered timers)!

## 4. Peer Self-Attestation & Off-Box Audit Witnessing

To catch an agent left *running* and still gossiping while tampered with, agents periodically gossip signed `PeerAttestation` statements (`KEY_ATTESTATION`) carrying:
- On-disk executable SHA-256 and `binary_modified_on_disk` (compared against the startup digest)
- Loaded BPF object SHA-256 and `probes_attached` / `probes_expected`
- Event-log sequence height (`event_log_seq`) and response audit-log chain tip (`audit_log_seq`, `audit_tip_sha256`)

Alongside passive gossip, peers issue periodic active nonce-bound `"agent.attest"` QUIC challenges (`[detection] peer_attestation = true`). Regressions or three consecutive active failures on a still-gossiping peer emit `evade.agent_binary_changed`, `evade.agent_bpf_changed`, `evade.audit_log_rollback`, or `evade.attestation_failed`. Inspect the latest witnessed state across the fleet with `bowery_peer_attestations`.
