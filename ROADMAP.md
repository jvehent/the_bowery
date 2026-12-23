# Roadmap — from "observes execs" to "protects the host"

Companion to [MOTIVATION.md](MOTIVATION.md), which says why this exists,
and [IMPLEMENTATION.md](IMPLEMENTATION.md), which says how the built
parts work. This one is about the distance between what the agent can
surface today and what it would take to actually defend the machine it
runs on.

It is written to be uncomfortable. The substrate is genuinely good and
the detection content is genuinely thin, and conflating the two is how a
project like this fools itself.

---

## 1. What the agent can see today

**Kernel sensors** (eBPF, eleven tracepoints + two LSM enforcement hooks across eight probe slots):

| probe | yields |
| --- | --- |
| `sched_process_exec` | pid, uid, comm, parent comm |
| `sched_process_exit` | pid, comm |
| `sock/inet_sock_set_state` | TCP connect, both directions, addrs + ports |
| `syscalls/sys_enter_openat` | path, flags, write-intent and sensitive-read opens |
| `syscalls/sys_enter_renameat2` / `renameat` / `rename` | rename destination path |
| `syscalls/sys_enter_unlinkat` / `unlink` | unlinked path and flags |
| `syscalls/sys_enter_fchmodat` / `chmod` | setuid/setgid chmod (`mode & 0o6000 != 0`) |
| `module/module_load` | module name, loader, kernel taint bits |
| `syscalls/sys_enter_ptrace` | tracer, target, request |
| `syscalls/sys_enter_process_vm_writev` | shares the ptrace record via a sentinel request |
| `lsm/bprm_check_security` | comm and BTF-resolved `(dev, ino)` exec blocking |
| `lsm/socket_connect` | per-destination `(ip, port)` blocking and TTL-bounded host quarantine |

Each attachment verifies the tracepoint's argument layout against the
running kernel before arming, and the loaded object's SHA-256 is exposed
in `bowery_probe_status` — the agent and the object install separately,
and a host has run a new agent against a stale one.

**Userspace enrichment** (`/proc`, after the fact): `exe_path`,
sha256 of the exe, `cmdline`, `cgroup`.

**Operator-configured**: inotify watches on explicitly listed paths;
process rules matching `exe_prefix` / `comm` / `arg_substr`; YARA rules
pushed across the mesh.

That is the entire input surface. Everything the agent knows is derived
from it.

### What it can conclude

- **Three built-in exec rules**: exec from a world-writable path, exec
  with no resolvable `exe_path`, exec with suspicious args. Alongside
  them, roughly fifty file-watch, provenance, lineage, escalation and
  discovery detections — every one of them on the ATT&CK map, which the
  build enforces, and every one counted in `bowery_detections` so a rule
  that has never fired is a visible zero rather than a silence.
- **Local rarity**: a binary not in the baseline scores 1.0.
- **Fleet rarity**: `bowery_net_destinations` answers "which hosts ever
  contacted this endpoint" — queryable, but nothing alerts on it.
- **Neighbourhood prevalence**: a quorum of role-similar peers that have
  never seen a binary confirms an alert.
- **Cross-host correlation**: an inbound connection the source host has
  no record of making raises an alert with the denial as evidence.

### What it can do about any of it

Five actions: `kill_process`, `block_exec` (by `comm`),
`block_exec_by_inode` (keyed on filesystem inode so renaming or copying
does not escape it), `block_connect` (by remote IP and optional port),
and `quarantine_host` (TTL-bounded outbound isolation that always
exempts loopback, the agent's own TGID, mesh/whisper ports, pinned
peers, and operator `network_allowlist`).

All of it is gated off. `[response] mode` defaults to `off` and the
policy defaults to deny-all; the whole fleet runs `engine = "noop"`.

---

## 2. Measured against how Linux hosts actually get compromised

Walking the phases of a real intrusion rather than a feature list:

Assessed before phases A–C; the right-hand column is where it stands
now.

| phase | at assessment | today |
| --- | --- | --- |
| Initial access | nothing | nothing — no visibility into the vector |
| Execution | partial | partial + provenance and lineage damp the noise |
| **Persistence** | **nothing** | rules for units, cron, `authorized_keys`, `ld.so.preload`, PAM, udev, shell rc, **untrusted kernel modules**, **boot-time unit/cron sweep** |
| **Privilege escalation** | almost nothing | `sudoers`, set-id binaries no package owns (at exec, via `chmod`, and **boot-time sweep**), uid transitions to root outside the sanctioned path |
| **Defense evasion** | **nothing** | auth/wtmp/**journald** tampering; **sensitive unlinks**; **ptrace injection**; inode-keyed blocking; **attested liveness & audit-log witnessing** |
| **Credential access** | **nothing** | writes *and* reads: `shadow`, SSH keys, `~/.aws`, `~/.kube`, `.pgpass`, and eleven more |
| **Discovery** | **nothing** | recon bursts — five distinct discovery commands from one parent in a minute |
| **Lateral movement** | partial, genuinely ahead | unchanged — the corroboration work (now also **cross-OS Linux ↔ Windows**) |
| Collection / exfil | partial | **C2 beaconing scored**: a timer to a destination this host has not known long |
| **Impact (ransomware)** | **nothing** | write sweeps that rename what they encrypt, **`rename` sweeps**, **mass `unlink` wipes**, **sampled Shannon-entropy in-place encryption detection**, **plus the ransom note itself** |

Per-technique detail, generated from the rule tables so it cannot drift
from the code, is in [`docs/ATTACK-COVERAGE.md`](docs/ATTACK-COVERAGE.md).

The pattern is stark. We have unusually good infrastructure for the one
phase most products handle worst (lateral movement, because it needs two
hosts to agree), and near-zero coverage of the phases every intrusion
passes through on one host.

### The three structural gaps

**No file visibility.** *(closed in phase B.)* The kernel sensors watched
no file operations at all, and inotify covered only paths an operator
listed in advance. This one gap was why persistence, credential access,
defense evasion and impact were empty rows — they are overwhelmingly
file-shaped. A `sys_enter_openat` probe now reports write-intent opens,
and credential *reads* alongside them (matched in the kernel by suffix).
Mass-write sweeps are now scored too — but on the *shape* rather than
the rate, because a rate rule fires on every build, unpack and backup
and would have been the loudest wrong rule in the agent.

**Nothing reads the process tree.** *(closed in phase C.)*
"`nginx` spawned `sh`" is the oldest detection in the book and needed no
new sensor. Correcting the original claim: `process_lineage` was neither
written nor read — dead schema — and the parent had to come from
`/proc`, since `sched_process_exec` carries none and CO-RE cannot fetch
it without the BTF Pi kernels lack.

**The response engine can be lied to.** `block_exec` keys on `comm`,
which is attacker-controlled (`prctl(PR_SET_NAME)`, or just rename the
file). It is bypassed by an attacker who reads this paragraph, and worse,
it is *weaponisable*: name a process `sshd` and the blocklist locks out
the real one.

### And the meta-problem: the alerts aren't trustworthy yet

We spent this week watching the fleet quorum-confirm `/usr/bin/ssh`,
`/usr/bin/nice` and `/usr/bin/pkexec` as anomalies. All three root
causes are now addressed: blind peers (phase A), young peers
(`min_baseline_age`), and first executions of distro-packaged binaries
(phase C provenance, plus optional VirusTotal screening at the notify
boundary).

Then the credential-read rules shipped and the fleet produced **63
alerts in 24 minutes, 61 of them `sshd` doing its job** — the same
lesson in a new place. Four causes, all now fixed: rules that named
their own exemption in prose and never applied it; every `open()`
alerting separately; `bowery_alerts` counting superseding alerts twice;
and our own installer dropping unpackaged binaries into `/usr/bin`,
which made `/usr/bin/bowery` the highest-suspicion thing on the host.

The recurring shape is worth naming, because it will happen again: a
detection is written, it is correct, and the *benign* case that
dominates real hosts was never enumerated. Shipping a rule now means
pulling the fleet's inbox a day later and reading what it actually
produced.

A fourth form is the mirror image and the only one that was *loud*: a
detection that fired constantly and correctly on the wrong thing. The
uid-transition rule exempted the executed binary when it should have
exempted the parent, so every `sudo <command>` read as an escalation —
78 in a day, at 0.9, above the notification threshold. It was invisible
because the fleet's inbox is cleared on restart and every sample landed
in a quiet window. Found by asking each detection how often it had
fired, and noticing one answer was far too large rather than zero.

A third form is worth recording separately, because no amount of
reading would have caught it. Inode blocking was built, reviewed, and
silently did nothing: `stat` reports `st_dev` in glibc's packing while
the kernel stores `super_block.s_dev` in its own, so the map key never
matched. A BPF map insert cannot report that a key means something
else, so the only symptom was an exec that should not have happened.
And for major 0 — a tmpfs mount, where a tempdir usually lands — the
two encodings are identical, so the test would have passed on most
hosts. otter1's `/tmp` is on ext4, which is the only reason it
surfaced.

The same shape has a second form, found while consolidating rather than
building: a path that was never reachable at all. The LLM prompt
advertised five action ids the engine does not implement and omitted
the two it does, so no verdict could name an action the agent was able
to carry out — 22 "unknown action id" skips in three hours on a live
host, and the whole response path, dry-run included, unreachable by
construction. The prompt is generated from the action registry now, with
a test comparing the two. Worth asking of anything new: not just "is it
correct" but "can it fire at all".

What remains after all of it is a binary that is **rare here, owned by
no package, and unknown to the industry** — a much shorter list, and the
one worth reading. Keeping it that way is the standing constraint on
every detection added below: an EDR that cries wolf about `nice` trains
its operator to close the tab.

---

## 3. The plan

Ordered by "how much attack coverage per unit of work", with the
constraint that nothing below matters on an agent that isn't watching.

### Phase A — Make the sensor trustworthy *(BUILT)*

We discovered two agents observing nothing by noticing a SQL result
looked odd, days after deployment. That must be impossible to miss.

- **Probe health telemetry** — `bowery_probe_status` reports per probe:
  attached, events emitted, parse failures, kernel drops, last event.
- **The kernel counts what it drops.** `RingBuf::reserve` returning
  `None` was invisible: a saturated sensor and a quiet host produced
  identical output. A per-CPU counter in the BPF object, polled every
  10s, is the only place that fact exists. Reported as NULL rather than
  zero on an object that predates it — "no drops" and "cannot tell" are
  the distinction the whole phase is about.
- **Blindness is an alert**, raised on transition and repeated hourly,
  so it reaches the console, SQL, and `bowery notify` like any finding.

Deliberately excluded: **a quiet host**. "No events recently" is
indistinguishable from an idle machine, and paging someone whenever a Pi
idles overnight is how the alert gets ignored. Staleness is reported for
a human to judge.

Two bugs found by running it on hardware rather than reasoning about it:
the watchdog alerted `SENSOR BLIND` one millisecond before the probes
attached (fixed with a startup grace that applies only to a source that
might still come up), and a missing object correctly alerts immediately
because nothing is coming.

**Closed since:** peers noticing for each other. `peer_watchdog` reports
a neighbour that stops gossiping while other peers remain visible — the
one failure a host cannot report about itself, and the cheapest way to
defeat every other detection at once. The mesh had known within seconds
all along: chitchat's failure detector drops the node, `bowery-mesh`
republishes the set, and that fact was consumed in six places, every one
of them routing and none of them as a finding.

The care is in the negative case. When *every* peer vanishes the cause
is almost always this host's own network, so the finding is raised about
**this** agent rather than as N accusations against neighbours who are
fine — the same rule the corroboration engine applies in the other
direction, that silence is not evidence whichever way it points.

Still open: an agent left *running* but tampered with still gossips, so
it looks alive to every peer watching for silence. That needs attested
liveness, not observed liveness — Phase F.

### Phase B — Close the file gap *(BUILT & CLOSED)*

Add file operations to the kernel sensor: open-for-write, create,
rename, unlink, chmod/chown, with path resolution. Then ship
**built-in** watch sets rather than leaving it to operator config:

- **Persistence**: systemd units and timers, cron, `authorized_keys`,
  shell rc files, `/etc/ld.so.preload`, kernel modules, udev rules, PAM.
- **Credential access**: `/etc/shadow`, `~/.ssh/id_*`, `~/.aws`,
  `~/.kube`, kernel keyring, `/proc/*/mem` and ptrace.
- **Impact**: mass-rename / mass-write rate per process, the shape of
  ransomware.

**Built:** a `sys_enter_openat` probe filtered kernel-side to write
intent (reads outnumber writes by orders of magnitude and would saturate
the ring), with its assumed argument offsets verified against the
kernel's own format file and the probe refusing to attach on a proven
mismatch. Plus a built-in watch set covering persistence
(`ld.so.preload`, systemd units, cron, `authorized_keys`, PAM, udev,
shell rc), privilege escalation (`sudoers`), credentials (`shadow`,
`passwd`, private keys) and log tampering — each alert naming the
process and explaining why the path matters.

Two limits are recorded rather than hidden: paths are captured to 256
bytes and flagged when truncated, and relative paths (an `openat`
against a dirfd the probe cannot resolve) are stored but never matched,
because guessing would attribute a write to a file nobody touched.

**Closed since:** the in-place-encryption gap. A second shape — the same
filename written into many directories whose shared ancestor is shallow —
is the ransom note, the half of a sweep that cannot be left out because
it exists to be found. Thresholds were measured, not chosen: replaying
163,737 real write-intent opens from the fleet through the rule gave six
findings, all four package-management tools, all suppressed by a
provenance-gated exemption. The same replay found a latent false positive
in the *existing* sweep rule — `dpkg` unpacking 70 `.dpkg-new` files
across 20 directories inside one 60-second window, which would have read
as "possible ransomware" during an ordinary `apt upgrade`.

**Closed since (Phase B wrap-up):**
- Kernel file-lifecycle tracepoints (`sys_enter_renameat2`/`renameat`/`rename`, `sys_enter_unlinkat`/`unlink`, and `sys_enter_fchmodat`/`chmod` filtered in-kernel to `mode & 0o6000 != 0`) emit `Event::FileMut` on `PROBE_FILE_MUT` with tracefs layout verification before attach.
- Journald binary log monitoring (`evade.journal_log`, `evade.journal_log_volatile`), sensitive unlinks (`evade.sensitive_unlink`), and set-id `chmod` (`privesc.chmod_setid`), all using provenance-anchored exemptions.
- Mass `rename` encryption (`impact.mass_rename_encrypt`), mass `unlink` wiper detection (`impact.mass_unlink_wipe`), and bounded `O_NOFOLLOW` Shannon-entropy sampling for in-place encryption of non-compressed files (`impact.high_entropy_sweep`).
- Bounded Linux boot-time persistence & set-id sweep (`persist.startup_suspicious_unit`, `privesc.startup_unowned_setid`, gated by `[detection] startup_sweep = true`) running right after package provenance finishes loading.

*Note the kernel constraint discovered on the Pis: `CONFIG_BPF_LSM` is
off on Raspberry Pi kernels, so LSM-hook-based file monitoring won't run
there. Prefer tracepoints/kprobes where possible and degrade explicitly
where not — with Phase A making the degradation visible.*

### Phase C — Detection content on data we already collect *(BUILT)*

No new sensors required:

- **Package provenance** *(built)* — the fix for the noise problem. A
  binary owned by an installed package and unmodified since install is
  damped to 15% on first execution, which kills the `/usr/bin/nice`
  class. The same index makes a *mismatch* a finding: a packaged system
  binary whose contents changed is trojanised, scored 1.0.
- **Lineage rules** *(built)* — service → shell, service → downloader,
  service → interpreter, scheduler → downloader. Correcting the note
  above: `process_lineage` was neither written nor read, and lineage
  needed the parent, which `sched_process_exec` does not carry and CO-RE
  cannot fetch without the BTF Pi kernels lack. It is read from `/proc`
  at exec time instead. One hop only; deeper ancestry needs a process
  table that survives exits.
- **uid-transition rules** *(built)* — a process running as root whose
  parent was not. The *sanctioned* path has to be exempt or this fires
  on every administrative action a human takes, and the exemption is
  anchored on **package provenance, not on a name**: a binary called
  `sudo` that no package owns is the finding, not the exemption. Both
  uids are the **real** uid — `bpf_get_current_uid_gid` returns
  `current_uid()`, and comparing a real uid against an effective one
  would call every `sudo` a transition and every genuine one nothing.
  An unknown parent reports nothing rather than guessing; on a booting
  host most root processes have already lost their parent.
  Capability changes remain unbuilt — there is no sensor for them.
- **Discovery patterns** *(built)* — five *distinct* recon commands
  (about fifty are recognised, from `whoami` to `getcap`) from one
  parent inside a minute. Distinct is what makes it work: a script
  running `id` in a loop never trips it. Keyed on the parent, because
  each `whoami` is its own short-lived pid and what ties them together
  is the shell that ran them. Reports once per window, not once per
  command, and folds into the completing exec's verdict so the alert
  arrives with the ancestry that says who ran it.
- **An ATT&CK coverage map** *(built)* — [`docs/ATTACK-COVERAGE.md`],
  generated from [`attack.rs`] rather than written, because a map that
  lives only in Markdown drifts the first time someone adds a rule and
  forgets to write it down — and the failure mode is the worst one
  available: a document claiming coverage the code does not have. A
  test asserts every rule the agent can fire appears on the map, that
  the map names no rule that no longer exists, and that the checked-in
  document matches the table. There is deliberately no grade above
  "good": no host sensor covers a technique completely, and every
  entry must name its gap. Today: 12 good, 10 partial, 3 uncovered.

[`docs/ATTACK-COVERAGE.md`]: docs/ATTACK-COVERAGE.md
[`attack.rs`]: crates/bowery-analysis/src/attack.rs

### Phase D — Make response worth arming *(BUILT & CLOSED)*

- **Dry-run mode** *(built)* — the missing middle. Arming an EDR is a
  step operators are right to be slow about, and nothing in an
  observe-only deployment told you what *would* have happened, so the
  real choice was between running blind and running armed. Most people
  sensibly choose blind forever. Now every gate runs, only the final
  effect is skipped, and the audit log holds exactly the actions arming
  this host would have taken against its real traffic.

  It reports `would_execute`, deliberately **not** `suppressed`. Those
  are opposite facts: a suppression means a gate said no, and reading
  approved actions as policy refusals would tell an operator their
  policy was working when it had in fact approved every one — which
  would make a dry run worse than no dry run.

- **A `mode` separate from `engine`** *(built)* — `engine` says *how* a
  host would be acted on, `mode` says *whether*. Conflating them was
  what made the middle step impossible. `off` is the default, and a host
  cannot be armed by naming an engine: an upgrade must never arm
  enforcement on an operator's behalf.

- **Inode-keyed `block_exec`** *(BUILT and verified on hardware)* —
  replaces the `comm` key, which was both bypassable (rename yourself)
  and weaponisable (name yourself `sshd` and the agent locks the real
  one out). A `(dev, ino)` pair names the file: a rename keeps it, a
  copy gets a new one.

  CO-RE turned out to be unavailable. aya implements the loader half —
  `aya-obj` applies `BPF_CORE_FIELD_BYTE_OFFSET` and rewrites
  instructions — but neither `aya-ebpf` 0.1.1 nor 0.2.1 provides a
  `bpf_core_read!`, so a Rust field access emits no relocation for it to
  apply. Half the machinery, unusable.

  Hardcoding offsets was never acceptable: this hook denies execs, so a
  wrong offset reads an arbitrary kernel address and blocks arbitrary
  binaries, as root, on a live host. Offsets are therefore resolved at
  load time from `/sys/kernel/btf/vmlinux` and written into a map, the
  arming word last — the same shape `sys_enter_openat` already uses for
  its argument offsets. An unarmed map means the hook never blocks by
  inode, so the dangerous state is *unreachable* rather than merely
  avoided, and an inode block on a kernel that could not arm is
  **refused** rather than downgraded to a spoofable comm block.

  The inode key removes spoofing, not targeting, so a protected-path
  list still refuses to make `sshd`, `sudo`, `systemd` or the agent
  itself unexecutable — now unspoofably, which would have been worse.

  Pi kernels ship neither BTF nor `CONFIG_BPF_LSM`, so this is a
  capability that degrades explicitly: those hosts keep comm-keyed
  blocking and say so.

  Verified on otter1 (6.8.0, BPF-LSM active): the blocked file does not
  execute, an unrelated file still does, **renaming does not escape the
  block**, a **copy does run** because it is a different inode, and
  unblocking restores execution. The first run failed, which is the
  point of having written it — see the `dev_t` note below.
- **Network isolation** *(built)* — `Action::BlockConnect` (`block_connect`)
  and `Action::QuarantineHost` (`quarantine_host`, TTL clamped to
  `1..=3600s`, default `900s`) enforced by a fail-open
  `lsm/socket_connect` BPF hook. Loopback, unspecified addresses, the
  agent's own TGID, configured mesh/whisper ports, live pinned peer IPs,
  and operator `network_allowlist` CIDRs are always exempt.
  `ResponseEngineKind::Full` (`engine = "full"`) combines
  `process-kill` + `bpf-lsm` on Linux. Active state is queryable in
  `bowery_response_state` and controllable remotely via signed
  `ResponseControl` (`bowery exec response`).
- **Quorum-gated enforcement** *(built)* — `DESIGN.md` specified from the
  start that a hard action needs standing authorization *or* k-of-n peer
  agreement. The signal had been trustworthy for a while and the
  response engine never saw it; `require_corroboration` is the wire.

  It could not be a check inside the engine, because the two facts
  arrive at different times: the action is decided when the verdict is
  produced, with the round only just fired and the alert still carrying
  no confirmation, so an engine asked "is this corroborated?" would
  always answer no and deny everything forever. The action is parked and
  released by `finish_round` instead.

  Three things it must not do, each pinned by a test. A parked action
  must never fire late — by then the process is gone and the pid may
  belong to something else, so acting is worse than not acting. A round
  that does not confirm must *drop* the action and record why, since
  silence there is indistinguishable from an action that ran in the one
  log an operator consults. And an episode that never runs a round at
  all — anything below the whisper threshold — must expire and be
  reported rather than wait forever.

  Defaults to empty, which looks like the less cautious choice and is
  not: corroboration only comes from peers, so defaulting it on would
  make enforcement silently inert on a single-node install, a
  partitioned host, or a sub-threshold episode — after an operator had
  deliberately armed it.

### Phase E — The things only this architecture can do *(BUILT & CLOSED)*

Deliberately after the fundamentals, because a distributed detection
built on a blind sensor is still blind.

- **More corroboration kinds** — the substrate is generic and has two
  registered kinds. *Destination rarity was measured and set aside*: on
  this fleet 82% of outbound destinations are contacted by exactly one
  host, because a workstation and two headless Pis have almost nothing in
  common. A "no peer has seen this endpoint" rule would fire on four
  connections in five. The mechanism is sound and needs a *homogeneous*
  fleet — twenty web servers, where the one destination nineteen of them
  never contact means something. It is a fleet-shape prerequisite, not a
  code gap, and worth recording so it is not rediscovered. `file.access` *(built)* asks "does this binary touch
  this file on your host too?", and is the first round that can
  **downgrade** rather than escalate: every earlier kind could only make
  things worse, which could not express the most useful answer a
  neighbourhood gives — *"we all do that"*. It supersedes the local
  alert with a lower score, never raises one of its own, never runs
  before the local finding, and treats corroboration from zero peers as
  the non-evidence it is. Destination rarity and "did an operator really
  push you this rule?" still fit with no protocol change.
- **Peer-witnessed liveness** *(built)* — see Phase A. A stopped agent
  is now an event on its neighbours.
- **Peer-witnessed history** *(built, for the event log)* — root on a
  host means deleting that host's records, and nothing local survives to
  say they existed: a verifier only sees what remains, so a log cleared
  from 376,000 rows looks exactly like an agent installed a minute ago.
  Agents now gossip a **signed** statement of how much history they hold
  and remember each other's, so a height that goes backwards is a
  finding on the neighbours rather than a silence on the victim. Signed
  because gossip is unauthenticated UDP — otherwise an attacker could
  inflate their own number before clearing, or accuse a healthy peer.

  Applied to the **event log** rather than the audit log, which the
  roadmap named first: the audit log records response actions, and on a
  fleet with enforcement off it is empty on every host. Deletion
  resistance for an empty file protects nothing. The event log has
  376,000 rows and grows continuously.

  The invariant is sturdier than it looks: `highest_seq` is read from
  SQLite's `sqlite_sequence`, not from `MAX(seq)`, so retention pruning
  every row still leaves the height where it was. Only replacing the
  database lowers it. And the alert says plainly that reinstalling the
  agent or restoring an older image produces identical evidence — it
  reports that history was lost, not that someone took it.
- **Herd immunity** *(built)* — when a whisper Q&A round confirms an
  anomaly, unseen comparable peers sign an ML-DSA-65 `HerdWitness` bound
  to the privacy-preserving 8-byte `tier1_fp` and `episode_id`. Once
  `min_quorum` distinct witnesses are collected and
  `[response.herd_immunity] enabled = true`, the originator signs and
  floods a `HerdBlock` across the mesh (`Body::HerdBlock`, bounded
  `ttl_hops` and dedup seen-set). Every receiver independently verifies
  originator + distinct pinned witness signatures, freshness, and its
  own local safety veto (never blocking `PackagedIntact`, protected
  paths, or locally prevalent binaries) before activating the block and
  exposing it in `bowery_herd_blocks`.

### Phase F — Self-protection *(BUILT & CLOSED)*

- **Agent liveness and integrity witnessed by peers** *(built)* — in
  addition to `peer_watchdog` silence detection (`peer.silent`), agents
  periodically gossip signed `PeerAttestation` statements
  (`KEY_ATTESTATION`) covering on-disk executable SHA-256 (vs startup
  digest), loaded BPF object SHA-256, attached/expected probe counts,
  event-log sequence height, and response audit-log sequence + chain-tip
  digest. Neighbours also send periodic active nonce-bound
  `"agent.attest"` QUIC challenges (`[detection] peer_attestation =
  true`). Findings emit `evade.agent_binary_changed`,
  `evade.agent_bpf_changed`, `evade.audit_log_rollback`, and
  `evade.attestation_failed`, and live witness state is queryable in
  `bowery_peer_attestations`.
- **Off-box witnessing of both event log and audit log** *(built)* —
  peers remember `event_log_seq` (`evade.event_log_rollback`) as well as
  `audit_log_seq` and `audit_tip_sha256` (`evade.audit_log_rollback`),
  catching truncation, restore, or same-sequence chain forks. Hardware
  TPM attestation against a kernel-level rootkit remains future work.

---

## 4. Reaching an operator who isn't looking

Every alert currently lands in a per-agent inbox and waits for somebody
to run `bowery alerts` or open the console. A confirmed lateral-movement
finding at 03:00 sits there until morning. That is a real gap, and it
must be closed **without standing up a backend**, which is the whole
premise of the project.

### The two things that make this harder than it looks

**A webhook body is an exfil channel.** Notifications naturally want to
carry `exe_path`, `rationale`, `comm` — all attacker-influenced strings.
An attacker who can create `/tmp/<encoded-secret>` and get it executed
has just used *your* notification pipeline to egress data to an external
service, authenticated with your credential. Any design that forwards
detection text verbatim to a third party has built a covert channel.

**Notification volume is an attack surface.** Flooding the operator's
phone is both a denial of attention and a way to bury the one alert that
matters. Whatever sends must be budgeted, and the budget must be
enforced on the sending side, not hoped for.

### Built: an operator-side bridge, not agent egress

`bowery notify` — a CLI subcommand that drains alerts through the
**existing signed `Subscribe` / fan-out path**, filters to confirmed or
above-threshold, and POSTs a digest to a webhook. Run it from a systemd
timer on any always-on box you already own (a Pi is ideal).

Why this shape:

- **No new agent code, no new protocol.** It composes the alert
  transport that already exists.
- **No credential on monitored hosts.** The webhook secret lives on one
  machine of your choosing. A compromised monitored host cannot spam
  you, cannot read the credential, and cannot suppress delivery.
- **No new egress from monitored machines.** They keep talking only to
  the mesh.
- **Alerts are verified before they notify.** They arrive in signed
  envelopes over the operator transport, so an attacker cannot inject a
  notification without an operator key.
- **"Not having the CLI open" is satisfied** — the timer holds it open
  on your behalf.

Targets are whatever the operator already uses: Slack / Discord /
Matrix / Telegram / ntfy / Pushover / Gotify incoming webhooks, or SMTP
via their own relay for email. None of it is infrastructure we run.

### The rules that make it safe

- **Nothing attacker-controlled reaches a header.** The subject is
  built from manifest host names and counts only. Header injection
  becomes impossible by construction rather than filtered-for.
- **How much detail the body carries depends on where it lands.** For a
  *webhook*, pointer-only: host, count, episode id — the body traverses
  a third-party service and is a plausible exfil channel. For *email to
  the operator's own mailbox*, the detail goes in, sanitised and capped,
  because it lands somewhere the attacker cannot read and the cost of
  withholding it is someone woken at 03:00 who cannot triage without a
  laptop. The email footer says plainly that those fields came from the
  monitored host and are leads, not facts.
- **Digest, don't stream.** One message per window per host, with
  counts. Bounded by design.
- **Delivery failure is itself visible.** A notifier that silently stops
  is the event-log-writer bug wearing a different hat, so failures and
  last-success land in SQL / exit status rather than only in a log line.
- **Secret from a 0600 file**, never from the config file, never logged.

### Still open: `[notify]` in the agent

For fleets with no always-on operator box, the same sink can live in the
agent — same pointer-not-payload rule, same budget, plus a hard
per-agent rate limit because now the credential *is* on a monitored
host. Off by default, and documented as the weaker option with the
reasons above. Worth building second, and only if the bridge proves
insufficient.

---

## 5. What we deliberately won't do

- **Not more LLM.** The embedded model refines rationales; it is not a
  detection strategy, and more inference on thin signal is still thin.
- **Not more SQL tables.** The query surface is ahead of the data worth
  querying. Feed it, don't widen it.
- **Not agentless / central collection.** The whole thesis is that the
  answer is computed where the data lives.
- **Not detections we can't test.** Every phase above lands with the
  two-agent integration coverage the corroboration work established, and
  gets verified on real hardware — which is how all four bugs this week
  were found.

---

## 6. Sequencing

```
A (sensor trust) ──► B (file gap) ──► C (content) ──► D (response) ──► E (mesh-native)
      │                                    │
      └─ small, unblocks everything        └─ C also fixes the alert-noise problem,
                                              which gates operator trust in all of it

§4 (notification bridge) ── independent of the above; small; do it early
```

A is small and unblocks judgement of everything else. B is the largest
single coverage win. C is cheap and fixes the credibility problem. D
makes enforcement safe to arm. E is the differentiator and reads better
on a foundation that works.

The notification bridge (§4) doesn't depend on any of it and is a few
hundred lines against transport that already exists. It is worth doing
early — but only *after* C, because paging someone about `/usr/bin/nice`
at 03:00 is how you get told to turn it off.

If only one thing gets done: **C's package provenance**, because an
operator who has learned to ignore the alerts is a defence that has
already failed — and a notifier bolted onto untrustworthy alerts makes
that worse, not better.

---

## 7. Future: scaling the whisper network without manual per-host config

*Deferred — not yet scheduled for implementation.*

The cryptographic foundation is already the right shape: `chitchat`
gossip discovery (UDP/9901) is decoupled from trust (ML-DSA-65
`MembershipGrant` + pinned QUIC mTLS on UDP/9902). Under
`enrollment = "grant"`, existing peers already pin a new agent
automatically without any edit to existing configs.

What still makes growing the mesh manual is four operational
bottlenecks:

1. **Per-host `advertise_addr`** — wildcard binds (`0.0.0.0`) advertise
   an unroutable address unless `[mesh]` and `[whisper]` `advertise_addr`
   are hand-edited on every host.
2. **Static `mesh.seeds` IP lists** — every new agent needs explicit
   neighbor IPs in `agent.toml`, and `known_neighbors.json` does not
   cache peer addresses across restarts.
3. **Two-round-trip grant enrollment** — boot agent, SSH in for its
   fingerprint, mint `grant.b64` offline with `bowery trust grant`,
   `scp` it back, edit `agent.toml`, and restart (or fall back to
   brittle `tofu` bootstrap windows).
4. **Manual `~/.bowery/peers.toml` updates** — new agents must also be
   added to the operator manifest before `--fanout` and `bowery notify`
   verify their response signatures.

Because discovery carries zero authority when `enrollment = "grant"` is
enforced, all four can be removed in three independent layers without
weakening the threat model.

### Layer 1 — Zero-config neighbor & address discovery

Goal: every node in a cluster ships the exact same
`/etc/bowery/agent.toml`.

- **Auto-resolve `advertise_addr`** via `advertise_interface` (e.g.
  `"tailscale0"`) or `advertise_cidr` (e.g. `"100.64.0.0/10"`),
  deriving `[whisper] advertise_addr`'s IP from it with the configured
  bind port. Wait briefly with backoff at startup if the overlay
  interface does not yet have an address.
- **Dynamic seed discovery**:
  - `seeds_dns` (SRV or multi-A records), periodically re-resolved so
    seed hosts can be replaced without touching agent configs.
  - Optional Tailscale LocalAPI tag discovery (`tailscale_tag` via
    `tailscaled.sock`) for tailnet fleets with zero external
    infrastructure.
  - Opt-in, interface-scoped LAN multicast beacons for bare-metal / L2
    subnets where `seeds = []`.
  - **Self-healing peer-address cache** persisted alongside
    `known_neighbors.json` for *pinned* peers and merged into
    `seed_nodes` on restart, so agents rejoin even after original seeds
    are retired.

*Security boundary:* all Layer 1 mechanisms feed untrusted gossip hints
only. Under `enrollment = "grant"`, a spoofed DNS record, multicast
beacon, or rogue seed can at worst cause DoS or eclipse attempts — it
cannot earn a pin or gain Whisper, Q&A, quorum, or SQL access.

### Layer 2 — Frictionless, cryptographically secure admission

Three complementary paths depending on how hosts are provisioned:

- **Pending-peer approval (`bowery trust pending` / `approve` +
  `OperatorCommandBody::GrantPush`)** *(preferred P2P default)* — new
  agents boot with the golden config (`enrollment = "grant"`,
  `[operators] pubkeys_b64`, no `grant.b64` yet) and appear in
  `bowery_mesh_peers` as `pinned = 0, grant_state = "missing"`,
  quarantined from Whisper/QUIC. The operator runs
  `bowery trust pending` and `bowery trust approve <fp...>`, signing a
  standard `MembershipGrant` locally and relaying it via `GrantPush`
  (verified by every hop against `[operators] pubkeys_b64`, matching
  `RevokePush` and `SilencePush`). Existing peers call
  `pin_authorized(...)`; the new agent accepts a valid `GrantPush`
  matching its own `self_fp`, persists `grant.b64`, and gossips
  `KEY_MEMBERSHIP_GRANT` itself thereafter.
  - *Anti-spoofing guardrails:* display verified `whisper_addr`,
    `platform`, and a short fingerprint SAS during approval (source IPs
    on WireGuard/Tailscale are already tunnel-authenticated); optionally
    pair with an install-time claim tag / verification nonce on
    untrusted L2 LANs.
- **Pre-minted single-file enrollment bundle (`bowery trust bundle` +
  `install-agent.sh --bundle`)** *(Terraform / Ansible / Packer)* —
  generate `identity.key`, `grant.b64`, and base config offline in one
  command with zero wire-protocol changes. Pair with Ansible Vault,
  Secrets Manager, or `systemd`'s `LoadCredentialEncrypted=` because
  the private key crosses the provisioning channel once.
- **Delegated `Enroller` sub-key (`DelegationCert`) + platform
  attestation** *(optional, for elastic cloud autoscaling)* — an
  operator-signed, time-bounded, independently revocable delegation
  scoped strictly to `GrantRole::MeshPeer` and a single `cluster_id`
  (no SQL, YARA, silence, or revocation authority). A lightweight
  `bowery-enroller` verifies AWS IMDSv2 PKCS#7, GCP OIDC, Azure MSI, or
  TPM EK attestation and returns a chained
  `(DelegationCert, MembershipGrant)` verified offline by all peers,
  keeping the root `operator.key` air-gapped.

**Explicitly rejected shortcuts:**

- No long-lived shared join password / PSK in `agent.toml` — a single
  host compromise would let an attacker mint arbitrary Sybil peers and
  defeat quorum and single-host blast-radius containment.
- Do not widen the `tofu` `bootstrap_window` as a scaling mechanism.

### Layer 3 — Zero-touch operator manifest (`bowery peers sync`)

Expose `verifying_key_b64` and `membership_grant_b64` in
`bowery_mesh_peers`. Add `bowery peers sync` (and/or dynamic
grant-verified resolution during `--fanout`) to pull peer records from
any relay and **locally re-verify each `MembershipGrant`** against the
operator's own key and revocation list before updating
`~/.bowery/peers.toml`. A compromised relay can omit peers, but cannot
inject a rogue verifying key.

### Phased rollout (when prioritized)

1. **Phase 1 (zero-config networking):** `advertise_interface` /
   `advertise_cidr`, `seeds_dns`, optional Tailscale/LAN discovery, and
   persisted pinned-peer address cache.
2. **Phase 2 (one-command admission):** `OperatorCommandBody::GrantPush`
   + `bowery trust pending` / `bowery trust approve`, plus
   `bowery trust bundle` for IaC.
3. **Phase 3 (zero-touch operator CLI):** `bowery peers sync` backed by
   local `MembershipGrant` re-verification.
4. **Phase 4 (optional autoscaling):** `DelegationCert` + attested
   `bowery-enroller`.

---

## 8. Future: remote host forensics without a central server

*Deferred — not yet scheduled for implementation.*

Retrieving raw artifacts (dropped binaries, logs, configs) or taking a
bounded live network trace on a host fits The Bowery's existing
operator-command architecture **without standing up a central server**,
provided bulk payloads stay strictly on point-to-point or 1-hop QUIC
streams and never enter gossip or multi-hop flooding.

### Mesh transport model

| Path | Best fit | Trust / security property | Constraints |
|---|---|---|---|
| **Direct QUIC** (`OperatorCommand` → chunked `OperatorResult`) | Operator can reach target host directly | Existing mTLS + ML-DSA-65 signed command & response; zero extra hops | Requires direct reachability to the target whisper port |
| **1-hop relay via nearby agent** | Target sits on an internal subnet reachable from a jump/relay agent | Forwarded with `OperatorAuthorization` + **end-to-end ML-KEM-768 sealing** of payload chunks to the *operator's* public key — a compromised relay sees only opaque ciphertext and framing metadata | Strict hop limit = 1, per-relay byte/concurrency quota, streaming pipe only (no disk buffering on relay) |
| **Async edge drop-off (`bowery-dropbox`)** | NAT/DMZ edge hosts that only dial outbound | Edge host uploads ML-KEM-768-sealed chunks to the dropbox; operator pulls later | Higher latency; requires storage quota and TTL expiry on the dropbox |
| **Gossip / multi-hop flood** | **Explicitly excluded** | `chitchat` UDP (`ChunkedUdpTransport`, 65 KB max message) is unauthenticated and prone to flood amplification | Never carry raw files or packet captures |

### Remote file retrieval

- **Opt-in gate:** Disabled by default behind `[forensics]`
  (`file_fetch_enabled = false`), and disabled on edge hosts unless
  explicitly turned on.
- **Safe open semantics:** Reuse `bowery_platform::open_nofollow_read`
  (`O_NOFOLLOW`) and require `is_file()` (regular files only — reject
  symlinks, FIFOs, device nodes, and sockets).
- **Default deny-list:** Block agent secrets and sensitive OS credential
  stores (`identity.key`, `/etc/shadow`, SSH private keys, etc.) unless
  explicitly overridden via break-glass config.
- **Systemd hardening interaction:** `deploy/systemd/bowery-agent.service`
  sets `ProtectHome=yes`, `PrivateTmp=yes`, and `PrivateDevices=yes`,
  which naturally limits what the agent can read; retrieving files from
  `/home` or `/tmp` requires explicit unit overrides and should be
  documented as a deliberate weakening of sandboxing.
- **Wire shape & limits:** Stream **64 KiB chunks** with sequence
  numbers and a trailing SHA-256 manifest, capped by total file size
  (e.g., 64 MiB default) and concurrency (1–2 fetches per agent).
- **Auditability:** Record every attempt — allowed *and* denied — in the
  hash-chained `AuditSink` (operator fingerprint, requested path,
  resolved inode, bytes sent, and SHA-256).

### Live network trace (`pcapng`)

- **Linux privilege constraint:** `deploy/systemd/bowery-agent.service`
  grants `CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_KILL CAP_SYS_PTRACE` and
  `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK` — it
  intentionally **omits `CAP_NET_RAW` and `AF_PACKET`**. Classic
  `libpcap` / `AF_PACKET` would require weakening both.
- **Preferred capture backends:**
  - **Linux:** eBPF `tc` ingress/egress or socket filter writing bounded
    packet slices into a ring buffer — reuses `CAP_BPF` +
    `CAP_NET_ADMIN`, filters in-kernel before userspace copy, and adds no
    new capabilities or `AF_PACKET`.
  - **Windows:** Native NDIS-ETW (`Microsoft-Windows-NDIS-PacketCapture`
    via `bowery-etw-loader`) with no Npcap driver dependency.
- **Mandatory self-traffic exclusion & bounds:**
  - Always exclude the agent's own gossip and whisper QUIC ports (**UDP
    9901 / 9902**, or the configured `mesh.listen_addr` /
    `whisper.bind_addr` ports) inside the kernel filter to prevent
    infinite capture feedback loops.
  - Require an explicit filter (IP, CIDR, port, or PID-scoped) so 1-hop
    relays only ever carry targeted incident traces, never unfiltered
    line-rate dumps.
  - Enforce hard ceilings on duration (e.g., 60–300 s max), snaplen
    (e.g., 128 B headers default, opt-in full frame), total bytes (e.g.,
    32 MiB), and concurrent captures (1 per host).
- **Format:** Emit standard **pcapng** blocks (annotated with host
  fingerprint, filter, dropped-packet count, and start/stop timestamps)
  sealed in 64 KiB chunks directly to the operator.

### Phased rollout (when prioritized)

1. **Phase 1 — Remote file retrieval (direct + 1-hop ML-KEM-768
   relay):** Reuses `OperatorCommand` / `OperatorResult`,
   `open_nofollow_read`, and `AuditSink`.
2. **Phase 2 — Bounded, filtered live capture:** eBPF `tc`/socket filter
   on Linux and NDIS-ETW on Windows, with mandatory mesh/whisper port
   exclusion and streaming `pcapng` output.
3. **Phase 3 — Optional `bowery-dropbox` async collection:** For
   isolated NAT/DMZ edge hosts without direct or 1-hop relay
   reachability.
