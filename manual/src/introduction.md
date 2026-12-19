# Preface & Introduction: A Neighborhood Watch for Linux Fleets

![Three pigeons conferring on a New York City rooftop](assets/pigeons-rooftop.jpg)

*Prefer paper or an e-reader? Download the full single-volume [**Printable Book PDF (US Letter & European A4)**](https://jvehent.github.io/the_bowery/the-bowery-manual.pdf).*

Imagine it is 02:40 UTC on a Tuesday. On one of your production API servers, a worker process spawns `/bin/sh`, downloads a small ELF binary into `/var/tmp/.cache-sync`, runs it once, and deletes it from disk.

If you run a traditional centralized Endpoint Detection and Response (EDR) platform, every host in your fleet has been streaming gigabytes of process executions, socket connections, and file opens to a cloud vendor all month just to prepare for this moment. You pay to ship, index, and store millions of routine `cron` runs and compiler invocations so that a rules engine in someone else's data center can decide whether `/var/tmp/.cache-sync` is unusual. Worse, if the link to that cloud control plane goes down, your hosts lose their brain—and if that central control plane is ever breached, an attacker inherits a live map and remote-execution channel across your entire estate.

On the other hand, if you run a standalone host sensor like `auditd` or a single-node eBPF monitor, you have the opposite problem: **isolation**. A single machine has no idea whether a strange binary or a sudden `/etc/sudoers` edit is happening only on *this* box (an intrusion) or across *every* web server in your cluster (a staggered deployment or unattended package upgrade). Drowned in false positives, operators eventually mute the noisy rules—and miss the real attack.

**The Bowery** explores a different point in the design space. Instead of every agent phoning home to a central server, **agents talk directly to their neighbors**.

---

## The Core Idea: Whisper, Don't Phone Home

Historically, a *bowery* was a neighborhood—a block where people did not report every footstep to a distant headquarters, yet knew what normal looked like on their own street and immediately noticed when something did not belong.

When a Bowery agent observes something suspicious on a Linux host—an unfamiliar executable, a sudden read of an SSH private key, or an inbound TCP connection from another server—it does not ship raw telemetry to a cloud lake. Instead:

1. **It judges locally first.** Using kernel eBPF probes, a local SQLite baseline of everything the machine has ever run, and live package-manager provenance (`dpkg`), the agent scores the event in milliseconds. If the network is partitioned, local detection, deceptive honeytokens, and active containment still work at full strength.
2. **It whispers to role-similar peers.** When an observation crosses a suspicion threshold, the agent picks a handful of peers with a similar software profile—web servers ask other web servers; database nodes ask other database nodes—over mutually pinned QUIC connections and asks a narrow question:
   - *"Have you ever seen this binary?"* If four mature sibling servers answer *"never,"* the neighborhood confirms the anomaly. If they answer *"we run that same package at a slightly different build,"* the alert is damped as routine fleet behavior.
   - *"Did you just open a TCP connection to my port 22?"* If the source server checks its own outbound log and answers *"no, I have no record of making that connection,"* you have just caught either a blinded sensor on a compromised peer or a spoofed source IP—a finding neither machine could ever discover alone.
   - *"Does this daemon touch this configuration file on your host too?"* Even when systemd randomizes maintenance timers across days, peers check their history and reply *"not right now, but I do that twice a day,"* quieting `unattended-upgrades` noise automatically.
3. **Only conclusions cross to the operator—and queries go where the data lives.** There is no central server to deploy, patch, scale, or lose to an attacker. An operator *is* an ML-DSA-65 keypair. From your laptop or a jumpbox, you connect to any agent in the mesh using the `bowery` CLI, the `bowery-console` terminal UI, or the `bowery-web` browser workspace, and run standard SQL queries (`SELECT ...`) that fan out across the fleet and stream end-to-end signed rows back to you in real time.

---

## Seeing It in Action: Three Everyday Moments

Before diving into architecture, let's look at what operating The Bowery actually feels like day to day.

### 1. Asking the Whole Fleet a Question with SQL

Suppose an advisory drops naming a compromised binary hash or a suspicious cron persistence path. You don't log into a SaaS portal and hope last night's logs finished indexing. You ask the live hosts directly:

```bash
$ bowery exec sql --fanout \
    --operator-key ~/.bowery/operator.key \
    --agent-addr 100.64.0.10:9902 \
    --agent-fp 25781c94907396bd... \
    --agent-pubkey-b64 <AGENT_ML_DSA_65_PUBKEY_B64> \
    --format table \
    --sql "SELECT _agent_name, user, command, path FROM crontab WHERE command LIKE '%/tmp/%'"
```

```text
_agent_name  user      command                           path
-----------  --------  --------------------------------  ---------------------
api-1        www-data  /var/tmp/.cache-sync --quiet      /var/spool/cron/crontabs/www-data
```

In under half a second, the agent you dialed (`100.64.0.10`) relayed your signed authorization across the mesh. Every peer verified *your* operator signature directly, inspected its live crontabs, and sealed its result chunks specifically for your public key.

### 2. Catching a Rogue AI Agent or Intruder with Split-Key Honeytokens

Modern servers and developer workstations face a threat that barely existed five years ago: autonomous AI coding agents and credential-harvesting scripts that comb the filesystem for `.env` files, AWS keys, and `kubeconfig` manifests. Behavioral rules struggle to tell a legitimate developer build apart from a prompt-injected coding assistant—so Bowery plants realistic, cryptographically generated tripwires:

```toml
# /etc/bowery/agent.toml
[honeytokens]
enabled            = true
preset             = "server"             # Plants .00-deploy.env, kubeconfig, K8s Secret, .pgpass, SSH key
lures_dir          = "/var/opt/runtime"   # Neutral FHS path — zero "bowery" or "honeytoken" giveaways
response           = "poison-and-alert"
canary_listen_addr = "127.0.0.1:15432"
```

Zero legitimate software has any business reading `/var/opt/runtime/.00-deploy.env`. The instant an intruder or rogue agent reads it—or even Base64-encodes it into `curl -d "$(cat .00-deploy.env | base64)"`—Bowery fires a `1.0` confidence alert, attributes the actor class (`ai_agent_harness`, `remote_ssh_session`, `container_workload`), scrubs the decoy secret out of command-line logs across five encodings so your own database never leaks it, and rotates the tripped file to a fresh epoch.

### 3. Watching Untrusted Edge & Honeypot Hosts Across a One-Way Diode

What about exposed public-cloud proxies or DMZ bastions that you *expect* to get rooted? You don't want those hosts inside your Tailscale network or participating in peer gossip where an attacker could enumerate internal IPs.

Bowery's **Edge Diode** lets exposed `[edge]` agents push ML-KEM-768-encrypted, forward-ratcheted telemetry batches outbound over `UDP/443` to a zero-knowledge DMZ dead-drop (`bowery-dropbox`). An internal `[bridge]` server dials out to that dropbox, pulls and decrypts the stream, mirrors the edge host's events into an off-host SQLite database (`bowery_edge_events`), and asks the internal mesh to corroborate suspicious binaries on the edge node's behalf—while sending **zero bytes back** to the untrusted machine. Even if an attacker wipes and powers off the DMZ host, its entire pre-compromise timeline remains queryable from inside your network.

---

## Six Engineering Rules That Shape Everything

As you read through this manual, you will see six recurring principles behind every protocol, configuration knob, and SQL table:

1. **Fail visible, never silent.** A calm dashboard produced by a dead sensor is worse than no security tool at all. If an agent's eBPF object is missing, if a kernel tracepoint fails to attach, or if a ring buffer drops events under load, the agent raises a high-severity `probe.sensor_blind` alert against *itself*. Quiet hosts never page you; blind hosts always do.
2. **Shed load rather than stall the host.** Every queue, channel, SQL query, and YARA scan has a hard ceiling. Under an extreme fork bomb or I/O storm, background writers drop excess events and increment a queryable drop counter (`bowery_eventlog_status.dropped`) rather than blocking the production workload.
3. **Never trust a process name (`comm`).** On Linux, any process can rename itself to `"dpkg"` or `"sshd"` with a single `prctl(PR_SET_NAME)` call. Every exemption in Bowery anchors on the resolved binary on disk (`/proc/<pid>/exe`) *plus* verified package-manager checksums—and fails closed when a process exits before it can be verified.
4. **Abstain when you don't know enough.** A freshly installed server that booted ten minutes ago has barely run anything; if peers ask it *"have you seen `/usr/bin/rsync`?"*, a naive `"no"` would manufacture false alarms across the fleet. New agents watch and alert locally from second one, but politely refuse to vote in neighborhood quorums until their baseline matures (72 hours and 64 distinct binaries by default).
5. **Prevalence may damp noise, never excuse tampering.** Knowing that four neighbors also run `/usr/bin/curl` damps rarity noise across architectures—but if local `dpkg` checksums prove *this* host's `/usr/bin/curl` was modified on disk, peer familiarity is forbidden from lowering the score.
6. **Upgrades never arm a weapon behind your back.** Active enforcement (`[response] mode = "off"`) and policy (`deny-all`) require explicit opt-in, backed by a `"dry-run"` soak mode (`would_execute`) so you can watch what autonomous process-killing or BPF-LSM blocking *would* do on your real traffic before ever pulling the trigger.

---

## How to Read This Book

Whether you are evaluating The Bowery for a three-node homelab over Tailscale or deploying it across segmented cloud VPCs, you don't need to read every chapter front to back on day one:

- **Want a working fleet this afternoon?** Jump straight to **[Installation, Building & Fleet Rollout](deployment/installation.md)** in Part III, then browse **[Use Cases, Topologies & Incident Playbooks](playbooks/use-cases.md)** in Part V.
- **Want to understand how the mesh, cryptography, and DMZ diode work under the hood?** Read **Part I — Architecture & Protocols**, culminating in **[Edge Diode & Zero-Knowledge DMZ Relay](architecture/edge-diode.md)**.
- **Want to tune detections, deploy Honeytokens, or wire up Qwen3 / YARA / Active Response?** Dive into **Part II — Sensors, Detection, Deception & Response**, especially **[Honeytokens & Multi-Encoding DLP Tripwires](detection/honeytokens.md)**.
- **Investigating an alert right now?** Head to **Part IV — Operator Surfaces & Fleet Queries** for the **`bowery` CLI**, all **30 SQL tables and 20 curated hunts**, and the **TUI / Browser consoles**, or check **[Troubleshooting & Diagnostic Runbooks](reference/troubleshooting.md)**.
