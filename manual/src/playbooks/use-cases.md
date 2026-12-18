# Use Cases, Topologies & Incident Playbooks

This chapter provides six concrete, end-to-end operational recipes combining Bowery's peer-to-peer mesh, Edge Diode (`bowery-dropbox`), split-key Honeytokens, federated SQL hunts, YARA scanning, and active response.

---

## Playbook 1 — Production Multi-Node Mesh Over Tailscale with `grant` Enrollment

**Scenario**: You operate 5 Linux servers (`web-1`, `web-2`, `api-1`, `db-1`, `worker-1`) connected via a Tailscale tailnet (`100.64.0.10`–`100.64.0.14`) and want zero-backend fleet monitoring with strict cryptographic admission control.

1. **Install `.deb` Packages & Verify Sensors**:
   Install `bowery-agent` + `bowery-ebpf` via `dpkg -i` on all 5 servers and confirm `sudo bowery doctor` passes.
2. **Collect Identities & Mint `MeshPeer` Grants Offline**:
   ```bash
   for host in web-1 web-2 api-1 db-1 worker-1; do
     INFO=$(ssh root@$host 'bowery key info /var/lib/bowery/identity.key')
     FP=$(echo "$INFO" | awk '/fingerprint/ {print $2}')
     PK=$(echo "$INFO" | awk '/public_key/  {print $2}')

     bowery trust grant \
       --operator-key ~/.bowery/operator.key \
       --agent-fp "$FP" \
       --cluster-id prod-tailnet \
       --role mesh --valid-for 365d \
       --out "/tmp/${host}.grant.b64"

     scp "/tmp/${host}.grant.b64" "root@${host}:/var/lib/bowery/grant.b64"
     bowery peers add --name "$host" --fp "$FP" --pubkey-b64 "$PK" --addr "${host_tailnet_ip}:9902"
   done
   ```
3. **Configure `/etc/bowery/agent.toml` (`0600`) on Each Host**:
   ```toml
   [mesh]
   listen_addr    = "0.0.0.0:9901"
   advertise_addr = "100.64.0.10:9901"   # host's own Tailscale IP
   cluster_id     = "prod-tailnet"
   seeds          = ["100.64.0.10:9901", "100.64.0.11:9901"]

   [whisper]
   bind_addr      = "0.0.0.0:9902"
   advertise_addr = "100.64.0.10:9902"

   [known_neighbors]
   enrollment = "grant"
   grant_path = "/var/lib/bowery/grant.b64"

   [operators]
   pubkeys_b64 = ["<YOUR_OPERATOR_PUBKEY_B64>"]
   ```
4. **Verify Full Mesh Convergence & Sensor Parity**:
   ```bash
   bowery peers check --operator-key ~/.bowery/operator.key
   bowery exec sql --fanout \
     --operator-key ~/.bowery/operator.key \
     --agent-addr 100.64.0.10:9902 --agent-fp <WEB1_FP> --agent-pubkey-b64 <WEB1_PK> \
     --format table \
     --sql "SELECT _agent_name, COUNT(*) AS peers, SUM(pinned) AS pinned FROM bowery_mesh_peers GROUP BY _agent_name"
   ```

---

## Playbook 2 — Monitoring Untrusted Public-Cloud / Honeypot Hosts via `bowery-dropbox`

**Scenario**: You run 3 internet-exposed public edge proxies (`edge-1..3`) that must **never** hold Tailscale credentials, learn internal server IPs, or dial into your internal network, yet you want real-time off-host event mirroring, proxy whisper corroboration, and emergency live SQL inspection.

1. **Provision `bowery-dropbox` on an Isolated DMZ VM (`203.0.113.10:443`)**:
   ```toml
   # /etc/bowery/dropbox.toml
   identity_path         = "/var/lib/bowery-dropbox/identity.key"
   bind_addr             = "0.0.0.0:443"
   cluster_id            = "prod-tailnet"
   revocations_path      = "/var/lib/bowery-dropbox/revocations.b64"
   operators_pubkeys_b64 = ["<OPERATOR_PUBKEY_B64>"]
   bridges_pubkeys_b64   = ["<WEB1_BRIDGE_ED25519_PUBKEY_B64>"]
   ```
2. **Configure `web-1` Inside the Protected Mesh as `[bridge]`**:
   Generate `/var/lib/bowery/bridge-seal.key` (`sudo bowery key generate-seal --out /var/lib/bowery/bridge-seal.key`) and add to `web-1`'s `/etc/bowery/agent.toml`:
   ```toml
   [bridge]
   enabled            = true
   dropbox_addr       = "203.0.113.10:443"
   dropbox_fp         = "<DROPBOX_64_HEX_FP>"
   dropbox_pubkey_b64 = "<DROPBOX_ED25519_PUBKEY_B64>"
   seal_key_path      = "/var/lib/bowery/bridge-seal.key"
   edge_logs_dir      = "/var/lib/bowery/edge-logs"
   poll_interval      = "500ms"
   ```
3. **Mint `EdgeIngress` Grants & Configure `edge-1..3`**:
   ```bash
   bowery trust grant \
     --operator-key ~/.bowery/operator.key \
     --agent-fp <EDGE1_FP> \
     --cluster-id prod-tailnet \
     --role edge --valid-for 90d \
     --out /tmp/edge-1.grant.b64
   ```
   On `edge-1` (`/etc/bowery/agent.toml`):
   ```toml
   [operators]
   pubkeys_b64 = ["<OPERATOR_PUBKEY_B64>"]

   [edge]
   enabled                = true
   dropbox_addr           = "203.0.113.10:443"
   dropbox_fp             = "<DROPBOX_64_HEX_FP>"
   dropbox_pubkey_b64     = "<DROPBOX_ED25519_PUBKEY_B64>"
   grant_path             = "/etc/bowery/edge-grant.b64"
   bridge_fp              = "<WEB1_BRIDGE_64_HEX_FP>"
   bridge_seal_pubkey_b64 = "<WEB1_X25519_SEAL_PUBKEY_B64>"
   sni                    = "telemetry.example.com"
   allow_reverse_sql      = true
   ```
4. **Query Off-Host Mirrored Events (Even If `edge-1` Goes Offline) & Run Live Reverse SQL**:
   ```bash
   # Query off-host mirror safely stored inside web-1:
   bowery exec sql --operator-key ~/.bowery/operator.key \
     --agent-addr 100.64.0.10:9902 --agent-fp <WEB1_FP> --agent-pubkey-b64 <WEB1_PK> \
     --format table \
     --sql "SELECT edge_fp, seq, kind, comm, exe_path, args FROM bowery_edge_events ORDER BY ts_unix_ms DESC LIMIT 25"

   # Inspect live processes on edge-1 directly via zero-knowledge dropbox relay:
   bowery exec sql --operator-key ~/.bowery/operator.key \
     --via 203.0.113.10:443 --dropbox-fp <DROPBOX_FP> --dropbox-pubkey-b64 <DROPBOX_PK> \
     --agent-fp <EDGE1_FP> --agent-pubkey-b64 <EDGE1_PK> \
     --format table --sql "SELECT pid, uid, name, exe_path FROM processes"
   ```

---

## Playbook 3 — Catching Rogue AI Coding Agents & Lateral Credential Replay with Honeytokens

**Scenario**: Developers and CI runners run autonomous AI coding tools (`claude`, `codex`, `cursor`, `openhands`). You want instant `1.0` alerts (and optional containment) if a prompt-injected coding agent scrapes `.env` / `~/.aws/credentials` or replays a stolen credential onto a database server.

1. **Initialize Offline Master Seed & Derive Scoped Host Seeds**:
   ```bash
   bowery honeytokens init-master --out ~/.bowery/honeytoken-master.seed
   bowery honeytokens derive-host-seed --agent-fp <DEV_BOX_FP> --out /tmp/dev.seed
   bowery honeytokens derive-host-seed --agent-fp <DB1_FP>     --out /tmp/db1.seed
   # Install /tmp/dev.seed -> dev-box:/var/lib/bowery/honeytoken.seed (0600)
   # Also copy /tmp/dev.seed -> db-1:/var/lib/bowery/peers/dev-box.seed (0600) for replay watch!
   shred -u /tmp/dev.seed /tmp/db1.seed
   ```
2. **Deploy Decoys + Loopback Canary on `dev-box`**:
   ```toml
   [honeytokens]
   enabled            = true
   seed_path          = "/var/lib/bowery/honeytoken.seed"
   lures_dir          = "/var/opt/runtime"
   preset             = "workstation"
   response           = "poison-and-alert"   # or "deny-and-kill" on BPF-LSM hosts
   canary_listen_addr = "127.0.0.1:15432"

   [[honeytokens.lures]]
   id       = "repo-boundary-env"
   path     = "/opt/monorepo/.00-deploy.env"
   template = "dot-env"
   ```
   *(Add `ReadWritePaths=-/opt/monorepo` in a systemd drop-in on `dev-box`.)*
3. **Configure Cross-Host Replay Watchlist on `db-1`**:
   ```toml
   [honeytokens]
   enabled   = true
   seed_path = "/var/lib/bowery/honeytoken.seed"
   preset    = "server"

   [[honeytokens.peers]]
   fingerprint_hex = "<DEV_BOX_64_HEX_FP>"
   seed_path       = "/var/lib/bowery/peers/dev-box.seed"
   preset          = "workstation"
   max_epoch       = 8
   ```
4. **Result**:
   - If an AI agent on `dev-box` reads `/opt/monorepo/.00-deploy.env`, `honeytoken.file_read` (`1.00`) fires immediately with `actor_class = "ai_agent_harness"`, full ancestry, and automatic epoch rotation (`epoch 1 → 2`).
   - If it Base64-encodes the file into `curl -d "$(base64 .00-deploy.env)"`, the 5-encoding DFA fires `honeytoken.token_used_in_exec` (`1.00`) and scrubs the token to `<REDACTED:honeytoken:...>` before writing to SQLite.
   - If the stolen token is replayed inside a command on `db-1`, `db-1` immediately fires **`honeytoken.fleet_replay` (`1.00`)** naming `dev-box` as the leak origin!

---

## Playbook 4 — Live Incident Triage: Investigating a Quorum-Confirmed Alert

**Scenario**: `bowery notify` emails you at 03:12 UTC with a **`CONFIRMED ✓4/4`** alert (`lineage.service_spawned_shell`, `suspicion = 0.95`) on `api-1`.

1. **First Rule of Incident Response — Check Sensor Blindness Across the Fleet**:
   ```bash
   bowery exec sql --fanout ... --format table --sql "$(bowery hunts --sql agent-blind)"
   ```
   Confirms no attacker unloaded eBPF or saturated ring buffers on neighboring hosts.
2. **Reconstruct the Exact Process & File Timeline Around 03:12 UTC on `api-1`**:
   ```bash
   bowery exec sql ... --agent-addr 100.64.0.12:9902 --format table \
     --sql "SELECT seq, datetime(ts_unix_ms/1000,'unixepoch') AS utc, kind, pid, ppid, uid, comm, exe_path, args, path, dst_addr, dst_port
            FROM bowery_events
            WHERE ts_unix_ms BETWEEN 1766027400000 AND 1766027700000
            ORDER BY seq"
   ```
3. **Find Single-Host C2 / Exfil Endpoints Across the Whole Fleet**:
   Identify external destinations contacted by **only one host** in the entire cluster:
   ```bash
   bowery exec sql --fanout ... --format json \
     --sql "SELECT addr, port, seen_count, first_seen_unix FROM bowery_net_destinations" \
     | jq -s '.[1:] | group_by(.addr) | map(select(length == 1)) | flatten'
   ```
4. **Sweep Persistence Surfaces Across Every Host (`crontab`, `systemd_units`, `persistence-writes`)**:
   ```bash
   bowery exec sql --fanout ... --format table --sql "$(bowery hunts --sql persistence-writes --set prefix=/etc/systemd/ --set hours=24)"
   bowery exec sql --fanout ... --format table --sql "$(bowery hunts --sql persist-cron)"
   ```

---

## Playbook 5 — Fleet-Wide YARA Sweep & Immediate Compromised-Node Ejection

**Scenario**: Triage on `api-1` uncovered an unlinked dropper binary (`sha256 = 9f86d081...`) staging payloads under `/var/tmp`. You want to sweep every host in the mesh by hash and YARA signature, then permanently isolate `api-1` before rebuilding it.

1. **Sweep the Fleet Baseline for the Dropper Hash**:
   ```bash
   bowery exec sql --fanout ... --format table \
     --sql "$(bowery hunts --sql ioc-hash --set sha=9f86d081884c)"
   ```
2. **Distribute & Execute a Signed YARA Rule Multi-Hop Across the Mesh**:
   ```bash
   bowery exec yara \
     --operator-key ~/.bowery/operator.key \
     --agent-addr 100.64.0.10:9902 --agent-fp <WEB1_FP> --agent-pubkey-b64 <WEB1_PK> \
     --rules ./dropper.yar \
     --target /tmp --target /var/tmp --target /dev/shm \
     --fanout --ttl 4
   ```
3. **Permanently Revoke `api-1` Across All Mesh Peers (and Any DMZ Dropbox)**:
   ```bash
   bowery trust revoke \
     --operator-key ~/.bowery/operator.key \
     --agent-fp <API1_64_HEX_FP> \
     --cluster-id prod-tailnet \
     --reason "incident-2026-12-18 webshell compromise" \
     --agent-addr 100.64.0.10:9902 \
     --relay-fp <WEB1_FP> --relay-pubkey-b64 <WEB1_PK> \
     --fanout --ttl 4
   ```
   Verify every surviving node recorded the revocation:
   ```bash
   bowery exec sql --fanout ... --format table \
     --sql "SELECT _agent_name, fingerprint_hex, reason FROM bowery_revocations"
   ```

---

## Playbook 6 — Safely Validating & Arming Autonomous Active Response

**Scenario**: After two weeks of clean baseline maturity, you want to arm `process-kill` on production servers without risking accidental disruption.

1. **Stage 1 — Soak in `"dry-run"` Mode**:
   Create `/etc/bowery/response-policy.toml`:
   ```toml
   allowed_actions = ["kill_process"]
   block_exec_deny_list = ["my-prod-daemon"]
   ```
   Configure `/etc/bowery/agent.toml`:
   ```toml
   [response]
   mode           = "dry-run"
   engine         = "process-kill"
   policy_path    = "/etc/bowery/response-policy.toml"
   audit_log_path = "/var/log/bowery/audit.jsonl"
   ```
2. **Stage 2 — Audit Every `would_execute` Decision Across the Fleet**:
   After 7 days of real traffic, query every action the engine *would* have taken:
   ```bash
   bowery exec sql --fanout ... --format table \
     --sql "SELECT _agent_name, seq, datetime(ts_unix_ms/1000,'unixepoch') AS utc, episode_id, action_id, outcome_kind
            FROM bowery_audit WHERE outcome_kind = 'would_execute' ORDER BY ts_unix_ms DESC"
   ```
   Verify cryptographic hash-chain integrity on disk:
   ```bash
   bowery audit verify /var/log/bowery/audit.jsonl --pubkey-b64 <HOST_PUBKEY_B64>
   ```
3. **Stage 3 — Flip `mode = "enforce"`**:
   Once `would_execute` shows zero false triggers, change `mode = "dry-run"` to `mode = "enforce"` and restart `bowery-agent`. *(If an emergency ever arises mid-incident, set `disabled = true` in `response-policy.toml` or `mode = "off"` to disarm immediately.)*
