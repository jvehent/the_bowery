# Chapter 3: Gossip Mesh, QUIC Transport & Enrollment

How do fifty servers find each other across a cloud VPC or a Tailscale network without a central registry—and once they find each other, how do you stop a rogue laptop on the same subnet from joining the conversation?

Early peer-to-peer designs usually fall into one of two traps. Either they share a single cluster-wide secret password in `/etc/agent.conf` (meaning the day one host is compromised, the attacker owns the cluster password for every host), or they rely on multicast discovery that doesn't work across AWS VPCs and overlay networks.

The Bowery avoids both traps by splitting the network into **two separate channels**—an unauthenticated discovery rumor mill and a strictly pinned QUIC mTLS transport—and by treating **admission** as a bearer ticket signed offline by your operator key.

---

## 1. Two Channels: Why Discovery and Trust Are Separated

Every standard mesh agent binds two UDP sockets:

```text
  Peer A (web-1)                                                    Peer B (web-2)
┌────────────────────────┐                                        ┌────────────────────────┐
│ UDP 9901: Gossip       │ ◄─── Unauthenticated chitchat ───────► │ UDP 9901: Gossip       │
│ ("Who exists & where?")│      (addresses, role vectors, grants) │                        │
│                        │                                        │                        │
│ UDP 9902: Whisper      │ ◄═══ Pinned QUIC TLS 1.3 + Ed25519 ══► │ UDP 9902: Whisper      │
│ ("Every real message") │      (Q&A, SQL fan-out, alerts, YARA)  │                        │
└────────────────────────┘                                        └────────────────────────┘
```

### Channel 1: Gossip (`UDP/9901`, `chitchat`)

Over port `9901`, agents run [chitchat](https://github.com/quickwit-oss/chitchat)—a Scuttlebutt/SWIM gossip protocol that exchanges tiny key-value deltas every `500ms`. You give a new node one or two `seeds` (any existing peer's `host:9901`), and within seconds it learns about the rest of the cluster.

Here is the crucial security rule: **nothing in The Bowery trusts gossip**. Gossip is plain UDP. Anyone who can send packets to port `9901` can announce a hostname or an IP address—and that buys them zero authority. Every gossiped field is treated strictly as an untrusted hint until verified cryptographically:
- Before `bowery-mesh` even surfaces a discovered node internally, it hashes the node's advertised `verifying_key` with SHA-256 and drops the record unless it matches the 64-hex node ID.
- Self-authenticating items published into gossip—like an agent's `membership_grant` (signed by an operator) or `log_report` (signed by the peer's own Ed25519 key to prove its `events.db` hasn't rolled back)—carry their own Ed25519 signatures.
- No actual question, answer, alert, or SQL query ever travels over port `9901`.

### Channel 2: Whisper (`UDP/9902`, QUIC mTLS)

Every real message travels over port `9902` using QUIC (`quinn` + `rustls` TLS 1.3). At startup, each agent generates a self-signed X.509 certificate wrapping its Ed25519 `Identity`. When `web-1` dials `web-2`, **both** sides run `PinnedCertVerifier` during the TLS 1.3 handshake:
1. Extract the peer's raw 32-byte Ed25519 public key from the certificate's SubjectPublicKeyInfo (SPKI).
2. Hash it to a 64-hex `Fingerprint`.
3. Check whether that fingerprint is either a **pinned mesh neighbor** (`KnownNeighbors`) or a **configured human operator** (`[operators] pubkeys_b64`).

If the key isn't pinned, the TLS handshake aborts before a single application byte is read.

> **Tip — Always Bind the Wildcard, Advertise the Overlay IP:**
> On Tailscale (`100.64.0.0/10`) or WireGuard, the virtual network interface often comes up a second or two *after* systemd reaches `network-online.target`. If you set `listen_addr = "100.64.0.12:9901"`, `bowery-agent` can fail at boot with `EADDRNOTAVAIL`. Instead, bind `0.0.0.0` so startup always succeeds, and set `advertise_addr` so peers know which routable IP to dial:
>
> ```toml
> [mesh]
> listen_addr    = "0.0.0.0:9901"
> advertise_addr = "100.64.0.12:9901"
> cluster_id     = "prod-eu"
> seeds          = ["100.64.0.10:9901", "100.64.0.11:9901"]
>
> [whisper]
> bind_addr      = "0.0.0.0:9902"
> advertise_addr = "100.64.0.12:9902"
> ```

---

## 2. Inside the QUIC Connection Pool: Uni vs. Bidi Streams

Opening a brand-new TLS handshake every time an agent wants to send a 30-second heartbeat or ask a neighbor about a binary wastes latency and file descriptors. Instead, `PeerConnections` (`crates/bowery-whisper/src/pool.rs`) maintains **one persistent, pooled QUIC connection per peer fingerprint**, evicting closed sockets automatically when peers reboot.

Even better, Bowery attaches its inbound request handler to **outbound-initiated connections** too. If Node A sits behind a stateful firewall and dials Node B, Node B can send Whisper questions right back down that existing QUIC connection without opening a new UDP socket.

To keep concurrent requests from stepping on each other on a shared pooled connection, Bowery splits traffic cleanly across QUIC's two native stream types:
- **Unidirectional streams (`open_uni` / `accept_uni`)** carry one-way `Heartbeat` sweeps, operator `Subscribe` alert drains, and multi-chunk `OperatorCommand`s (SQL queries, YARA pushes, revocations, silences).
- **Bidirectional streams (`open_bi` / `accept_bi`)** carry fast request/response rounds—**Whisper Q&A** (`Question` ↔ `Answer`) and **Cross-Host Corroboration** (`CorroborationQuery` ↔ `CorroborationAnswer`)—where the responder writes its answer directly onto the return half of the caller's stream.

---

## 3. Finding Your Own Kind: Achlioptas Role Vectors

Suppose you run a 40-node cluster: ten Nginx frontends, twenty Go application servers, five PostgreSQL databases, and five CI build runners. When a PostgreSQL primary runs an unfamiliar binary, asking a CI build runner *"have you seen this?"* is noisy—build boxes execute thousands of transient tools every day that have no business running on a database.

Nobody wants to maintain manual `role = "database"` tags in configuration management, because tags drift the week someone repurposes a server. Instead, every Bowery agent **learns its own software shape automatically**:

1. Every `60s` (`[role] publish_interval`), the agent summarizes its binary baseline across eight directory buckets (`/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/opt`, `/home`, `/tmp`, `/var`, and `other`), weighted by execution volume.
2. Using **Achlioptas sparse random projection**—a classic dimensionality-projection technique using a deterministic `32 × 8` matrix of `{-√3, 0, +√3}` seeded identically across every Bowery binary—it projects that profile into a compact 32-float **`RoleVector`** (136 bytes base64) and publishes it in gossip (`role_vec`).
3. When an agent needs neighborhood opinions, it ranks its pinned peers by **cosine similarity** (`dot(my_vec, peer_vec)`) and whispers to the top `fanout` (default `5`) closest matches. PostgreSQL nodes naturally gravitate toward other PostgreSQL nodes without a single line of configuration.

---

## 4. Enrollment: Moving From `tofu` to Signed `grant` Tickets

How does a discovered gossip peer earn a permanent spot in `/var/lib/bowery/known_neighbors.json`? Controlled by `[known_neighbors] enrollment`, Bowery gives you two modes—one for quick lab bring-up, and one for real production security.

### Mode 1: `tofu` (Trust-On-First-Use)

Out of the box, `enrollment` defaults to `"tofu"` with `bootstrap_window = "2h"`. For two hours after an agent pins its very first neighbor (persisted to disk so restarting the service does *not* reopen the window!), it auto-pins up to `1,024` peers seen gossiping in the same `cluster_id`.

`tofu` is convenient when standing up three VMs on a private network—and dangerous if left on in shared networks, because during those first two hours, *"can reach UDP port 9901"* is your entire admission control.

### Mode 2: `grant` (Offline Operator-Signed Bearer Tickets)

In production, you want cryptographic proof that *you* authorized a machine to join the fleet. You mint a **`MembershipGrant`** on your workstation using `bowery trust grant`—a purely offline signing command that needs zero network access:

```bash
# 1. Read the new server's fingerprint:
$ ssh root@db-2 'bowery key fingerprint /var/lib/bowery/identity.key'
4290a9c29f8e36c7a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718

# 2. Sign a 1-year MeshPeer ticket on your laptop:
$ bowery trust grant \
    --operator-key ~/.bowery/operator.key \
    --agent-fp 4290a9c29f8e36c7a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718 \
    --cluster-id prod-eu \
    --role mesh \
    --valid-for 365d \
    --out /tmp/db-2.grant.b64

# 3. Copy the public ticket onto db-2:
$ scp /tmp/db-2.grant.b64 root@db-2:/var/lib/bowery/grant.b64
```

Point `db-2`'s `/etc/bowery/agent.toml` at that file:

```toml
[known_neighbors]
enrollment = "grant"
grant_path = "/var/lib/bowery/grant.b64"
```

Notice what happens next: **trust distributes itself**. You do *not* have to edit configs or run commands on your existing 49 servers! `db-2` publishes `grant.b64` into gossip; every existing server verifies your operator signature against its `[operators] pubkeys_b64`, confirms the ticket names `db-2`'s exact fingerprint and `cluster_id = "prod-eu"`, and pins `db-2` automatically—even if their 2-hour TOFU bootstrap window closed a year ago.

And what if an attacker sniffs `grant.b64` off unauthenticated UDP gossip? It buys them nothing: the grant is cryptographically bound to `db-2`'s Ed25519 public key (`IdentityMismatch` for any other key). Equally important, grants signed with `--role edge` (for untrusted DMZ diode hosts) use a distinct `v2` signature domain and are **unconditionally rejected by internal mesh peers** under both `grant` and `tofu` policies (`RoleMismatch`).

> **Warning — Upgrading a Live Fleet From `tofu` to `grant` Without Partitioning It:**
> Never flip `enrollment = "grant"` first and hand out `grant.b64` files second—any node without a grant will immediately be ignored by upgraded peers! Always distribute `grant_path` to every node first while leaving `enrollment = "tofu"`, then run one fleet-wide check:
>
> ```bash
> $ bowery exec sql --fanout ... --format table \
>     --sql "SELECT _agent_name, substr(fingerprint_hex,1,12) AS peer, pinned, grant_state FROM bowery_mesh_peers"
> ```
>
> ```text
> _agent_name  peer          pinned  grant_state
> -----------  ------------  ------  -----------
> web-1        4290a9c29f8e  1       valid
> web-1        9e511c8a3b3c  1       valid
> db-1         25781c949073  1       valid
> ```
>
> Once every row reads `valid`, flip `enrollment = "grant"` safely across the cluster.

---

## 5. Ejecting a Compromised Host: Live Multi-Hop Revocation

Grants self-distribute because a new server *wants* to show its ticket. **Revocation is the exact opposite**: a compromised server has every incentive to hide the fact that you just evicted it.

When a machine is breached or retired, you burn its identity permanently with `bowery trust revoke`. You can generate the revocation file offline, or dial *any* healthy neighbor (`--agent-addr`) with `--fanout` to flood the eviction across the mesh in real time:

```bash
$ bowery trust revoke \
    --operator-key ~/.bowery/operator.key \
    --agent-fp 9e511c8a3b3c2f00... \
    --cluster-id prod-eu \
    --reason "compromised web-2 during incident-042" \
    --agent-addr 100.64.0.10:9902 \
    --relay-fp 25781c94907396bd... \
    --relay-pubkey-b64 MCowBQYDK2VwAyEA... \
    --fanout --ttl 4
```

Here is what happens across the fleet within milliseconds:
1. **Self-Authenticating Flood**: Each hop verifies *your* operator Ed25519 signature on the `Revocation` directly (a compromised relay can drop a revocation, **never** forge one to DoS healthy servers). Each agent forwards the push to its neighbors only if the revocation was new to it, so cyclic graphs converge instantly instead of echoing forever.
2. **Immediate Eviction & Disk Persistence**: Every peer deletes `9e511c8a3b3c2f00...` from `KnownNeighbors` in memory right away—severing future QUIC handshakes—and appends the signed record to `/var/lib/bowery/revocations.b64` (`0600`). On every reboot, that file's signatures are re-verified against `[operators]`.
3. **Instant DMZ Dropbox Kill (`BRVK`)**: If you push a revocation for an `[edge]` host to `bowery-dropbox`, the broker tears down the victim's active QUIC socket on the spot with application close code `0x4252_564B` (`"BRVK"`), blocks TLS reconnects, and internal `[bridge]` nodes discard any unread batches from that sender still sitting in the dropbox ring.
4. **No "Un-Revoke" by Design**: Revocation is permanent. If you wipe and rebuild `web-2`, it generates a fresh `identity.key` and gets a fresh grant—eliminating any protocol path an attacker could abuse to make the fleet "forget" a burned key.

Always verify convergence rather than assuming it:

```bash
$ bowery exec sql --fanout ... --format table \
    --sql "SELECT _agent_name, substr(fingerprint_hex,1,16) AS revoked_fp, reason FROM bowery_revocations"
```
