# Competitive Engineering Audit: `paqet-ir` vs `SamNet-dev/paqctl`

- **Audit date:** 2026-12-26
- **Baseline inspected:**
  - `paqet-ir` — current workspace (`go` / `linux` / `systemd`)
  - `SamNet-dev/paqctl` — shallow clone of commit `87d53fa15fab2b73bc7248b57716b5d3eb646242` (`v1.1.0`, 2026-07-16): `paqctl.sh` (8,750 lines), `gfk/` (6 Python files, 1,314 lines), `windows/` (PowerShell/batch wrappers, 1,951 lines), `README.md` (2,288 lines)
- **Scope:** Code-level comparison for an **Iran ↔ Kharej `3x-ui` (Xray) + `Caddy` server-to-server loopback backbone**. Zero remote VPS connections; zero real IPs/domains included.

---

## 1. What `paqctl` Actually Runs on the Wire

### 1.1 `paqet` backend — Stock Upstream Binaries (Zero Engine Changes)
`paqctl` contains **no Go source code** and does **not** modify `hanselime/paqet`'s wire engine:
- `paqctl.sh:40,406-512` (`download_paqet`) and `paqctl.sh:4838-4920` (`_download_and_install_binary`) download prebuilt release tarballs directly from `https://github.com/hanselime/paqet/releases/download/<tag>/paqet-linux-<arch>-<tag>.tar.gz` (pinned fallback `v1.0.0-alpha.20` at `paqctl.sh:36`).
- **Download integrity gap:** Neither install nor update verifies a SHA-256 checksum or signature — both only check that the tarball is `>= 1000` bytes (`paqctl.sh:444-450`, `paqctl.sh:4860-4867`).
- By contrast, `paqet-ir` is a redesigned Go wire engine (built with `scripts/install.sh:221-299`, which requires and verifies `paqet-ir-linux-<arch>.sha256` before installing).

### 1.2 Second Backend: GFW-Knocker (`gfk/`) — Architecture & Relevance
`gfk/` is a Python `asyncio` + `scapy` + `aioquic` wrapper split into two subprocesses (`gfk/client/mainclient.py:10`, `gfk/server/mainserver.py:8`):
1. **Transport (`vio_client.py` / `vio_server.py`):** Captures UDP from local `aioquic`, injects raw IPv4 TCP packets via `conf.L3socket()` (`vio_client.py:88`, `vio_server.py:100`) with **no TCP handshake**, static `tcp_options = [('MSS', 1280), ('WScale', 8), ('SAckOK', '')]` (`vio_client.py:29-33`, `vio_server.py:31-35`), static `AP` flags (`vio_client.py:17`, `vio_server.py:21`), and `random.randint(1024, 1048576)` for **both `seq` and `ack` on every packet** (`vio_client.py:93-94`, `vio_server.py:107-108`).
2. **Tunnel (`quic_client.py` / `quic_server.py`):** Runs `aioquic` over the loopback UDP relay using a self-signed RSA-2048 certificate (`/CN=gfk`, `paqctl.sh:1862-1863`) with certificate verification **disabled** (`quic_verify_cert = False`, `paqctl.sh:1972,2997`). Stream auth uses a plaintext prefix `quic_auth_code + "connect,tcp,<port>,!###!"` (`quic_client.py:162`, `quic_server.py:242-250`).

**Relevance to Iran ↔ Kharej `3x-ui` server-to-server backbone: Poor / Anti-Pattern.**
- **Single-client global state bug:** `vio_server.py:25-26,84,124` stores only one global `client_ip` / `client_port` overwritten by any sniffed packet matching `dst port` + `A` & `P` flags (`vio_server.py:47-56`). Any scanner or second relay hijacks the return path.
- **Python GIL + Scapy throughput ceiling:** Per-packet `scapy` packet copying and `AsyncSniffer` callback queuing in Python cannot compete with compiled Go + `gopacket`/`libpcap` zero-copy reads.
- **No target allowlist & exposed binds:** `quic_server.py:115,184,242-260` dials any TCP/UDP port on `127.0.0.1` (including `3x-ui` panel/SSH) with no allowlist, and `quic_server.py:290` binds UDP `0.0.0.0:25000` publicly alongside `vio_client.py:120` and `quic_client.py:278,298` binding `0.0.0.0`.
- **IPv4-only & non-handshake DPI signature:** `vio_client.py` / `vio_server.py` hardcode Scapy `IP()` (no IPv6) and emit stateless `PSH+ACK` bursts with random `seq`/`ack` and zero `SYN` handshake.
- **Config mutation hazard:** `_add_xray_gfk_socks` (`paqctl.sh:1651-1676`) directly rewrites `/usr/local/etc/xray/config.json` to inject a `noauth` SOCKS5 inbound (`udp: true`).

---

## 2. Executive Scorecard (7 Engineering Dimensions)

| # | Dimension | `paqet-ir` | `SamNet-dev/paqctl` (`v1.1.0`) | Winner |
|---|---|---|---|---|
| 1 | **Wire Stealth & DPI/GFW Resistance** | **9.5 / 10** | **3.0 / 10** | **`paqet-ir`** |
| 2 | **Active Probing Defense** | **9.5 / 10** | **1.5 / 10** | **`paqet-ir`** |
| 3 | **Transport Stability, GRO & WAN BDP** | **9.0 / 10** | **4.5 / 10** | **`paqet-ir`** |
| 4 | **IPv6, Split-NIC & Modern Kernel Support** | **9.5 / 10** | **2.0 / 10** | **`paqet-ir`** |
| 5 | **Firewall Isolation & Kernel RST Safety** | **9.5 / 10** | **3.5 / 10** | **`paqet-ir`** |
| 6 | **Security & Attack Surface** | **9.0 / 10** | **2.5 / 10** | **`paqet-ir`** |
| 7 | **Operations, UX & Automation** | **7.5 / 10** | **7.5 / 10** | **Tie (different strengths)** |

---

## 3. Dimension-by-Dimension Code Comparison

### 3.1 Wire Stealth & DPI/GFW Resistance
- **`paqet-ir`:**
  - Full Linux-matching Shadow TCP state machine (`internal/stealth/tcpstate/tcb.go:15-160,304-608`): real `SYN → SYN-ACK → ACK → ESTABLISHED → FIN+ACK`, exact Ubuntu option ordering (`MSS, SACKPerm, TS, NOP, WScale=7` on `SYN`/`SYN-ACK`; `NOP, NOP, TS` on data/ACK), `TTL=64`/`HopLimit=64`, `DF=1`, `DSCP=0`/`ECN=0` (`internal/stealth/wire/codec.go:23-25,109,133`), deterministic non-zero 20-bit IPv6 `FlowLabel` (`internal/stealth/tcpstate/flow.go:120`, `codec.go:127-134`), delayed pure `ACK`s (`DelayedAckSegments=2`, `DelayedAckTimeout=40ms`, `tcb.go:42-43,719-813`).
  - Real TLS 1.3 handshake via `uTLS` with masked anti-replay HMAC `SessionID` (`internal/stealth/tls13/auth.go:64-140`), TLS 1.3 AppData framing (`0x17 0x03 0x03`, `internal/stealth/record/record.go:16-26`), randomized initial packet padding & cover records (`record.go:34,50-52`, `internal/stealth/wire/packet_conn.go:38-40,126-128,258-260`).
  - Zero-idle-chatter sleep mode (`internal/pool/idle.go:15,28-31,99,106`, `internal/pool/session.go:195-200`) emits zero wire packets and disables `smux` keepalives when idle.
- **`paqctl`:**
  - `paqet` backend runs unmodified stock `hanselime/paqet`, configuring only static `local_flag`/`remote_flag` lists (default `["PA"]`, `paqctl.sh:983-984,1013-1014,1058-1059`). No TLS handshake, no Shadow TCP state machine, no `DSCP=0` / `FlowLabel` control, no zero-idle-chatter.
  - `gfk` backend emits raw stateless TCP `AP` packets with random `seq`/`ack` (`vio_client.py:93-94`, `vio_server.py:107-108`) and fixed `MSS=1280, WScale=8, SAckOK` options without timestamps — trivial for modern DPI stateful/heuristic engines to classify.

### 3.2 Active Probing Defense
- **`paqet-ir`:**
  - `ServerAccept` (`internal/stealth/tls13/server.go:145-215`) peeks the incoming `ClientHello` before terminating TLS, verifies the HMAC-masked `SessionID` in constant time (`auth.go:128`) **before** touching the replay cache (preventing cache pollution by scanners), and checks `|now - ts| <= replay_window` (`auth.go:132-140`).
  - Unauthenticated scanners, replays, expired tokens, or non-TLS probes are transparently replayed verbatim via `peekConn` to `stealth.fallback_addr` (e.g., local Caddy HTTPS decoy), or served a benign TLS `HTTP/1.1 404 Not Found` (`server.go:211-260`).
- **`paqctl`:**
  - Stock `paqet` exposes raw KCP frames with no decoy or fallback listener.
  - `gfk` drops/ignores invalid `quic_auth_code` streams after logging `"Invalid Req header"` (`quic_server.py:265-266`) while exposing a self-signed `/CN=gfk` QUIC listener on `0.0.0.0:25000` (`quic_server.py:290`). Worse, sending any packet with `AP` flags to `vio_tcp_server_port` hijacks `vio_server.py`'s global `client_ip`/`client_port` (`vio_server.py:47-56`).

### 3.3 Transport Stability, GRO & WAN BDP
- **`paqet-ir`:**
  - GRO-safe, zero-HoL record framing (`internal/stealth/record/record.go:14-120`): each record is aligned 1-per-TCP-segment (`MaxPayloadSize() = effectiveMSS - TotalOverhead`), encrypted with sequence-bound nonces (`extSeq`), so GRO coalescing and packet loss never stall `kcp-go`.
  - Runs `kcp-go` with `BlockCrypt = nil` (zero double encryption — TLS 1.3 exported `ChaCha20-Poly1305` handles AEAD), `SetStreamMode(true)`, `SetWriteDelay(false)`, `SetDSCP(0)`, and synced MTU (`internal/pool/session.go:85-98,152-157,323`).
  - Five WAN-calibrated KCP profiles (`internal/irconfig/config.go:404-492`) all use `NC=1` to avoid `kcp-go`'s `IKCP_THRESH_INIT=2` collapse, with optional Reed-Solomon FEC (`gaming` 4:1, `rescue` 10:3) and configurable `smux_buf`/`stream_buf` (`session.go:168-193`, up to `8 MiB`/`2 MiB`).
  - Linux window autotuning scaled up to `49152 * 128 = 6 MiB` (`tcb.go:22,446`).
  - True TCP half-close propagation (`CloseWrite()`) with bounded `HalfCloseTimeout` (`internal/bridge/tcp.go:21-29,88-140`, `internal/pool/session.go:526,700,872-874`).
- **`paqctl`:**
  - Stock `paqet` uses PBKDF2-derived KCP block encryption and has no GRO-safe TLS record deframer.
  - Three of four profiles (`standard`, `highloss`, `cdntunnel`) set `KCP_NODELAY=0` and `KCP_NOCONGESTION=0` (`paqctl.sh:801-811,3474-3486`), exposing WAN links to `IKCP_THRESH_INIT=2` throughput collapse under mild packet loss; zero FEC profiles are exposed.
  - "Turbo Mode" (`paqctl.sh:3208-3273`) sets `net.ipv4.tcp_congestion_control = bbr` and 32 MB buffers system-wide — **BBR has zero effect on raw-packet `libpcap`/KCP tunnels**, though `rmem_max`/`wmem_max` and `LimitNOFILE` help surrounding kernel TCP/UDP workloads.
  - `gfk` uses `aioquic` over UDP with `quic_max_data = 1 GiB`, `quic_max_stream_data = 1 GiB` (`paqctl.sh:1973-1974`) and Python `asyncio` `reader.read(4096)` loops (`quic_client.py:144`, `quic_server.py:98`), plus `await asyncio.sleep(0.1)` per new UDP stream (`quic_client.py:186`).

### 3.4 IPv6, Split-NIC & Modern Kernel Support
- **`paqet-ir`:**
  - `internal/netdisc/netdisc.go:35-53,194-227,434-514` resolves IPv4 and IPv6 default routes independently via `netlink`, supports split-NIC setups, link-local `fe80::` NDP next-hops, Linux 7.0 `nhid` routes (with `RouteGet` FIB fallback), and active neighbor probing with bounded retries.
  - Dual-stack IPv6↔IPv4 failover with hysteresis (`internal/pool/failover.go:81-376`), plus `doctor` checks comparing configured `mtu_ipv6` against RA-advertised jumbo MTUs (`internal/doctor/doctor.go:558-599`).
- **`paqctl`:**
  - `detect_network` (`paqctl.sh:518-584`) parses `ip route show default | head -1` and `ip -4 addr` only — **single NIC, IPv4-only**, `ping -c 1 -W 2` ARP priming, static `router_mac` written once into `config.yaml` (`paqctl.sh:1011,1056`).
  - Zero IPv6 route/NDP/FlowLabel support, zero `nhid` handling, zero dual-stack failover. `detect_optimal_mtu` (`paqctl.sh:3400-3448`) probes IPv4 only (`ping -M do -s $((mtu-28))`).

### 3.5 Firewall Isolation & Kernel RST Safety
- **`paqet-ir`:**
  - Atomic per-instance `nftables` table `table inet paqet_ir_<slug>` piped via `nft -f -` (`internal/firewall/firewall.go:94-96,259-315`) — never executes `flush ruleset`, never pins `iifname`/`oifname` (split-NIC safe), and scopes `notrack` + `tcp flags & (rst) == rst drop` strictly to configured peer IP/CIDR + `tunnel_port`.
  - Clean `iptables`/`ip6tables` fallback using dedicated per-instance chains `PAQET_IR_<SLUG>_*` (`firewall.go:100-150,320-360`).
  - Continuous outbound `pcap.DirectionOut` RST-Leak Canary (`internal/stealth/canary/canary_linux.go:27-120`) fails closed (`/healthz` → `503`) if the kernel ever leaks a `RST`.
  - Managed cleanly via `systemd` `ExecStartPre`/`ExecStopPost` (`deploy/systemd/paqet-ir@.service:11,13`).
- **`paqctl`:**
  - Inserts global, **unscoped** `iptables`/`ip6tables`/`firewalld` rules matching `--dport`/`--sport "$port"` for **every IP on the internet** (`paqctl.sh:1229-1308,4029-4122`).
  - For `paqet` client role, `_apply_firewall` exits immediately without applying client RST protection (`paqctl.sh:4081`).
  - `persist_iptables_rules` (`paqctl.sh:1375-1377`) runs `nft list ruleset > /etc/nftables.conf`, blindly overwriting `/etc/nftables.conf` with transient Docker/`3x-ui`/`Caddy` rules.
  - No live RST-leak canary — `health_check` only greps/queries static iptables rule presence (`paqctl.sh:4503-4517`).

### 3.6 Security & Attack Surface
- **`paqet-ir`:**
  - Fail-closed Kharej target allowlist `Config.IsTargetAllowed` (`internal/irconfig/config.go:918-950`, enforced in `internal/pool/server.go:395,457`): rejects hostnames, wildcards, and public IPs; strictly restricts dialing to `allowed_targets` (or loopback-only).
  - Strict loopback enforcement for `status.listen` (`internal/irconfig/config.go:981-996`).
  - 32-byte PSK + TLS 1.3 ephemeral ECDHE (`ExportKeyingMaterial`) providing forward secrecy; `SessionTicketsDisabled: true` (`internal/stealth/tls13/server.go:189`).
  - Hot-reloading `CertReloader` (`internal/stealth/tls13/server.go:28-117`, wired in `internal/pool/server.go:133`). *(Minor doc drift noted: `README.md:458` still advises restarting on Caddy cert renewal even though `CertReloader` already reloads automatically every 1s.)*
  - Hardened `systemd` unit (`deploy/systemd/paqet-ir@.service:24-36`): `CapabilityBoundingSet`/`AmbientCapabilities` limited to `CAP_NET_RAW CAP_NET_ADMIN`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`, `ProtectControlGroups=true`, `LockPersonality=true`, `RestrictRealtime=true`, `RestrictNamespaces=true`.
  - Release install verifies SHA-256 checksum (`scripts/install.sh:294-299`).
- **`paqctl`:**
  - `paqet` defaults to SOCKS5 open-relay capability (though bound to `127.0.0.1:${SOCKS_PORT}` at `paqctl.sh:1041`); `forward` mode binds `0.0.0.0:${FORWARD_PORT}` (`paqctl.sh:1037`).
  - `gfk` has no target allowlist (`quic_server.py:115,184,242-260`), disables TLS cert verification (`quic_verify_cert = False`, `paqctl.sh:1972`), uses non-constant-time plaintext prefix matching (`quic_server.py:242`), and binds `0.0.0.0` on client and server (`quic_client.py:278,298`, `quic_server.py:290`, `vio_client.py:120`).
  - `paqctl.service` (`paqctl.sh:2207-2231`) runs as unrestricted `root` with **zero** `systemd` sandboxing directives (`CapabilityBoundingSet`, `ProtectSystem`, `NoNewPrivileges`, etc. all absent).
  - Recommended install is `curl -sL ... | sudo bash` (`paqctl.sh:19`), and binary downloads lack SHA-256 verification.
  - Telegram `/config` command sends encryption keys/auth codes back in plaintext Telegram messages (`paqctl.sh:6495-6511`).
  - Minor hygiene bug: `paqctl.sh` duplicates large helper functions (`_load_settings`, `save_settings`, `generate_paqet_yaml`, `generate_gfk_config`, `download_paqet`) inside an embedded heredoc management script (`paqctl.sh:2376+`), creating drift risk across its 8,750 lines.

### 3.7 Operations, UX & Automation
- **`paqet-ir`:**
  - Zero-hardcode wizard (`internal/wizard/wizard.go`, `internal/wizard/prober.go:319-405`) auto-discovers split-NICs, Caddy ACME PEM certs, and occupied TCP/UDP ports.
  - Versioned, **SHA-256-verified** `paqet-ir://` pairing token (`internal/pairing/pairing.go:22-126`).
  - Multi-instance template `paqet-ir@<slug>.service` (`deploy/systemd/paqet-ir@.service`) + scriptable CLI (`list`, `status --json/--watch`, `profile`, `family`, `token`, `logs`, `remove`, `doctor --live`).
  - Comprehensive `doctor` diagnostics (capabilities, `libpcap`, `nhid`/routes, RA jumbo MTU, GRO/GSO/TSO offloads, cert expiry/SNI, decoy reachability, live TLS probe).
  - **What `paqet-ir` lacks:** active PMTUD probing (relies on interface/route MTU + fixed defaults), `min(local, server)` MTU clamping on pairing-token import (`internal/wizard/wizard.go:386-387` assigns `tok.MTUIPv4`/`tok.MTUIPv6` verbatim), built-in outbound alerting/Telegram notifier, `rotate-key` subcommand, and binary backup/rollback.
- **`paqctl`:**
  - Single-instance `/opt/paqctl` design (`paqctl.service`), **no** multi-instance isolation.
  - Broad OS/init support: OpenRC/SysVinit (`paqctl.sh:2238-2335`), `firewalld`, and Windows client scripts (`windows/paqet-client.ps1`).
  - Has **genuinely handy UX helpers**: `detect_optimal_mtu` (`paqctl.sh:3400-3448`), `Min-MTU Safeguard` on import (`paqctl.sh:6038-6044`), self-healing watchdog timer (`paqctl.sh:3290-3398`), Telegram alerting + bot (`paqctl.sh:6092-6616`), `backup_config`/`restore_config` (`paqctl.sh:5626-5699`), binary `rollback_paqet` (`paqctl.sh:4948-5025`), `rotate_key` (`paqctl.sh:5873-5913`), `run_speedtest` (`paqctl.sh:5734-5757`).
  - Note: `paqctl`'s `paqet://` export string (`paqctl.sh:5970-5973`) has **no checksum** and relies on `pipe`-delimited positional base64 parsing (`paqctl.sh:6001-6028`).

---

## 4. Honest Gap Analysis (Zero Bias)

### Where `paqet-ir` Is Objectively Stronger
1. **True wire-level anti-DPI engine** (Shadow TCP state machine, Linux option order, `DSCP=0`, IPv6 `FlowLabel`, real `uTLS` TLS 1.3 handshake, masked anti-replay `SessionID`, initial padding/cover packets, zero-idle-chatter) vs stock `paqet` / stateless `gfk`.
2. **Active probing immunity** via constant-time pre-TLS auth + transparent Caddy decoy relay vs exposed KCP / self-signed QUIC + hijackable `vio_server.py`.
3. **Transport correctness & throughput** (GRO-safe 1-record-per-segment AEAD framing, zero double-encryption, `NC=1` WAN profiles + FEC, 6 MiB autotuned window, TCP half-close) vs `NC=0` collapse, no FEC, and Python `scapy` overhead.
4. **IPv6, split-NIC & kernel 7.0 support** (`netlink`, `fe80::`, `nhid` fallback, dual-stack failover hysteresis, jumbo RA MTU guard) vs IPv4-only single-NIC parsing.
5. **Firewall & RST safety** (atomic peer+port scoped `nftables` tables + continuous outbound RST-leak canary failing closed) vs global unscoped `iptables` and destructive `nft list ruleset > /etc/nftables.conf`.
6. **Hardened security posture** (fail-closed loopback target allowlist, TLS 1.3 forward secrecy, `CertReloader`, strict `systemd` sandboxing, SHA-256 release verification, zero public control surface).
7. **Clean multi-instance lifecycle** (`paqet-ir@<slug>`, checksummed pairing token, `doctor --live`, JSON `/status`).

### Where `paqctl` Has Genuinely Useful Features/Ideas `paqet-ir` Lacks
1. **`Min-MTU Safeguard` on import** (`paqctl.sh:6038-6044`): prevents a server token's MTU from exceeding the local node's link MTU (currently `internal/wizard/wizard.go:386-387` takes `tok.MTUIPv4`/`tok.MTUIPv6` directly).
2. **Active path MTU probing** (`paqctl.sh:3400-3448`): nice diagnostic idea (if extended to both IPv4 & IPv6 with exact L3+L4+AEAD headroom instead of `paqctl`'s hardcoded IPv4 `-150`).
3. **Outbound Telegram alerting for downtime / RST leaks** (`paqctl.sh:3290-3398,6092-6440`): useful for unattended Iran ↔ Kharej relays (must be **alert-only**, never dumping PSKs via `/config`).
4. **One-command PSK rotation (`rotate-key`)** (`paqctl.sh:5873-5913`): streamlines periodic key hygiene across paired instances (ideally emitting a new `paqet-ir://` token cleanly).
5. **Binary backup & rollback** (`paqctl.sh:4948-5025`) and **config backup/restore** (`paqctl.sh:5626-5699`).
6. **Minor `paqet-ir` doc drift discovered:** `README.md:458` still tells operators to restart Kharej instances on Caddy cert renewal, even though `internal/pool/server.go:133` already enables `tls13.NewCertReloader(..., time.Second)`.

---

## 5. Prioritized Backlog Verdict

| Item | Verdict | Rationale / Implementation Scope |
|---|---|---|
| **`Min-MTU Safeguard` on pairing import** | **Must-Port** | ~15 lines in `internal/wizard/wizard.go`: clamp imported `tok.MTUIPv4`/`tok.MTUIPv6` against local discovered link MTU minus header headroom. Zero complexity tax, prevents silent PMTU blackholes. |
| **Fix `README.md:458` cert-renewal note** | **Must-Port** | 1-line doc accuracy fix: document that `CertReloader` hot-reloads renewed Caddy certs automatically (restart only needed if path/permissions change). |
| **Optional outbound health/RST webhook or Telegram notifier** | **Nice-to-Have for v1.1** | Tiny standalone `paqet-ir watch` subcommand (or systemd timer) polling loopback `/healthz` and pushing state-change alerts (down, recovered, `rst_leaks > 0`, failover switch) to Telegram/webhook. **No** inbound bot commands that expose secrets or control services. |
| **Dual-stack active PMTUD probe in `doctor --live`** | **Nice-to-Have for v1.1** | Add DF/non-fragmented IPv4 & IPv6 path MTU probing to `internal/doctor/liveprobe.go` using exact wire overhead (`TotalOverhead + L3/L4`). |
| **`paqet-ir rotate-key <slug>` & simple binary `.bak` rollback** | **Nice-to-Have for v1.1** | Atomically regenerate `stealth.psk`, write `0600`, print updated `paqet-ir://` token; save previous binary in `/usr/local/bin/paqet-ir.prev` inside `scripts/install.sh` for 1-step rollback. |
| **GFW-Knocker (`gfk`) Python/Scapy/QUIC backend** | **Skip — Bloat / Anti-Pattern** | Inferior DPI stealth (random `seq`/`ack`, no handshake), single-client global state bug, no target allowlist, `quic_verify_cert=False`, IPv4-only, Python GIL bottleneck. |
| **Global "Turbo Mode" `sysctl` (`bbr` + 32 MB)** | **Skip — Bloat / Anti-Pattern** | TCP BBR does not govern raw-packet KCP; mutating host-wide `sysctl` risks unintended side effects on `3x-ui`/Caddy/Docker. Document optional host TCP tuning separately if desired. |
| **Inbound Telegram control bot (`/stop`, `/restart`, `/config`)** | **Skip — Bloat / Anti-Pattern** | Expands attack surface and leaks PSKs/config in plaintext chat logs (`paqctl.sh:6495-6511`). |
| **Auto-editing `/usr/local/etc/xray/config.json` & SOCKS5 server mode** | **Skip — Bloat / Anti-Pattern** | Violates clean separation from `3x-ui` and introduces unauthenticated local SOCKS5/open-proxy risk; `paqet-ir`'s explicit loopback bridge model is strictly safer. |
| **Windows client scripts, OpenRC/SysVinit, IP ban manager, bundled speedtest** | **Skip — Bloat / Anti-Pattern** | Out of scope for Linux/`systemd` Ubuntu 24.04/26.04 server-to-server backbones; adds maintenance drag with zero backbone ROI. |
