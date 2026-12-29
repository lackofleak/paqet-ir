# `paqet-ir` Master Architecture Specification

`paqet-ir` is a Linux-only (`//go:build linux`), production-grade, anti-DPI encrypted loopback bridge (`127.0.0.1` <-> `127.0.0.1`) connecting an Iran relay VPS (`role: "iran"`) to a Kharej exit VPS (`role: "kharej"`), coexisting cleanly with host-networked `3x-ui` (Xray) and `Caddy`.

**Design Principle:** Preserve `kcp-go`, `smux`, and `gopacket`/`libpcap` as the core engine. Do not hardcode ports, IP addresses, domain names, or interface names anywhere in code or defaults.

---

## Architectural Layer Stack

```text
[Iran Xray 127.0.0.1] <---> Local Loopback Forwarders (internal/forward)
                                |
                           smux v2 Streams
                                |
                      kcp-go (ARQ + AEAD/Block + Optional FEC)
                                |
               === Phase 3: Dual-Stack Pool & Idle Controller ===
               (IPv6/IPv4 Failover, 4-Tuple/IPv6 /64 Rotation, Zero-Chatter)
                                |
               === Phase 2: Stealth PacketConn Adapter ===
               - TLS 1.3 Real Handshake (uTLS + HMAC/X25519 SessionID Auth + Decoy Fallback)
               - TLS AppData Framing (0x17 0x03 0x03 <len>) + GRO-Safe Stream Deframer
               - Linux Shadow TCP State Machine (SYN/SYN-ACK/ACK/FIN, Pure ACKs, FlowLabel)
               - Startup RST-Leak Canary
                                |
               === Phase 1: Linux Network Foundation ===
               - internal/irconfig (Schema, Defaults, Profiles, Validation)
               - internal/netdisc  (Zero-MAC ARP/NDP Discovery + Failover Watcher)
               - internal/bpf      (Strict Peer+Port Scoped BPF & Canary Filters)
                                |
                       gopacket / libpcap (NIC)
```

---

## Phase 1 Contract — Foundation (Implemented in Phase 1)

### 1.1 Configuration (`internal/irconfig`)
- **Single source of truth** YAML schema with `Load(path)`, `Save(path)`, `ApplyDefaults()`, and `Validate()`.
- **Zero-hardcode invariant:** No default ports, IPs, SNIs, or NIC names. `network.interface`, `network.local_ipv4`, and `network.local_ipv6` default to `"auto"` (resolved at runtime by `netdisc`).
- **Multi-instance isolation:** `instance` must match `^[a-z0-9][a-z0-9_-]{0,31}$`; used to derive `systemd` unit names (`paqet-ir@<instance>.service`) and `nftables` table names (`table inet paqet_ir_<instance>`).
- **Security invariants:**
  - `stealth.mode`: `"tls13_real"` (default — real Shadow TCP + uTLS 1.3 handshake + Caddy decoy fallback), `"stateless_psk"` (zero-`SYN`, zero-`ClientHello` survival mode via 0-RTT PSK-authenticated `PSH+ACK`), or `"auto"` (Kharej accepts both simultaneously on the same `tunnel_port`; Iran tries `tls13_real` first with bounded 4.5s timeout and falls back to `stateless_psk` on a fresh ephemeral port if `SYN`/`ClientHello` is blocked, retrying `tls13_real` on proactive session rotation).
  - `stealth.psk` must decode to exactly 32 raw bytes (standard/raw base64 or 64-char hex).
  - `role == "kharej"` requires `stealth.cert_file` and `stealth.key_file` when `stealth.mode` is `"tls13_real"` or `"auto"` (optional in `"stateless_psk"` mode; may point directly to existing Caddy PEM files).
  - `status.listen` (when `status.enabled == true`) MUST bind strictly to a loopback IP (`127.0.0.1` or `::1`); `0.0.0.0`, `::`, hostnames, and public IPs are rejected.
  - `transport.ResolveKCPParams()` deterministically expands named Iran profiles (`eco`, `balanced`, `rescue`, `custom`) into concrete `KCPParams`.

### 1.2 Linux Network Auto-Discovery (`internal/netdisc`, `//go:build linux`)
- Uses `github.com/vishvananda/netlink` behind a testable `Provider` interface (no root required for unit tests).
- **Independent IPv4 & IPv6 default routes:** Resolves IPv4 and IPv6 default gateways separately (handling dual-stack VPS hosts with distinct v4/v6 gateways or interfaces).
- **Local address selection:** Selects global unicast, non-deprecated, non-temporary source IPs on the target link (or honors explicit `local_ipv4`/`local_ipv6`).
- **Gateway MAC resolution:**
  - Looks up gateway IP in kernel ARP (IPv4) / NDP (IPv6, including link-local `fe80::` next-hops) neighbor tables.
  - Prefers `REACHABLE`/`PERMANENT`/`DELAY` entries; if missing, `STALE`, `INCOMPLETE`, or `FAILED`, invokes an **Active Neighbor Probe** (non-blocking UDP trigger to the gateway/routable target) with bounded retry polling before returning an error.
- **Failover Watcher:** `Watcher` periodically refreshes a `LinkSnapshot` (`InterfaceName`, `InterfaceIndex`, `LocalMAC`, `IPv4`, `IPv6` each with local IP, gateway IP, gateway MAC) and emits changes on a channel/callback so Phase 2's TX handle atomically updates L2 destination MACs during hypervisor/VRRP failover.

### 1.3 Scoped BPF Builder (`internal/bpf`, `//go:build linux`)
- Builds minimal, strict `libpcap` BPF expressions scoped strictly to configured peer IPv4/IPv6 (and optional IPv6 `/64` source rotation CIDR on Kharej) plus `tunnel_port`.
- **Directional semantics:**
  - `role == "kharej"`: matches inbound `tcp and dst port <tunnel_port>` from configured peer IPv4 and/or peer IPv6 (or peer IPv6 rotation subnet).
  - `role == "iran"`: matches inbound `tcp and src port <tunnel_port>` from configured peer IPv4 and/or peer IPv6.
- **RST-Canary helper:** `BuildCanaryFilter(opts)` builds an outbound-scoped BPF filter matching `tcp[tcpflags] & tcp-rst != 0` strictly for the tunnel port and configured peers, keeping canary verification completely isolated from normal RX packet decoding.

---

## Phase 2 Contract — Stealth Wire Layer (Implemented in Phase 2)

### 2.1 Linux-Matching Shadow TCP State Machine & Handshake Shim (`internal/stealth/tcpstate`)
Each active session 4-tuple uses canonical `FlowKey{Local, Remote netip.AddrPort}` (with IPv4-in-IPv6 unmapped) and maintains a stateful TCP Control Block (`TCB`):
- **States:** `CLOSED`, `SYN_SENT`, `SYN_RECEIVED`, `ESTABLISHED`, `FIN_WAIT_1`, `CLOSE_WAIT`, `CLOSED`.
- **Header Fidelity (Ubuntu 24.04/26.04 Linux Kernel Match):**
  - **IPv4:** `TTL=64`, `DF=1`, `DSCP=0` (`TOS=0`, `ECN=0`), per-flow random-seed monotonic `IP.Id`.
  - **IPv6:** `HopLimit=64`, `TrafficClass=0` (`DSCP=0`, `ECN=0`), deterministic non-zero 20-bit `FlowLabel` derived per 4-tuple.
  - **TCP ISN:** Cryptographically random 32-bit initial sequence number (`crypto/rand`).
  - **TCP Options Order on `SYN`/`SYN-ACK` (exact Linux order, 20 bytes):**
    1. `MSS` (`1460` for IPv4, `1440` for IPv6, or derived from interface MTU)
    2. `SACKPermitted`
    3. `Timestamps` (`TSval` monotonic ms clock, `TSecr=0` on `SYN`, echoed peer `TSval` on `SYN-ACK`/data)
    4. `NOP`
    5. `WindowScale` (`wscale=7`)
  - **TCP Options Order on `ACK`/`PSH+ACK`/`FIN`:** `NOP`, `NOP`, `Timestamps` (12 bytes total, 32-bit aligned).
  - **TCP Flags:** `ECN` (`ECE`/`CWR`/`NS`) = `0`. Real `SYN` → `SYN-ACK` → `ACK` handshake before any TLS bytes; graceful `FIN+ACK` on teardown (never `RST`).
  - **Sequence/Ack Integrity:** `sndNxt` advances by exact TCP payload byte length (`+1` for `SYN`/`FIN`). `rcvNxt` tracks peer progress cleanly without stalling in Data Mode.
  - **Pure ACK Generation:** When receiving unidirectional data bursts without immediate reverse application data, emit a zero-payload pure `ACK` (after delayed-ACK threshold of 2 segments or 40ms) so DPI sees realistic bidirectional TCP ACKs.
  - **Dynamic Receive Window:** Advertises unscaled `64240` on `SYN`/`SYN-ACK` and realistic scaled window (`wscale=7`, ~64 KiB with occupancy/activity breathing) once `ESTABLISHED`.
- **Two-Phase Per-Flow Lifecycle (`HandshakeConn` → Atomic Data Mode Handoff):**
  - `HandshakeConn` (`net.Conn`) provides MSS segmentation, bounded RTO retransmission, and in-order RX reassembly strictly for: (1) the initial multi-segment TLS 1.3 handshake, and (2) Kharej decoy fallback relaying.
  - Upon authenticated TLS 1.3 completion (and client `Flush` of TLS `Finished`), both peers call `Detach()` to snapshot exact `(sndNxt, rcvNxt, tsVal, tsEcr)` state and atomically transition the 4-tuple into zero-HoL Datagram Data Mode without sending `FIN`.

### 2.2 Real TLS 1.3 Handshake & Anti-Probing Fallback (`internal/stealth/tls13`)
- **Iran (Client) Handshake:**
  - Uses `github.com/refraction-networking/utls` (`chrome`, `firefox`, `safari`, or `randomized`) over `HandshakeConn` with `ServerName = stealth.sni` and ALPN `["h2", "http/1.1"]`.
  - Strict construction order: `BuildHandshakeState()` (populates 32-byte `ClientRandom`) → compute masked 32-byte `SessionID` → `MarshalClientHello()` → `HandshakeContext(ctx)` (verifying the peer certificate chain).
  - Masked anti-replay `SessionID` encoding:
    - `salt (16B)` = `crypto/rand`
    - `mask (16B)` = `HMAC-SHA256(psk, "paqet-ir-v1-mask" || client_random || salt)[0:16]`
    - `plain (16B)` = `ts_unix_be64 (8B)` || `HMAC-SHA256(psk, "paqet-ir-v1-auth" || client_random || salt || ts_unix_be64)[0:8]`
    - `SessionID (32B)` = `salt (16B)` || `(plain XOR mask) (16B)`
  - Exports directional 32-byte `ChaCha20-Poly1305` session keys via `ExportKeyingMaterial("EXPERIMENTAL-paqet-ir-v1-aead", psk, 64)` (Forward Secrecy + PSK binding), allowing `kcp-go` to run with `BlockCrypt = nil` (zero double encryption).
- **Kharej (Server) Handshake & Transparent Fallback:**
  - Wraps `HandshakeConn` in `peekConn` to parse `ClientHello` (`ClientRandom` + `SessionID`) prior to terminating TLS.
  - Verifies constant-time HMAC tag before checking `|now - ts_unix| <= replay_window_sec` and recording `salt` in a thread-safe bounded TTL replay cache (`2 * replay_window_sec`).
  - **Authenticated:** Completes genuine TLS 1.3 via `crypto/tls.Server` (`SessionTicketsDisabled: true`) with mtime-based hot-reloading `CertReloader` (`stealth.cert_file`/`key_file` for seamless Caddy renewals), exports identical AEAD keys, and atomically transitions into Data Mode.
- **Unauthenticated / Prober / Replay / Non-TLS Garbage:** Transparently replays the exact raw bytes via `peekConn` into a real TCP connection to `stealth.fallback_addr` and relays bidirectionally until `FIN`/timeout; if `fallback_addr` is empty, completes standard TLS and returns a benign `HTTP/1.1 404 Not Found` (`Connection: close`) then `FIN`.

### 2.2b Hardened Stateless Survival Mode (`stateless_psk`) & Dual-Mode `auto` (`v1.1.0`)
- **Zero-`SYN` Established TCB (`tcpstate.NewStatelessEstablishedTCB` / `NewStatelessEstablishedServerTCB`):** Initializes Shadow TCP directly in `ESTABLISHED` state with CSPRNG initial `seq`/`ack`, Linux-accurate `NOP, NOP, Timestamps`, `TTL=64`/`HopLimit=64`, `DF=1`, `DSCP=0`, non-zero 20-bit IPv6 `FlowLabel`, 6 MiB autotuned receive window, and strictly monotonic `seq`/`ack` progression.
- **0-RTT Indistinguishable PSK Initiation (`tls13.EncodeStatelessInit` / `VerifyStatelessInit`, zero plaintext magic bytes):**
  - `salt (32B)` = `crypto/rand`
  - `plain_meta (16B)` = `ts_unix_be64 (8B)` || `pad_len_be16 (2B)` || `rand (6B)`
  - `mask (16B)` = `HMAC-SHA256(psk, "paqet-ir-v1-stateless-mask" || salt)[0:16]`
  - `tag (16B)` = `HMAC-SHA256(psk, "paqet-ir-v1-stateless-auth" || salt || plain_meta || padding)[0:16]`
  - `wire` = `salt || (plain_meta XOR mask) || tag || padding (16..128B)`
  - Constant-time MAC verification executes **before** touching the replay cache (`SHA-256("paqet-ir-v1-stateless-replay" || salt)[0:16]`), preventing replay-state pollution by scanners. Any invalid or replayed `PSH+ACK` for an unknown 4-tuple is silently dropped with **0 reply bytes** (no `RST`, no oracle).
  - Per-session directional `ChaCha20-Poly1305` TX/RX keys are derived via `HKDF-SHA256(psk, salt, direction_info)` and fed directly into the existing GRO-safe `record.Framer` / `record.Deframer` (`kcp-go` remains `BlockCrypt = nil`). Kharej confirms establishment with an AEAD-authenticated cover record; Iran retransmits cleanly under loss until confirmed.
- **Dual-Mode Demultiplexing (`stealth.mode: "auto"`):**
  - **Kharej:** Incoming pure `SYN` routes to `tls13_real` (preserving Caddy decoy fallback); incoming `PSH+ACK` for an unknown 4-tuple routes to `VerifyStatelessInit` (establishing a stateless flow if authenticated or silently dropping otherwise).
  - **Iran:** Attempts `tls13_real` first with bounded timeout (`4.5s`). If `SYN` or `ClientHello` stalls/times out, switches to `stateless_psk` on a fresh ephemeral port (emitting `0` `SYN`s while switched) and periodically retries `tls13_real` on proactive session rotation.
- **Telemetry & CLI:** `/status` JSON exposes `active_stealth_mode` (`"tls13_real"` or `"stateless_psk"`), displayed in `paqet-ir list` and `paqet-ir status`. `paqet-ir mode <instance> <tls13_real|stateless_psk|auto>` switches mode atomically (`0600`), restarts `paqet-ir@<instance>` if active, and verifies `/healthz` + `rst_leaks == 0`.

### 2.3 Zero-HoL Sequence-Bound AEAD Framing & GRO-Safe Deframer (`internal/stealth/record`)
- **Rule A (Record-per-Segment TX Alignment):** Every KCP datagram + 3B inner header (`[flags(1B)][payloadLen(2B)]`) + optional padding + 16B Poly1305 tag + 5B TLS header (`0x17 0x03 0x03 <uint16_be(len)>`) fits inside a single TCP segment (`<= effectiveMSS`).
- **Rule B (Sequence-Bound AEAD Nonces):** Each record is encrypted with directional `ChaCha20-Poly1305`, AAD = 5-byte TLS record header, and deterministic 12-byte nonce `(directionByte || 0x00 || 0x00 || 0x00 || extSeq64_be)` where `extSeq64` is the 64-bit extended TCP sequence number of the first byte of that TLS record (supporting 32-bit `uint32` wraparound via signed delta windowing).
- **Initial Padding & Cover Records:** First `stealth.initial_pad_packets` (default `8`) records per session append randomized padding within `[pad_min_bytes, pad_max_bytes]` clamped to `effectiveMSS`. Records with `payloadLen == 0` are valid authenticated cover packets dropped silently after decryption.
- **GRO-Safe Zero-HoL RX Deframer:** Walks GRO-coalesced multi-record segments (`offset = 0` while `offset + 5 <= len(payload)`), decrypting each record independently with `recSeq = tcp.Seq + uint32(offset)` so lost or out-of-order packets never deadlock `kcp-go`. Contiguous middlebox-split records are reassembled in a small bounded per-flow remainder buffer keyed by `expectedNextSeq` (discarded immediately if non-contiguous or `> 16384 + 256`).

### 2.4 Raw Wire Adapter & `StealthPacketConn` (`internal/stealth/wire`)
- Linux `PcapTransport` (`//go:build linux`) pairs `gopacket`/`libpcap` TX/RX handles with atomic `netdisc.LinkSnapshot` updates (zero static MACs), strict peer+port `bpf.BuildRxFilter(...)`, `DSCP=0` (`TOS=0` / `TrafficClass=0`), leak-free handle cleanup on error paths, and full control+data TCP segment decoding.
- `StealthPacketConn` implements `net.PacketConn` (with valid non-nil `LocalAddr()` and `SetDSCP` no-op) over a mockable `RawTransport`, binding `tcpstate`, `tls13`, and `record` for both `role: "iran"` and `role: "kharej"`.

### 2.5 Passive + Continuous Outbound RST-Leak Canary (`internal/stealth/canary`)
- Enabled when `stealth.rst_canary == true` (default).
- Opens a real outbound-only `pcap.Handle` (`pcap.DirectionOut`) on the active NIC using `bpf.BuildCanaryFilter(...)` and runs continuously from startup, exposing `LeakedCount()`, `LastLeak()`, and a fail-closed `Leaks()` channel/callback with actionable `nftables` `NOTRACK` + `RST DROP` diagnostics.

---

## Phase 3 Contract — Resilience, Dual-Stack & Economy

### 3.1 Dual-Stack IPv6/IPv4 Automatic Failover (`internal/pool`)
- Active when `network.mode == "dual"`; preferred family determined by `network.prefer_ipv6` (single-stack modes report `single_stack`).
- **Hysteresis state machine (`preferred_active`, `failed_over`, `recovering`, `single_stack`):**
  - Probes active and standby paths every `failover.probe_interval`, **except probes MUST be suppressed while `idle_sleeping == true`** (preserving Zero-Idle-Chatter).
  - Marks active family degraded/down after `failover.down_threshold` consecutive probe/handshake failures (or sudden blackhole stall) and switches new/rotated sessions to the backup family.
  - Enforces `failover.recover_cooldown` hysteresis before failing back to the preferred family, preventing oscillation during flapping Iranian IPv6 BGP blackouts.

### 3.2 Multi-Session Connection Pool, Rotation & Session Engine (`internal/pool`)
- Maintains `pool.sessions` (`1..8`, default `2`) KCP+`smux` v2 sessions over Phase 2's `wire.StealthPacketConn`.
- **Zero Double Encryption & Exact MTU Sync:** Runs `kcp-go` with `BlockCrypt = nil` (Phase 2 TLS 1.3 ChaCha20-Poly1305 handles encryption), `SetStreamMode(true)`, `SetWriteDelay(false)`, `SetDSCP(0)`, and `SetACKNoDelay(params.ACKNoDelay)`. Derives exact KCP MTU from `StealthPacketConn.MaxKCPPayload(remote)`, configured `mtu_ipv4`/`mtu_ipv6`, and initial padding headroom so KCP never emits a datagram exceeding a single TCP segment.
- **Proactive Rotation (Make-Before-Break):** Each session gets a randomized lifetime in `[rotate_min_duration, rotate_max_duration]` and optional byte budget `rotate_max_bytes` (±20% jitter). Before expiry, a replacement session completes its Shadow TCP + TLS 1.3 handshake on a fresh ephemeral source port (and a fresh randomized IPv6 address inside `ipv6_rotation_cidr` via `RandomIPv6InCIDR`, avoiding network `::0` and low router/anycast host IDs, when active on IPv6). The old session is marked `draining` (no new streams) and closes cleanly via `FIN` once `activeStreams == 0` (or bounded drain timeout).
- **Reactive Rotation:** On injected `RST`, repeated KCP retransmit stalls, or handshake failure, replaces the session with bounded exponential backoff + jitter (no tight-loop spin).

### 3.3 Zero-Idle-Chatter Mode (`internal/pool`)
- When `stealth.idle.zero_chatter == true` (default):
  - **Zero packets on wire when idle:** Starts in `idle_sleeping == true` with 0 packets emitted until the first stream opens. Disables `smux` periodic keepalives (`KeepAliveDisabled: true`) and suppresses failover probes while sleeping.
  - When `activeStreams` drops to `0` for a randomized duration in `[idle_close_min, idle_close_max]`, sessions tear down cleanly via `FIN` and re-enter `idle_sleeping`.
  - Next incoming connection on any local `forwards` listener lazily wakes the pool before opening the stream (fast 1-RTT Shadow TCP + TLS 1.3 handshake).
  - While `activeStreams > 0`, liveness checks (`PPING`/`PPONG`) are jittered within `[keepalive_min, keepalive_max]` (no fixed 2s metronome).

### 3.4 Iran KCP Profiles (`internal/irconfig.ResolveKCPParams`)
- **`eco`** (metered Iran bandwidth priority, no FEC): `nodelay=0, interval=35, resend=2, nc=1, sndwnd=256, rcvwnd=256, data_shards=0, parity_shards=0, dscp=0, ack_nodelay=false` (`smux_buf=2MiB, stream_buf=512KiB`).
- **`balanced`** (default daily multi-user relay, no FEC): `nodelay=1, interval=20, resend=2, nc=1, sndwnd=1024, rcvwnd=1024, data_shards=0, parity_shards=0, dscp=0, ack_nodelay=false` (`smux_buf=4MiB, stream_buf=1MiB`).
- **`gaming`** (lowest p99 jitter + fast 4:1 FEC recovery without bufferbloat): `nodelay=1, interval=10, resend=2, nc=1, sndwnd=512, rcvwnd=512, data_shards=4, parity_shards=1, dscp=0, ack_nodelay=true` (`smux_buf=4MiB, stream_buf=2MiB`).
- **`throughput`** (maximum sustained speed on long-haul high-BDP routes, no FEC): `nodelay=1, interval=15, resend=2, nc=1, sndwnd=2048, rcvwnd=2048, data_shards=0, parity_shards=0, dscp=0, ack_nodelay=true` (`smux_buf=8MiB, stream_buf=2MiB`).
- **`rescue`** (heavy packet loss / peak throttling with 10:3 Reed-Solomon FEC): `nodelay=1, interval=15, resend=2, nc=1, sndwnd=512, rcvwnd=512, data_shards=10, parity_shards=3, dscp=0, ack_nodelay=true` (`smux_buf=4MiB, stream_buf=2MiB`).
- **`custom`**: explicit `transport.kcp` overrides (including `ack_nodelay`, `smux_buf`, `stream_buf`) layered on top of `balanced` defaults.

### 3.5 Local Loopback Bridge & Kharej Target Guard (`internal/bridge`, `internal/pool`)
- **Forwarder Protocol (`forwards[].protocol`):** Each forward entry supports `"tcp"` (default when omitted) or `"udp"`. Duplicate listen addresses are scoped per `(protocol, listen)`, allowing TCP and UDP forwarders to share the same loopback port.
- **Kharej Fail-Closed Target Allowlist (`allowed_targets` / `Config.IsTargetAllowed`):**
  - Enforced on every accepted `PTCP` and `PUDP` stream on Kharej before dialing; disallowed targets are immediately closed and counted (`rejected_targets`).
  - Only literal `IP:port` endpoints are accepted (hostnames, unspecified wildcards, and public IPs are always rejected).
  - When `allowed_targets` is non-empty, the requested target MUST exactly match an entry in `allowed_targets`.
  - When `allowed_targets` is empty, Kharej enforces a strict loopback-only guard (`127.0.0.1` or `::1`), further restricted to configured `forwards[].target` ports whenever `forwards` is non-empty.
- **TCP Half-Close Propagation (`CloseWrite`):** Because `smux.Stream.Close()` tears down both directions immediately, TCP streams on both Iran and Kharej wrap `smux.Stream` in a chunked half-close framing `net.Conn` (`[type(1B)][len(2B)]`, `0x01=DATA` up to 32 KiB, `0x02=FIN` len=0) implementing `CloseWrite() error`. Both `internal/bridge` and `internal/pool` propagate unidirectional EOF via `CloseWrite()` and wait for the reverse direction under a bounded `HalfCloseTimeout` so trailing response bytes always complete without truncation or half-open leaks.
- **UDP Length-Prefixed Framing:** UDP forwarders (`protocol: "udp"`) maintain a per-client-addr NAT table mapping client `netip.AddrPort` to a tunneled `PUDP` stream with idle expiry (`UDPIdleTimeout`). Datagrams are framed over the stream as `[uint16_be(len)][payload]` (`1..65535` bytes; `len == 0` frames are ignored on read as keepalive/no-op).

### 3.6 Loopback-Only JSON Status Endpoint (`internal/status`)
- Optional `GET`-only HTTP server (`405 Method Not Allowed` for non-`GET`, `Content-Type: application/json`) bound strictly to `status.listen`, validated as a literal loopback IP (`127.0.0.1:<port>` or `[::1]:<port>`, rejecting `0.0.0.0`, `::`, hostnames, and non-loopback IPs) prior to `net.Listen`.
- **`GET /status`** (`200 OK`): returns JSON `Snapshot` containing:
  - Top-level fields: `instance`, `role`, `profile`, `active_family`, `failover_state`, `link_snapshot` (`interface_name`, `local_mac`, `ipv4` / `ipv6` each with `local_ip`, `gateway_ip`, `gateway_mac`, `interface_name`), `idle_sleeping`, `rst_canary_ok`, `rst_leaks`, `total_rotations`, `active_streams`, `degraded` (optional), `degraded_reason` (optional), and `sessions` (always marshaled as a JSON array `[]`, never `null`).
  - Per-session fields (`sessions[]`): `id`, `family`, `local_addr`, `remote_addr`, `age_sec`, `draining`, `active_streams`, `bytes_tx`, `bytes_rx`, `rtt_ms`.
- **`GET /healthz`**:
  - Returns `200 OK` JSON (`{"ok":true,"rst_canary_ok":true}`) when `rst_canary_ok == true && !degraded`.
  - Returns `503 Service Unavailable` JSON (`{"ok":false,"rst_canary_ok":<bool>,"degraded":<bool>,"reason":<string>}`) whenever `!rst_canary_ok || degraded`.

---

## Phase 4 Contract — Operations & Deployment

### 4.1 Interactive Zero-Hardcode Wizard & Pairing Token (`paqet-ir init`, `internal/pairing`, `internal/wizard`)
- `paqet-ir init [--config-dir /etc/paqet-ir]` auto-detects split-NIC IPv4/IPv6 addresses, link MTUs, prefix lengths (`/64` vs `/128`), gateways, occupied TCP/UDP ports (`/proc/net/*`), and existing Caddy ACME PEM certificates; prompts for role/port/SNI/forwards, generates a 32-byte CSPRNG PSK, writes `/etc/paqet-ir/<instance>.yaml` (`0600`), and outputs a compact, SHA-256-verified `paqet-ir://<base64url>` pairing token on Kharej that Iran can import directly (never hardcoding defaults).

### 4.2 Multi-Instance `systemd` Template (`deploy/systemd/paqet-ir@.service` & `scripts/install.sh`)
- Unit file `/etc/systemd/system/paqet-ir@.service`:
  - `ExecStartPre=/usr/local/bin/paqet-ir fw apply -c /etc/paqet-ir/%i.yaml`
  - `ExecStart=/usr/local/bin/paqet-ir run -c /etc/paqet-ir/%i.yaml`
  - `ExecStopPost=-/usr/local/bin/paqet-ir fw remove -c /etc/paqet-ir/%i.yaml`
  - Dedicated least-privilege capabilities: `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN`.
  - Hardening: `NoNewPrivileges=true`, `ProtectSystem=strict`, `ReadWritePaths=/run /var/lib/paqet-ir`, and `ProtectHome=read-only` (allowing Kharej nodes to read TLS PEM files stored under `/root` or home directories without granting write access).

### 4.3 Atomic Per-Instance Firewall (`paqet-ir fw apply|remove|show`, `internal/firewall`)
- Primary: atomic `nft -f -` table `table inet paqet_ir_<instance>` (split-NIC safe — no pinned `iifname`/`oifname`) containing:
  - `raw` prerouting & output `notrack` rules scoped strictly to `tunnel_port` and configured peer IPs/CIDR (never touching `3x-ui`/Xray or `Caddy` ports).
  - `output` hook dropping kernel-generated `tcp flags & (rst) == rst` on `sport <tunnel_port>` (Kharej) or `dport <tunnel_port>` (Iran) scoped to peer IPs/CIDR for both IPv4 and IPv6.
- Fallback: idempotent `iptables` + `ip6tables` dedicated chains (`PAQET_IR_<INSTANCE>_*`) automatically selected when `nft` is unavailable.
- Clean teardown deletes only `table inet paqet_ir_<instance>` (or instance chains) without disturbing host firewall rules.

### 4.4 `doctor` Diagnostic Command (`paqet-ir doctor -c <config.yaml> [--json] [--live]`, `internal/doctor`)
- End-to-end preflight validator checking: Linux kernel & `CAP_NET_RAW`/`CAP_NET_ADMIN` capabilities, `libpcap` availability, config validation & security warnings, `netdisc` IPv4/IPv6 routes (`nhid` & split-NIC safe), gateway MAC reachability, MTU vs RA-advertised MTU mismatches, NIC GRO/GSO/TSO offload status, `nftables`/`iptables` rules, Kharej PEM cert validity/expiry/SNI match & `fallback_addr` reachability, loopback/tunnel port conflicts, and optional active peer TLS 1.3 / RST-canary probe (`--live`).
