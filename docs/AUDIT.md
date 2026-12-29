# `paqet` Codebase Audit (`paqet-ir` Baseline)

This document audits the cloned upstream `paqet` repository (`hanselime/paqet`) as the baseline for `paqet-ir` (a Linux-only, anti-DPI, dual-stack encrypted loopback bridge between Iran relay VPS and Kharej exit VPS nodes).

---

## 1. Module, Toolchain, and Dependencies

From [`go.mod`](../go.mod):

- **Module path:** `paqet`
- **Go directive:** `go 1.27` (verified locally with `go1.27.5` on `linux/amd64`)
- **Direct dependencies:**
  - `github.com/gopacket/gopacket v1.8.1` — L2/L3/L4 packet serialization, decoding, and `libpcap` (`pcap`) bindings (requires `cgo` + `libpcap-dev`).
  - `github.com/xtaci/kcp-go/v5 v5.7.12` — KCP ARQ transport, block encryption, and Reed-Solomon FEC (`github.com/klauspost/reedsolomon v1.14.2`).
  - `github.com/xtaci/smux v1.5.53` — Stream multiplexing over KCP sessions.
  - `github.com/goccy/go-yaml v1.19.2` — YAML configuration unmarshaling/marshaling.
  - `github.com/spf13/cobra v1.10.2` — CLI command framework.
  - `golang.org/x/crypto v0.62.0` — `pbkdf2` key derivation for KCP block ciphers.
- **Notable indirect dependencies:** `golang.org/x/net v0.65.0`, `golang.org/x/sys v0.51.0`, `github.com/puzpuzpuz/xsync/v4 v4.5.1`.

---

## 2. Core Subsystem Inventory (Exact Files & Signatures)

### 2.1 Packet TX (Raw Ethernet/IP/TCP Construction & Injection)

| File | Symbol / Signature | Responsibility |
| :--- | :--- | :--- |
| `internal/socket/handle.go` | `func newHandle(cfg *conf.Network, sockbuf int, snapLen int, timeout time.Duration) (*pcap.Handle, error)` | Creates an inactive `pcap` handle on `cfg.Interface.Name`, configures buffer size, snaplen, non-promiscuous mode, timeout, and immediate mode, then activates it. |
| `internal/socket/send_handle.go` | `type SendHandle struct` | Owns TX `*pcap.Handle`, `writeMu sync.Mutex`, static `srcIPv4`/`srcIPv6`, static router MACs (`srcIPv4RHWA`, `srcIPv6RHWA`), single `srcPort uint16`, monotonic `tsCounter`, per-client TCP flag iterators (`tcpF`), and `sync.Pool` of `encoder` structs. |
| `internal/socket/send_handle.go` | `func NewSendHandle(cfg *conf.Network) (*SendHandle, error)` | Opens a TX `pcap.Handle` (`sockbuf=256KiB`, `snapLen=128`, `pcap.BlockForever`), sets `pcap.DirectionOut`, installs `"less 0"` BPF filter so TX handle never queues captured packets, and initializes pooled encoders (`mss=1460`, `ws=8`). |
| `internal/socket/send_handle.go` | `func (h *SendHandle) buildIPv4Header(e *encoder, dstIP net.IP)` | Populates `layers.IPv4` (`Version: 4`, `IHL: 5`, `TOS: 184`, `TTL: 64`, `Flags: IPv4DontFragment`, `Protocol: TCP`). |
| `internal/socket/send_handle.go` | `func (h *SendHandle) buildIPv6Header(e *encoder, dstIP net.IP)` | Populates `layers.IPv6` (`Version: 6`, `TrafficClass: 184`, `HopLimit: 64`, `NextHeader: TCP`; `FlowLabel` left at `0`). |
| `internal/socket/send_handle.go` | `func (h *SendHandle) buildTCPHeader(e *encoder, dstPort uint16, f conf.TCPF)` | Populates `layers.TCP` with fake `Seq`/`Ack`, `Window: 65535`, synthetic timestamps, and options (`MSS, SACKPermitted, Timestamps, NOP, WindowScale` when `f.SYN`, else `NOP, NOP, Timestamps`). |
| `internal/socket/send_handle.go` | `func (h *SendHandle) Write(payload []byte, addr *net.UDPAddr) error` | Acquires pooled `encoder`, builds TCP + IPv4/IPv6 + Ethernet headers, calls `gopacket.SerializeLayers` with `FixLengths: true, ComputeChecksums: true`, and calls `h.handle.WritePacketData(...)` under `writeMu`. |
| `internal/socket/send_handle.go` | `func (h *SendHandle) getClientTCPF(dstIP net.IP, dstPort uint16) conf.TCPF`<br>`func (h *SendHandle) setClientTCPF(addr net.Addr, f []conf.TCPF)`<br>`func (h *SendHandle) deleteClientTCPF(addr net.Addr)` | Looks up or mutates per-peer TCP flag iterator keyed by `hash.IPAddr(ip, port)`. |
| `internal/socket/socket.go` | `func New(cfg *conf.Network) (*PacketConn, error)`<br>`func (c *PacketConn) WriteTo(data []byte, addr net.Addr) (n int, err error)`<br>`func (c *PacketConn) SetDSCP(dscp int) error` | Implements `net.PacketConn` over `SendHandle` + `RecvHandle`. Picks a random ephemeral port `[32768, 65535]` if `cfg.Port == 0`. `SetDSCP` is a no-op stub returning `nil`. |

### 2.2 Packet RX (`libpcap` Handle, BPF Filter, Packet Decoding)

| File | Symbol / Signature | Responsibility |
| :--- | :--- | :--- |
| `internal/socket/recv_handle.go` | `type RecvHandle struct` | Owns RX `*pcap.Handle`, `sync.Pool` of `decoder` (`gopacket.DecodingLayerParser` for Ethernet → IPv4/IPv6 → TCP), and `mu sync.Mutex`. |
| `internal/socket/recv_handle.go` | `func NewRecvHandle(cfg *conf.Network) (*RecvHandle, error)` | Opens RX `pcap.Handle` (`sockbuf=cfg.PCAP.Sockbuf`, `snapLen=65536`, `timeout=100ms`), sets `pcap.DirectionIn`, compiles BPF filter `fmt.Sprintf("tcp and dst port %d", cfg.Port)`. |
| `internal/socket/recv_handle.go` | `func (h *RecvHandle) Read(data []byte) (int, net.Addr, error)` | Calls `ZeroCopyReadPacketData()`, decodes Ethernet/IP/TCP via `DecodingLayerParser`, extracts `SrcIP`, `SrcPort`, and `d.tcp.Payload`. Drops packets with `len(payload) == 0` (`errNoPayload`), then executes `copy(data, payload)`. |
| `internal/socket/socket.go` | `func (c *PacketConn) ReadFrom(data []byte) (n int, addr net.Addr, err error)` | Loops over `recvHandle.Read(data)`, checking `readDeadline` and swallowing `pcap.NextErrorTimeoutExpired` and `errNoPayload`. |
| `internal/socket/errors.go` | `var errNoPayload = errors.New("socket: packet carries no payload")` | Sentinel error for control/empty TCP segments. |

### 2.3 KCP & `smux` Session Setup, Encryption, and Local Port Forwarding

| File | Symbol / Signature | Responsibility |
| :--- | :--- | :--- |
| `internal/tnet/conn.go`<br>`internal/tnet/listener.go`<br>`internal/tnet/strm.go` | `type Conn interface`<br>`type Listener interface`<br>`type Strm interface` | Transport abstraction exposing `OpenStrm`, `AcceptStrm`, `Ping`, `Accept`, and `SetClientTCPF`/`DeleteClientTCPF`. |
| `internal/tnet/kcp/kcp.go` | `func aplConf(conn *kcp.UDPSession, cfg *conf.KCP)`<br>`func smuxConf(cfg *conf.KCP) *smux.Config` | Applies KCP parameters (`normal`, `fast`, `fast2`, `fast3`, `manual`), `SetStreamMode(true)`, `SetDSCP(46)` (hardcoded), and constructs `smux` v2 config (`MaxFrameSize: 65535`). |
| `internal/tnet/kcp/dial.go` | `func Dial(addr *net.UDPAddr, cfg *conf.KCP, netCfg conf.Network) (tnet.Conn, error)` | Allocates a fresh `socket.PacketConn` per KCP dial, wraps it in `kcp.NewConn(addr.String(), cfg.Block, cfg.Dshard, cfg.Pshard, packetConn)`, applies KCP config, and starts `smux.Client`. |
| `internal/tnet/kcp/listen.go` | `func Listen(cfg *conf.KCP, netCfg conf.Network) (tnet.Listener, error)`<br>`func (l *Listener) Accept() (tnet.Conn, error)` | Creates a single `socket.PacketConn`, calls `kcp.ServeConn(...)`, accepts `kcp.UDPSession`s, and wraps each in `smux.Server`. |
| `internal/tnet/kcp/conn.go` | `type Conn struct { PacketConn *socket.PacketConn; UDPSession *kcp.UDPSession; Session *smux.Session }` | Implements `tnet.Conn` (`OpenStrm`, `AcceptStrm`, `Ping`, `Close`). |
| `internal/conf/kcp_block.go` | `func newBlock(block, key string) (kcp.BlockCrypt, error)` | Derives a 32-byte key using `pbkdf2.Key([]byte(key), []byte("paqet"), 100_000, 32, sha256.New)` and constructs the chosen `kcp.BlockCrypt` (`aes`, `aes-128-gcm`, `salsa20`, etc.). |
| `internal/client/client.go`<br>`internal/client/timed_conn.go`<br>`internal/client/dial.go`<br>`internal/client/tcp.go` | `func (c *Client) Start(ctx context.Context) error`<br>`func (c *Client) newConn() (tnet.Conn, error)`<br>`func (c *Client) newStrm(ctx context.Context) (tnet.Strm, error)`<br>`func (c *Client) TCP(ctx context.Context, addr string) (tnet.Strm, error)` | Maintains a round-robin slice of `*timedConn`, dials KCP+smux sessions, negotiates `PTCPF` flags, opens `smux` streams, and sends `protocol.PTCP` headers with the target address. |
| `internal/server/server.go`<br>`internal/server/handle.go`<br>`internal/server/tcp.go` | `func (s *Server) Start(ctx context.Context) error`<br>`func (s *Server) handleConn(ctx context.Context, conn tnet.Conn)`<br>`func (s *Server) handleStrm(ctx context.Context, strm tnet.Strm)`<br>`func (s *Server) handleTCP(ctx context.Context, strm tnet.Strm, addr string)` | Accepts KCP+smux sessions, dispatches per-stream `protocol.Proto` frames (`PPING`, `PTCPF`, `PTCP`, `PUDP`), dials target TCP sockets with an 8s timeout, and copies bidirectionally via `buffer.CopyT`. |
| `internal/forward/forward.go`<br>`internal/forward/tcp.go` | `func New(client *client.Client, listenAddr, targetAddr string) (*Forward, error)`<br>`func (f *Forward) Start(ctx context.Context, protocol string) error`<br>`func (f *Forward) handleTCPConn(ctx context.Context, conn net.Conn)` | Binds local TCP/UDP listeners on the client, opens a tunneled stream via `f.client.TCP(ctx, f.targetAddr)`, and pumps bytes via `buffer.CopyT`. |
| `internal/protocol/protocol.go` | `func (p *Proto) Write(w io.Writer) error`<br>`func (p *Proto) Read(r io.Reader) error` | Wire header inside each `smux` stream: `[MAGIC=0x50][VERSION=0x01][TYPE][LEN(2)] + body`. |

### 2.4 Configuration Parsing & CLI Entrypoint

| File | Symbol / Signature | Responsibility |
| :--- | :--- | :--- |
| `cmd/main.go` | `func main()` | Cobra root command (`paqet`) registering `run`, `dump`, `ping`, `secret`, and `version`. |
| `cmd/run/run.go`<br>`cmd/run/client.go`<br>`cmd/run/server.go` | `var Cmd *cobra.Command`<br>`func startClient(cfg *conf.Conf)`<br>`func startServer(cfg *conf.Conf)` | Loads YAML via `conf.LoadFromFile(confPath)`, sets log level, starts client (plus SOCKS5 & port forwards) or server, and waits for `SIGINT`/`SIGTERM`. |
| `internal/conf/conf.go` | `func LoadFromFile(path string) (*Conf, error)` | Unmarshals YAML via `github.com/goccy/go-yaml`, validates `role` (`"client"` / `"server"`), calls `setDefaults()` and `validate()`. |
| `internal/conf/network.go`<br>`internal/conf/kcp.go`<br>`internal/conf/tcp.go`<br>`internal/conf/pcap.go`<br>`internal/conf/forward.go`<br>`internal/conf/server.go`<br>`internal/conf/transport.go` | `type Network`, `type Addr`, `type KCP`, `type TCP`, `type PCAP`, `type Forward`, `type Server`, `type Transport` | Requires static `interface`, static `router_mac`, single `server.addr`, KCP settings, and TCP flag lists. |

---

## 3. Exact Integration Seams for Phases 2 and 3

### Phase 2 Seams (Shadow TCP State Machine, Real TLS 1.3 Handshake, GRO-Safe Deframer, RST Canary)

1. **Packet RX/TX Boundary (`internal/socket/socket.go`, `send_handle.go`, `recv_handle.go`):**
   - `kcp-go` consumes a standard `net.PacketConn` (`ReadFrom` / `WriteTo`). This is the cleanest architectural seam in the entire repository.
   - Instead of mutating `kcp-go`, we will introduce a **Stealth PacketConn adapter** (sitting between `kcp.NewConn`/`kcp.ServeConn` and the raw `libpcap` TX/RX handles) that:
     - Replaces stateless `buildTCPHeader` with a stateful **Shadow TCP State Machine** per 4-tuple (`SYN` → `SYN-ACK` → `ACK` → `ESTABLISHED` → `FIN`), updating `Seq`/`Ack`/`Window`/timestamps and emitting pure `ACK` frames when unidirectional traffic accumulates.
     - Refactors `RecvHandle.Read` to expose decoded TCP metadata (flags, `Seq`, `Ack`, `Window`, `TSVal`/`TSEcr`, payload, src/dst IP & port) rather than dropping zero-payload control segments (`errNoPayload`).
     - Replaces the unscoped BPF filter in `NewRecvHandle` (`"tcp and dst port %d"`) with `internal/bpf.BuildRxFilter(...)` (Phase 1) and adds an optional startup canary capture using `internal/bpf.BuildCanaryFilter(...)`.
     - Replaces static `srcIPv4RHWA`/`srcIPv6RHWA` in `SendHandle` with dynamic atomic snapshots fed by `internal/netdisc.Watcher` (Phase 1).
     - Wraps KCP datagrams inside **TLS 1.3 Application Data records (`0x17 0x03 0x03 <len>`)** on TX and deframes them via a **GRO-safe TCP stream reassembler/deframer** on RX, so coalesced 64 KiB GRO segments or split TCP segments cleanly yield exact KCP datagrams.
     - Intercepts new 4-tuple flows on Kharej (`SYN` → `SYN-ACK` → `ClientHello`) to authenticate the `SessionID` HMAC/anti-replay token; unauthenticated/prober flows are transparently bridged to `stealth.fallback_addr` (e.g., local Caddy HTTPS) over a real TCP dial without leaking reset/timing tells.
2. **KCP Config Seam (`internal/tnet/kcp/kcp.go`, `dial.go`, `listen.go`):**
   - Replace hardcoded `conn.SetDSCP(46)` with configured DSCP (default `0`).
   - Support dynamic per-family MTU (`mtu_ipv4` vs `mtu_ipv6` minus TLS record overhead `5` bytes).
   - Remove `PTCPF` control-stream flag negotiation (`internal/client/timed_conn.go`, `internal/server/tcpf.go`) for `paqet-ir` stealth sessions where TCP flags are governed strictly by the Shadow TCP state machine.

### Phase 3 Seams (Dual-Stack Failover, Session Pool, Rotation, Zero-Idle-Chatter, Status API)

1. **Client Pool & Lifecycle (`internal/client/client.go`, `dial.go`, `timed_conn.go`, `ticker.go`):**
   - Currently `Client` owns a static `iterator.Iterator[*timedConn]` against a single `cfg.Server.Addr` and an empty `ticker.go`.
   - Phase 3 replaces this with a **Dual-Stack Session Pool Manager**:
     - Holds both `peer_ipv6` and `peer_ipv4` targets and an active-family state machine with hysteresis (`probe_interval`, `down_threshold`, `recover_cooldown`).
     - Supports `pool.sessions` (`1..8`) concurrent KCP+smux sessions with randomized proactive rotation (`rotate_min_duration..max_duration`, `rotate_max_bytes`) and reactive rotation (stall/RST/blackhole detection), assigning fresh ephemeral source ports and (when configured) randomized IPv6 source addresses within `ipv6_rotation_cidr`.
     - Implements **Zero-Idle-Chatter**: dials on first local `Forward` accept (`internal/forward/tcp.go`), suppresses periodic pings/keepalives when zero active streams exist, and tears down sessions cleanly (`FIN`) after randomized idle timeout (`idle_close_min..max`).
2. **Server Bridge Guardrails (`internal/server/tcp.go`):**
   - Enforce an allowlist of configured Kharej forward targets (or loopback-only targets) rather than allowing arbitrary remote TCP dialing from `p.Addr`.
3. **Observability & CLI (`cmd/run/*`):**
   - Wire `internal/irconfig.Config` loading alongside a loopback-only HTTP JSON status server (`status.listen`, strictly `127.0.0.1` or `[::1]`) reporting pool health, active IP family, gateway MAC snapshots, bytes/packets, and RST-canary status.

---

## 4. Existing Bugs, Anti-Patterns, and DPI Risks Identified

1. **Stateless `PSH+ACK` & Fabricated TCP State (`internal/socket/send_handle.go:123-163`, `internal/conf/tcp.go:18-25`):**
   - Defaults to sending `PSH+ACK` on every packet without a `SYN`/`SYN-ACK`/`ACK` handshake.
   - `Seq` advances by a constant `counter << 7` (128 bytes) regardless of actual payload length; `Ack` is fabricated from `Seq` (`seq - (counter & 0x3FF) + 1400`) rather than tracking peer bytes received; `SYN` uses a tiny ISN (`1..8`). Iranian stateful DPI flags invalid seq/ack progression and handshake-less `PSH+ACK` flows immediately (packets 1–10).
2. **Hardcoded DSCP EF (`TOS=184` / `TrafficClass=184`) (`internal/socket/send_handle.go:103,115`, `internal/tnet/kcp/kcp.go:37`):**
   - Every outgoing packet is stamped with DSCP 46 (EF, `0xb8 = 184`), intended for VoIP rather than HTTPS/TLS traffic (DSCP 0). Meanwhile `PacketConn.SetDSCP` (`socket.go:121`) is a no-op. This is a trivial passive DPI signature.
3. **Zero IPv6 Flow Label (`internal/socket/send_handle.go:113-120`):**
   - `layers.IPv6.FlowLabel` is omitted (`0`), whereas Linux kernels assign a deterministic non-zero 20-bit flow label per TCP connection (`net.ipv6.auto_flowlabels=1`).
4. **Hardcoded IPv4 MSS on IPv6 & Static TCP Window (`internal/socket/send_handle.go:81-82,128`):**
   - `mss` is hardcoded to `1460` (`0x05b4`) even for IPv6 (where 1500 MTU corresponds to MSS `1440`), and `Window` is fixed at `65535` on every packet regardless of receive buffer pressure.
5. **GRO Coalescing Truncation & Frame Corruption (`internal/socket/recv_handle.go:34,92-96`):**
   - `NewRecvHandle` opens `pcap` with `snapLen = 65536`. On modern Linux KVM NICs (`virtio_net`) with GRO enabled, incoming TCP segments are coalesced into single frames up to 64 KiB. `RecvHandle.Read` performs `copy(data, payload)` directly into `kcp-go`'s ~1500–2048 byte buffer, silently truncating the tail AND merging multiple KCP/TLS records into one datagram.
6. **Zero-Payload TCP Packets Discarded (`internal/socket/recv_handle.go:92-94`):**
   - Returning `errNoPayload` whenever `len(payload) == 0` blinds upper layers to `SYN`, `SYN-ACK`, pure `ACK`, `FIN`, and `RST` segments.
7. **Unscoped BPF Filter (`internal/socket/recv_handle.go:46`):**
   - `tcp and dst port %d` matches packets from any source IP on the internet. On a shared host running `3x-ui`/Xray and `Caddy`, or under port scanning, unneeded traffic enters userspace.
8. **Static Router MAC Requirement (`internal/conf/network.go:90-99`):**
   - Operators must manually copy gateway MAC addresses for both IPv4 and IPv6 into YAML. There is no ARP/NDP discovery, no handling of link-local `fe80::` IPv6 gateways, and hypervisor/VRRP MAC changes silently blackhole the tunnel until manual restart.
9. **Resource Leaks on Error Paths (`internal/socket/send_handle.go:62-70`, `internal/socket/recv_handle.go:40-49`):**
   - If `handle.SetDirection(...)` or `handle.SetBPFFilter(...)` returns an error, `handle.Close()` is never called, leaking the `pcap` descriptor.
10. **`PacketConn.LocalAddr()` Returns `nil` (`internal/socket/socket.go:96-103`):**
    - Commented-out implementation returns `nil`, causing `<nil>` in server accept logs (`internal/server/server.go:48`) and risking nil dereferences in standard `net.PacketConn` consumers.
11. **High Idle Chatter & Unbounded Retransmits (`internal/conf/kcp.go:81-86`, `internal/tnet/kcp/kcp.go:13-25`):**
    - Default `smux` keepalive is every `2s` (timeout `8s`), emitting continuous periodic beacon packets even when idle (an obvious ML/timing DPI fingerprint and metered bandwidth waste).
    - Every built-in KCP mode (`normal`, `fast`, `fast2`, `fast3`) hardcodes `noCongestion = 1` (congestion control **disabled**), causing severe bandwidth amplification under Iranian packet loss/throttling.
12. **Client Pool & Stream Bugs (`internal/client/dial.go:11-50`, `internal/client/ticker.go`):**
    - `newConn()` spawns `go tc.sendTCPF(tc.conn)` on *every* new connection open (redundant control streams).
    - `autoExpire := 300` updates `tc.expire`, but nothing ever reads `tc.expire` (`ticker.go` loop body is commented out).
    - `newStrm()` retries indefinitely in a tight loop with zero backoff when the link is down, burning CPU and flooding SYNs/packets.
13. **IPv4-Mapped IPv6 Hash Mismatch (`internal/pkg/hash/ip_addr.go:8-17`):**
    - Checks `len(ip) == 4` instead of `ip.To4() != nil`. Since `net.ParseIP` produces 16-byte slices for IPv4 addresses while `gopacket` produces 4-byte slices, lookups keyed by `hash.IPAddr` can silently miss depending on slice length.
14. **Premature Half-Close Termination (`internal/forward/tcp.go:41-52`, `internal/server/tcp.go:31-42`):**
    - Both forwarders wait on the *first* `buffer.CopyT` completion and immediately return, closing both sockets via `defer` instead of propagating TCP half-close (`CloseWrite`), which can truncate trailing response data.
15. **Static PBKDF2 Salt & Unrestricted Server Dialing (`internal/conf/kcp_block.go:35`, `internal/server/tcp.go:20-21`):**
    - KCP key derivation uses hardcoded salt `"paqet"`; server accepts any `p.Addr` requested over `PTCP` without restricting targets to loopback or configured forwards.
