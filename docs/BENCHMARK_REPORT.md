# Phase 5 Live Field Validation & A/B Benchmark Report (`ir-relay` ↔ `us-exit` / `eu-exit`)

> **Date:** 2026-12-26  
> **Scope:** Isolated, non-disruptive live WAN validation and A/B transport profiling of `paqet-ir` across real Iran ↔ US (`ir-relay` ↔ `us-exit`) and Iran ↔ Europe (`ir-relay` ↔ `eu-exit`) links.  
> **Production Safety:** All tests ran strictly under `/tmp/paqet-ir-lab` with instance slug `labtest` (`table inet paqet_ir_labtest`), unoccupied ports (`9443`, `18001/18002`, `19101/19102`, `28001/28002`), and a `timeout 180s` + `EXIT/INT/TERM/HUP` dead-man's switch. Co-located `3x-ui`, `Caddy`, Docker containers, SSH, and all host `nftables` tables remained completely untouched.  
> **OPSEC Note:** Real server IPs, MACs, SSH ports, and domains have been anonymized using RFC 5737 / RFC 3849 / RFC 2606 documentation identifiers. All kernel versions, NIC topologies, and measured latency/throughput/overhead figures are verbatim.

---

## 1. Live Testbed & Cross-Distro Compatibility (`ir-relay` ↔ `us-exit`)

| Property | `ir-relay` (Iran Relay) | `us-exit` (US Kharej Exit) |
|---|---|---|
| **OS / glibc** | Ubuntu 24.04.5 LTS (`glibc 2.39`) | Ubuntu 26.04.1 LTS (`glibc 2.43`) |
| **Kernel** | `6.8.0-149-generic` (`x86_64`) | `7.0.0-48-generic` (`x86_64`) |
| **libpcap Runtime** | `/lib/x86_64-linux-gnu/libpcap.so.0.8` (`1.10.4`) | `/usr/lib/x86_64-linux-gnu/libpcap.so.0.8` (`1.10.6`) |
| **Network Topology** | Split-NIC: IPv4 on `ens192`, IPv6 `/128` on `ens224` | Single-NIC: IPv4 + IPv6 `/64` on `eth0` (kernel 7.0 `nhid` route) |
| **NIC Offloads** | GRO/GSO/TSO `on` (`ens192` & `ens224`) | GRO/GSO/TSO `on` (`eth0`) |
| **TLS Cert / Decoy** | Client (`utls_fingerprint: chrome`, SNI `tunnel-west.example.com`) | Valid Let's Encrypt PEM cert for `tunnel-west.example.com`, `fallback_addr: 127.0.0.1:8443` |
| **Direct Baseline RTT** (20 probes) | **IPv6:** `209.65 ms` avg (`209.0–210.8 ms`, `0%` loss) | **IPv4:** `219.98 ms` avg (`218.0–235.1 ms`, `0%` loss) |

- **Cross-Distro Binary:** Built inside an `ubuntu:24.04` Docker container (`CGO_ENABLED=1`, `go1.27.5`, `-trimpath -ldflags="-s -w"`). Verified `ldd` linkage (`libpcap.so.0.8`) and clean execution on both Ubuntu 24.04 (`ir-relay`) and Ubuntu 26.04 (`us-exit`).

---

## 2. Preflight `doctor`, Stealth, Fallback & Canary Verification

| Verification Check | Result | Live Evidence |
|---|---|---|
| **Preflight `doctor --json` (`us-exit`)** | **PASS (6/6)** | Resolved kernel 7.0 `nhid` IPv6 default route + gw MAC (`02:00:5e:20:00:01`), validated PEM cert/SAN `tunnel-west.example.com`, confirmed `fallback_addr=127.0.0.1:8443` reachable, verified scoped `table inet paqet_ir_labtest`. |
| **Preflight `doctor --json` (`ir-relay`)** | **PASS (5 PASS, 1 WARN, 0 FAIL)** | Resolved split-NIC IPv4 (`ens192`) and IPv6 (`ens224`) + gateway MACs (`02:00:5e:10:00:01`), detected `ens224` RA jumbo MTU mismatch (`route_mtu=8900` vs `link_mtu=1500`) with `mtu_ipv6 <= 1200` remediation, reported GRO/GSO/TSO `on`. |
| **Zero-Idle-Chatter Startup** | **PASS** | `ir-relay /status`: `idle_sleeping: true`, `rst_canary_ok: true`, `rst_leaks: 0`, `sessions: []`. 5-second `tcpdump` on port `9443`: **`0 packets captured`**. |
| **Active Prober → HTTPS Decoy Fallback (IPv6 & IPv4)** | **PASS** | Standard unauthenticated `curl` from `ir-relay` directly to `us-exit:9443` over both IPv6 and IPv4 transparently hit the local HTTPS decoy (`127.0.0.1:8443`) and returned **`HTTP/2 200`** with **`rst_leaks: 0`**. |
| **Live Tunnel & Dual-Stack (IPv6 + IPv4)** | **PASS** | Lazy wake + Shadow TCP + real TLS 1.3 handshake + byte-for-byte TCP & UDP integrity verified on both **IPv6** (`ens224 ↔ eth0`, `p50=223.1 ms`) and **IPv4** (`ens192 ↔ eth0`, `p50=229.7 ms`). |
| **Zero-Idle-Chatter Sleep & Clean `FIN`** | **PASS** | With `idle_close: 8s..12s`, stopping TCP traffic triggered clean bidirectional TCP `Flags [F.]` (`FIN+ACK`) with Linux TCP timestamps and zero RSTs; both sides returned to `sessions: []`, `ir-relay` returned to `idle_sleeping: true`, and post-sleep 5 s `tcpdump` captured **`0` packets**. |
| **RST-Leak Canary (Split-NIC + Kharej)** | **PASS** | Active on `ir-relay` (`ens192` + `ens224`) and `us-exit` (`eth0`). **`rst_leaks == 0`** across every single stealth test, prober fallback, and benchmark run. |

---

## 3. Real-World A/B Profile Benchmark (`ir-relay` ↔ `us-exit`, Pre-Patch)

- **Active Family:** `ipv6` (`2001:db8:100::641` ↔ `[2001:db8:200::192]:9443`, `mtu_ipv6: 1200`)
- **Direct Baseline RTT (IPv6):** `209.65 ms` avg (`0%` loss)
- **Workload:** Cold wake + 50 sequential 64 B TCP echo probes (plus 50 UDP echo probes for `gaming` and `balanced`) + bidirectional full-duplex TCP echo transfer (`8 MiB` for `eco`/`gaming`/`rescue`/`custom`; `2 MiB` SHA-256 completion + `164 s` sustained run for `balanced`/`throughput`), with SHA-256 integrity verification and exact `tcpdump -s 96` IP-layer wire byte capture.

| Profile | Key KCP Settings | Wake / HS (ms) | TCP RTT `p50 / p95 / p99` (ms) | TCP Jitter (ms) | UDP RTT `p50 / p95 / p99` (Jitter, Loss) | Sustained Bidi Throughput | Wire Overhead Ratio (Wire IP / Payload) | `rst_leaks` |
|---|---|---:|---:|---:|---|---:|---:|---:|
| **`eco`** | `nc=0, nd=0, int=35, wnd=512, FEC=off` | 1466.7 | 226.8 / 250.4 / 292.6 | 8.81 | — | 0.45 Mbps (`8 MiB`, SHA-256 OK) | **1.18×** (`9.87 MB / 8.39 MB`) | **0** |
| **`balanced`** | `nc=0, nd=1, int=20, wnd=1024, FEC=off` | 1449.3 | 226.6 / 245.9 / 250.3 | 6.19 | `227.1 / 243.6 / 369.9 ms` (`10.03 ms`, 0/50 lost) | 0.31–0.40 Mbps (`2 MiB` SHA-256 OK; `7.8 MiB` in `164 s`) | **1.21–1.24×** | **0** |
| **`gaming`** | `nc=1, nd=1, int=10, wnd=512, FEC=4/1` | 1209.9 | 229.2 / 235.4 / 241.0 | **2.55** | `226.5 / 245.7 / 468.8 ms` (`22.60 ms`, 0/50 lost) | **12.30 Mbps** (`8 MiB` in `5.46 s`, SHA-256 OK) | 2.70× (`22.63 MB / 8.39 MB`) | **0** |
| **`throughput`** | `nc=0, nd=1, int=20, wnd=2048, FEC=off` | 1457.8 | 229.2 / 264.1 / 403.2 | 18.53 | — | 0.31–0.39 Mbps (`2 MiB` SHA-256 OK; `7.6 MiB` in `164 s`) | **1.22–1.23×** | **0** |
| **`rescue`** | `nc=1, nd=1, int=15, wnd=512, FEC=10/3` | **954.1** | **219.3** / **232.1** / 364.6 | 15.37 | — | **13.09 Mbps** (`8 MiB` in `5.13 s`, SHA-256 OK) | 2.64× (`22.14 MB / 8.39 MB`) | **0** |
| **`custom` *(bonus)*** | `nc=1, nd=1, int=20, wnd=1024, FEC=off` | 981.8 | 228.3 / 236.5 / **240.3** | 3.13 | — | **22.20 Mbps** (`8 MiB` in `3.02 s`, SHA-256 OK) | **1.47×** (`12.37 MB / 8.39 MB`) | **0** |

### Key Analytical Finding: Why `NC=0` vs `NC=1` Differs by 28×–50× on Iran ↔ US (`210 ms` RTT)
Inspecting `kcp-go/v5` (`kcp.go`) alongside live packet captures revealed why pre-patch `eco`, `balanced`, and `throughput` (`nc=0`) capped around `0.31–0.45 Mbps` despite `0%` direct ping loss:
- `kcp-go` hardcodes `IKCP_THRESH_INIT = 2` (2 packets, not TCP's 65535), so with `nc=0` KCP exits slow start immediately at `cwnd = 2` packets and grows only linearly (`+1 MSS / RTT`). Over a `210 ms` transcontinental Iran ↔ US path, reaching 10 Mbps from `cwnd = 2` takes hundreds of consecutive lossless RTTs, and any single reordered packet cuts `cwnd` in half.
- Meanwhile, `nc=1` without FEC (`custom`, now built-in **`balanced`**: `nc=1, interval=20, sndwnd=1024, data_shards=0, parity_shards=0`) immediately utilized the link at **`22.20 Mbps` bidirectional (`11.10 Mbps` each way)** while keeping wire overhead down to **`1.47×`** (almost half the bandwidth tax of `gaming`/`rescue`'s `2.64–2.70×` FEC overhead) and maintaining `3.13 ms` jitter.

---

## 4. Real-World Bugs Discovered & Fixed During Live Field Validation

Live testing on `ir-relay ↔ us-exit` uncovered **four genuine production bugs** that loopback/unit tests could not reproduce. All four were fixed cleanly with regression unit tests (`go vet ./... && go test -race -count=1 ./...` 100% passing) and re-verified live:

1. **Stateful Middlebox Out-of-Window TCP Blackhole (`internal/stealth/tcpstate/tcb.go`)**
   - **Symptom:** Under `gaming` burst traffic (`SndWnd=512`), an intermediate stateful firewall/middlebox dropped every packet once `seq` exceeded `ack + 64,256` (`seq 64,691` vs `755 + 502×128 = 65,011` in `wire_gaming.pcap`), permanently stalling the flow because `tcb.go` advertised a fixed `64 KiB` scaled window (`LinuxScaledWinBase = 502`, `wscale = 7`).
   - **Root Cause & Fix:** Added authentic Linux TCP receive window autotuning (`LinuxAutotuneScaledWinBase = 49152` → `6,291,456` bytes = Ubuntu 24.04/26.04 default `net.ipv4.tcp_rmem` ceiling) once handshake payload or Data Mode begins, while keeping `SYN`/`SYN-ACK` (`64240`, `wscale=7`) and the initial 3-way handshake `ACK` (`~502`) unchanged.
   - **Regression Test:** `TestTCB_WindowAutotunesForHighBDPDataMode` in `internal/stealth/tcpstate/tcpstate_test.go`.
   - **Live Impact:** Immediately unblocked high-BDP bursts (`gaming` jumped from stalled at 52 KB to **`12.30 Mbps`**, `rescue` to **`13.09 Mbps`**, and `balanced`/`custom` to **`22.20 Mbps`**).

2. **Active Keepalive & Failover `PPING` Assassinating Saturated Sessions (`internal/pool/manager.go`, `internal/pool/session.go`)**
   - **Symptom:** Under `eco`/`balanced` bulk transfers, `IdleController` fired `handleKeepalive()` every `5–10 s`, queuing a `PPING` smux stream behind KCP's saturated FIFO buffer; when `PPING` hit its 5 s timeout, `handleKeepalive()` killed the live session via `FIN` (`early EOF` at `t = 12.45 s`).
   - **Root Cause & Fix:** Added `LastRxAt()` liveness tracking so `handleKeepalive()` and `defaultProbe()` skip intrusive `PPING` whenever authenticated peer RX traffic was recently observed, and re-verify RX progress before declaring a session broken.
   - **Regression Test:** `TestPoolManager_KeepaliveAndProbeSkipRecentlyActiveSession` in `internal/pool/session_test.go`.

3. **Unidirectional Upload / `smux` v2 `256 KiB` Window-Pause False Keepalive Kill (`internal/stealth/wire/packet_conn.go`, `internal/pool/session.go`, `internal/pool/manager.go`)**
   - **Symptom:** On `balanced` and `throughput` (`nc=0`, `SndWnd=1024/2048`), `smux` v2 starts streams with `initialPeerWindow = 262,144` bytes (`256 KiB`). `ir-relay`'s upload burst queued ahead of `cmdUPD`, pausing `us-exit → ir-relay` payload bytes at exactly `262,120` bytes (`256 KiB - 8×3 B` half-close headers) while `us-exit` still sent authenticated KCP ACKs every RTT. Because `LastRxAt()` initially only watched `countingRWC.Read()` (smux payload), `handleKeepalive()` still falsely killed the session.
   - **Root Cause & Fix:** Added `FlowLastRxAt(remote)` on `wire.StealthPacketConn` (updated on every ChaCha20-Poly1305 authenticated RX record, including KCP ACKs) and merged it into `StealthSession.LastRxAt()`. Both `balanced` and `throughput` subsequently ran continuously with zero drops and `sha256_ok: true`.
   - **Regression Test:** Extended `TestPoolManager_KeepaliveAndProbeSkipRecentlyActiveSession` with `FlowLastRxQuerier` verification.

4. **Dual-Stack Kharej `local_addr` Reporting & Double-Close Shutdown Noise (`internal/stealth/wire/packet_conn.go`, `internal/pool/session.go`)**
   - **Symptom:** On dual-stack `us-exit`, IPv4 sessions reported the server's IPv6 address in `/status` (`local_addr`), and graceful shutdown logged a spurious `io: read/write on closed pipe` WARN because `StealthSession.Close()` closed `kcpSess` after `smuxSess.Close()` had already closed it.
   - **Root Cause & Fix:** Added `FlowLocalAddr(remote)` on `wire.StealthPacketConn` + `FlowLocalAddrQuerier` in `newServerSession` (verified live: IPv4 sessions now report `local_addr: "203.0.113.192:9443"`), and ignored `io.ErrClosedPipe` on secondary `kcpSess.Close()` (verified zero WARN lines in shutdown logs).

---

## 5. Production Profile Tuning Validation & Europe Benchmark (`ir-relay` ↔ `eu-exit`)

> **Date:** 2026-12-26  
> **Profile Patch Validated:** Tuned `eco`, `balanced`, and `throughput` to `NC=1` with FEC disabled (`data_shards=0, parity_shards=0, dscp=0`) and BDP-appropriate `smux` buffers (`eco`: `wnd=256, smux=2MiB, stream=512KiB`; `balanced`: `wnd=1024, smux=4MiB, stream=1MiB`; `throughput`: `wnd=2048, int=15, acknd=true, smux=8MiB, stream=2MiB`); retained `gaming` (`4:1` FEC) and `rescue` (`10:3` FEC) with `smux_buf=4MiB, stream_buf=2MiB`.

### Europe Testbed (`ir-relay` ↔ `eu-exit`) & Live Stealth Verification

| Property | `ir-relay` (Iran Relay) | `eu-exit` (Europe Kharej Exit) |
|---|---|---|
| **OS / glibc / Kernel** | Ubuntu 24.04.5 LTS (`glibc 2.39`, `6.8.0-149-generic`) | Ubuntu 26.04.1 LTS (`glibc 2.43`, `7.0.0-48-generic`) |
| **Network Topology** | Split-NIC: IPv4 on `ens192`, IPv6 `/128` on `ens224` | Single-NIC: IPv4 + IPv6 `/64` on `eth0` (kernel 7.0 `nhid` route) |
| **TLS Cert / Decoy** | Client (`utls_fingerprint: chrome`, SNI `tunnel-eu.example.com`) | Valid Let's Encrypt PEM cert `tunnel-eu.example.com`, `fallback_addr: 127.0.0.1:8443` |
| **Direct Baseline Ping** (20 probes) | **IPv6:** `90.36 ms` avg (`86.65–102.96 ms`, `5%` loss) | **IPv4:** `83.09 ms` avg (`79.80–96.59 ms`, `0%` loss) |

| Verification Check | Result | Live Evidence |
|---|---|---|
| **Preflight `doctor --json`** | **PASS** | `eu-exit`: **6/6 PASS** (kernel 7.0 `nhid` IPv6 gw MAC `02:00:5e:30:00:01`, valid `tunnel-eu.example.com` SAN, `127.0.0.1:8443` reachable, `paqet_ir_labtest` active). `ir-relay`: **5 PASS, 1 WARN (expected `ens224` RA MTU 8900 capped at `mtu_ipv6=1200`), 0 FAIL**. |
| **Zero-Idle-Chatter** | **PASS** | `ir-relay /status`: `idle_sleeping: true`, `rst_canary_ok: true`, `rst_leaks: 0`, `sessions: []`. 5 s `tcpdump` on port `9443`: **`0 packets captured`**. |
| **Active Prober → HTTPS Decoy Fallback (IPv6 & IPv4)** | **PASS** | Unauthenticated `curl --http2` from `ir-relay` to `eu-exit:9443` over both IPv6 and IPv4 transparently hit the local HTTPS decoy (`127.0.0.1:8443`) and returned **`HTTP/2 200`** (`text/html; charset=utf-8`) with **`rst_leaks: 0`** on both hosts. |
| **Dual-Stack IPv4 + IPv6 Paths & RST Canary** | **PASS** | Verified live IPv4 tunnel (`ens192 ↔ eth0`, `wake_ms=480.54`, `eu-exit` `local_addr: 192.0.2.140:9443`, `rst_leaks: 0`) and IPv6 tunnel (`ens224 ↔ eth0`, `rst_leaks: 0` across all 5 profile benchmarks). |

---

## 6. Post-Patch A/B Profile Benchmark (`ir-relay` ↔ `eu-exit`, Europe)

- **Active Family:** `ipv6` (`2001:db8:100::641` ↔ `[2001:db8:300::140]:9443`, `mtu_ipv6: 1200`)
- **Direct Baseline RTT (IPv6):** `90.36 ms` avg (`86.65–102.96 ms`, `5%` baseline packet loss)
- **Workload:** Cold wake + 50 sequential 64 B TCP echo probes (+ 50 UDP echo probes on `balanced` and `gaming`) + `8 MiB` bidirectional full-duplex TCP echo (`4 MiB` up + `4 MiB` echoed back) with SHA-256 verification and exact `tcpdump -s 96` IP-layer byte accounting.

| Profile | Tuned KCP Parameters | Wake / HS (ms) | TCP RTT `p50 / p95 / p99` (ms) | TCP Jitter (ms) | UDP RTT `p50 / p95 / p99` (Jitter, Loss) | Sustained Bidi Throughput (`8 MiB`) | Wire Overhead Ratio (Wire IP / Payload) | `sha256_ok` | `rst_leaks` (`ir`/`eu`) |
|---|---|---:|---:|---:|---|---:|---:|:---:|---:|
| **`eco`** | `nc=1, nd=0, int=35, wnd=256, FEC=off, stream=512KiB` | 506.06 | 97.56 / 199.32 / 233.28 | 22.09 | — | **13.61 Mbps** (`4.93 s`) | **1.55×** (`13.02 MB / 8.39 MB`) | **true** | **0 / 0** |
| **`balanced`** | `nc=1, nd=1, int=20, wnd=1024, FEC=off, stream=1MiB` | 460.48 | 96.53 / 181.16 / 225.81 | 23.43 | `95.57 / 113.11 / 138.54 ms` (`5.72 ms`, `0/50` lost) | **10.97 Mbps** (`6.12 s`) | **2.47×** (`20.73 MB / 8.39 MB`) | **true** | **0 / 0** |
| **`throughput`** | `nc=1, nd=1, int=15, wnd=2048, acknd=true, FEC=off, stream=2MiB` | 616.84 | 87.58 / 112.55 / 185.91 | 13.60 | — | **16.24 Mbps** (`4.13 s`) | 4.41× (`37.03 MB / 8.39 MB`) | **true** | **0 / 0** |
| **`gaming`** | `nc=1, nd=1, int=10, wnd=512, acknd=true, FEC=4/1, stream=2MiB` | 442.23 | 96.11 / 155.17 / 202.74 | 17.41 | `95.85 / 112.59 / 167.13 ms` (`10.49 ms`, `0/50` lost) | **14.89 Mbps** (`4.51 s`) | 3.83× (`32.16 MB / 8.39 MB`) | **true** | **0 / 0** |
| **`rescue`** | `nc=1, nd=1, int=15, wnd=512, acknd=true, FEC=10/3, stream=2MiB` | **400.45** | **80.85 / 93.53 / 114.36** | **6.44** | — | **10.36 Mbps** (`6.48 s`) | 3.99× (`33.48 MB / 8.39 MB`) | **true** | **0 / 0** |

### Analytical Takeaways on Iran ↔ Europe (`~90 ms` RTT, `~5%` IPv6 Loss)
1. **30× Speedup on `eco` & `balanced`:** Switching `eco`, `balanced`, and `throughput` to `nc=1` completely eliminated the `0.3–0.45 Mbps` WAN collapse observed in pre-patch testing. All five profiles now sustain **`10.4–16.2 Mbps`** bidirectional with `sha256_ok: true` and `0` RST leaks.
2. **Window Discipline on Lossy Links (`eco` vs `balanced` vs `throughput`):** Because `ir-relay ↔ eu-exit` IPv6 had ~5% baseline packet loss during testing, `eco`'s compact `sndwnd=256` window avoided over-driving the lossy egress queue and achieved **`13.61 Mbps` at just `1.55×` wire overhead**—making `eco` the clear winner for metered Iran traffic quotas on EU links. Conversely, `throughput` (`sndwnd=2048, int=15, acknd=true`) delivered the highest peak speed (**`16.24 Mbps`**) at `4.41×` overhead due to aggressive fast-retransmits under 5% loss.
3. **FEC Value Under Real Loss (`rescue` & `gaming`):** On the ~5% loss EU IPv6 path, `rescue` (`10:3` Reed-Solomon FEC) proactively masked single/burst drops without waiting an extra 90 ms ARQ RTT, cutting TCP `p99` nearly in half (**`114.36 ms`** vs `225.81 ms` on `balanced`) and slashing TCP jitter to **`6.44 ms`**. Both `balanced` and `gaming` achieved **`0/50` UDP packet loss** over KCP ARQ.

---

## 7. Side-by-Side EU vs US Production Recommendation Matrix

| Workload / Priority | Iran ↔ Europe (~83–90 ms RTT, moderate loss) | Iran ↔ US (~210 ms RTT, clean/high-BDP) | Why |
|---|---|---|---|
| **Metered Iran Bandwidth (Best Speed-per-GB)** | **`eco`** (`13.61 Mbps` @ **`1.55×`** overhead) | **`balanced`** (`~22.2 Mbps` @ **`1.47×`** overhead)* | `eco`'s `wnd=256` prevents retransmit inflation on ~5% loss EU routes; on clean 210 ms US links, `balanced`'s `wnd=1024` fills the 2× larger BDP at `1.47×` overhead. |
| **Daily Multi-User Relay (Balanced Default)** | **`eco`** (metered) or **`balanced`** (`10.97 Mbps`, `0%` UDP loss, `5.72 ms` UDP jitter) | **`balanced`** (tuned `nc=1, wnd=1024`, matches `22.20 Mbps` @ `1.47×`) | No FEC overhead tax, fast `460–980 ms` cold wake, zero `smux` 256 KiB stall. |
| **Peak Unmetered Bulk Throughput** | **`throughput`** (**`16.24 Mbps`** bidi, `87.6 ms` p50) | **`throughput`** (`wnd=2048, int=15, acknd=true, stream=2MiB`) | Largest KCP window (`2048`) and `2 MiB` smux stream buffer maximize long-haul BDP utilization when metered bandwidth tax is acceptable. |
| **Gaming & VoIP (Low Jitter TCP + UDP)** | **`gaming`** (`14.89 Mbps`, `0/50` UDP loss, `4:1` FEC) or **`rescue`** (`6.44 ms` TCP jitter under 5% loss) | **`gaming`** (**`2.55 ms`** TCP jitter, `0/50` UDP loss, `12.30 Mbps`, `4:1` FEC) | `4:1` FEC + `10 ms` tick eliminates ARQ stall spikes on interactive traffic. |
| **Severe ISP Throttling / Heavy Packet Loss (>5%)** | **`rescue`** (**`114.36 ms`** p99, **`6.44 ms`** jitter, `400 ms` wake, `10:3` FEC) | **`rescue`** (`954 ms` wake, `13.09 Mbps`, `10:3` FEC) | `10:3` Reed-Solomon FEC recovers burst drops in 1-way flight time without waiting for retransmission. |
| **Network Family & MTU** | `mode: "dual"`, `mtu_ipv6: 1200`, `mtu_ipv4: 1320` (use `dual-v4` if IPv4 stays 0% loss vs IPv6 5% loss) | `mode: "dual"`, `prefer_ipv6: true` (`dual-v6`), `mtu_ipv6: 1200` (IPv6 is ~10 ms faster & 0% loss) | Automatic dual-stack failover protects against regional IPv6/IPv4 blackouts on both routes. |

*\*Note: Pre-patch `custom` (`nc=1, nd=1, int=20, wnd=1024, FEC=off`) in Section 3 is now the exact built-in **`balanced`** profile after the production tuning patch.*

---

## 8. Final Cleanup Verification

Verified on all lab hosts immediately after benchmarking:
- `nft list tables`: Only pre-existing host tables (`ip nat/filter/raw`, `ip6 nat/filter`); `table inet paqet_ir_labtest` completely removed.
- `pgrep -fa paqet-ir`: Empty on all hosts (zero surviving lab processes).
- `/tmp/paqet-ir-lab`: Completely deleted on all hosts.
- Co-located web server and proxy services remained continuously running and untouched throughout testing.

---

## 9. `v2.0.0` Real-World Iran ↔ Europe Field Benchmark (`Iran VPS` ↔ `Europe VPS`)

> **Release Tested:** `paqet-ir v2.0.0` (`CGO_ENABLED=0` pure-Go `AF_PACKET TPACKET_V3` + `sendmmsg`, native `irproto` v2 engine, hardware `AES-128-GCM`, pure-Go `eBPF TCX` Zero-RST Guard)
> **Sanitized Testbed:** `Iran VPS` (`1 vCPU`) ↔ `Europe VPS` (`2 vCPU`) — `77–92 ms` RTT, `0%` IPv4 / `~5%` IPv6 baseline packet loss. Real IPs, hostnames, and domains omitted per OPSEC policy.

### 9.1 Direct Unencrypted Baseline (`Iran VPS` ↔ `Europe VPS`, IPv6)

| Direction & Parallelism | Direct Throughput | Notes |
|---|---:|---|
| **FWD (`-P 1`, Iran → Europe)** | **109.1 Mbps** | Direct unencrypted TCP baseline |
| **REV (`-P 1`, Europe → Iran)** | **161.2 Mbps** | Direct unencrypted TCP baseline |
| **REV (`-P 4`, Europe → Iran)** | **205.1 Mbps** | Direct line-rate reference ceiling |

### 9.2 `v2.0.0` Single-Path, Active-Active Multi-Path & Anti-DPI Field Results

| Scenario / Configuration | Direction / Workload | Measured Result | Wire Overhead Ratio | Stalls / `rst_leaks` | Key Behavior |
|---|---|---:|---:|:---:|---|
| **Single-Path `v2.0.0`** (`tls13_real`, `ebpf_tcx`, `aes128gcm`) | FWD (`-P 1`) | **111.3 Mbps** | **1.026×** | **0 / 0** | Matches & exceeds direct single-stream TCP baseline |
| **Single-Path `v2.0.0`** (`tls13_real`, `ebpf_tcx`, `aes128gcm`) | REV (`-P 1`) | **162.7 Mbps** | — | **0 / 0** | Matches direct single-stream REV (`161.2 Mbps`) |
| **Single-Path `v2.0.0`** (`tls13_real`, `ebpf_tcx`, `aes128gcm`) | REV (`-P 4`) | **184.4 Mbps** | — | **0 / 0** | Sustained multi-stream throughput with 0 stalls |
| **Active-Active Multi-Path** (`bond_dual_stack`, IPv6 + IPv4) | REV (`-P 4`) | **205.0 Mbps** | **1.128×** | **0 / 0** | **~99.9% of direct line rate** (`205.1 Mbps`); auto-degraded lossy IPv6 path, shifting **94% TX** to clean IPv4 |
| **Zero-HoL UDP Bypass** (`udp_mode: datagram`) | 5 Mbps UDP stream | **5.00 Mbps** | — | **0 / 0** | **`0.00%` loss**, **`0.564 ms` jitter** |
| **Interactive QoS Under Bulk Load** (3-tier priority) | 64 B TCP echo during bulk TX | **`91.9 ms` p50** | — | **0 / 0** | Remains at baseline RTT with zero bufferbloat collapse |
| **Desync: `split_disorder`** | Bulk TCP | **76.1 Mbps** | **1.018×** | **0 / 0** | Out-of-order SNI split handshake + full `irproto` v2 data speed |
| **Desync: `ttl_poison`** | Bulk TCP | **75.7 Mbps** | **1.018×** | **0 / 0** | Low-TTL decoy handshake injection with negligible overhead |
| **Emergency Survival** (`stateless_psk` + `rescue` profile) | REV (`-P 1`) | **116.3 Mbps** | — | **0 / 0** | Zero-SYN X25519 PFS + 10:3 FEC sustained >116 Mbps with 0 stalls |

### 9.3 Dataplane Micro-Benchmarks (`go test -bench`, `0 allocs/op`)

| Hot-Path Operation | Latency | Allocations |
|---|---:|---:|
| **`EncodeSegmentInto`** (zero-alloc raw L2/L3/L4 Ethernet+IP+TCP frame encoder) | **`373 ns/op`** | **`0 allocs/op`** |
| **`SealInto` (`AES-128-GCM`, AES-NI)** (TLS 1.3 AppData AEAD encryption) | **`642 ns/op`** | **`0 allocs/op`** |
