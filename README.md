<p align="center">
  <img src="assets/banner.svg" alt="paqet-ir — Stealth Raw-TCP / irproto v2 Server-to-Server Tunnel" width="100%" />
</p>

<h3 align="center">Stealth Raw-TCP / <code>irproto</code> v2 Tunnel Built for Iran ↔ Foreign Server Bridges</h3>

<p align="center">
  Pure-Go <code>AF_PACKET</code> (zero <code>libpcap</code>) · Native <code>irproto</code> v2 BBR/SACK/FEC · Multi-Path Striping · Anti-DPI Desync &amp; Auto-Puncher · <code>eBPF TCX</code> Zero-RST Guard
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F25C19?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27+" />
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20eBPF%20TCX%20%7C%20nftables-22C55E?style=flat-square&logo=linux&logoColor=white" alt="Platform: Linux | eBPF TCX | nftables" />
  <a href="https://github.com/lackofleak/paqet-ir/releases/latest"><img src="https://img.shields.io/badge/Release-v2.1.3-161B22?style=flat-square&labelColor=F25C19" alt="Release: v2.1.3" /></a>
</p>

<p align="center">
  <strong>🇬🇧 English</strong> &nbsp;·&nbsp; <a href="README.fa.md"><strong>🇮🇷 نسخه فارسی (Persian)</strong></a>
</p>

<p align="center">
  <a href="#whats-new-v2">What's New in v2.0.0</a> ·
  <a href="#overview">Overview</a> ·
  <a href="#comparison">vs Raw <code>paqet</code></a> ·
  <a href="#use-cases">When to Use</a> ·
  <a href="#quick-start">5-Min Quick Start</a> ·
  <a href="#connect-your-panel">Connect Panel</a> ·
  <a href="#dashboard-cli">TUI, Metrics &amp; CLI</a> ·
  <a href="#advanced-reference">Advanced Docs</a> ·
  <a href="#troubleshooting">Troubleshooting</a>
</p>

---

<a id="whats-new-v2"></a>
## What's New in `v2.0.0` (Major Architecture Upgrade)

`paqet-ir v2.0.0` is a ground-up dataplane, transport, and evasion overhaul delivering **~99.9% direct line-rate throughput** (`205.0 Mbps` on a real Iran ↔ Europe VPS route) in a single zero-dependency static binary:

* **Pure-Go `AF_PACKET` (`TPACKET_V3` + `sendmmsg`) & Zero-Alloc Codec:** Completely removes `cgo` and `libpcap-dev`. Ships as a single `CGO_ENABLED=0` static Linux binary with zero-allocation L2/L3/L4 encoding (`373 ns/op`, `0 allocs`).
* **Native `irproto` v2 Transport Engine (`transport.engine: v2`):** Replaces legacy KCP+smux overhead with a 6-byte base header, event-driven BBR delivery-rate pacing, 512-bit SACK, Adaptive XOR/Reed-Solomon FEC, 3-tier interactive QoS, OOO coalescing, and Drop-Before-ACK protection.
* **Hardware `AES-128-GCM` (AES-NI), Zero-HoL UDP Bypass & PLPMTUD:** Auto-selects hardware-accelerated `AES-128-GCM` (`stealth.cipher: auto`, `642 ns/op`, `0 allocs`) with `ChaCha20-Poly1305` fallback; routes UDP via zero-Head-of-Line unreliable datagrams (`transport.udp_mode: datagram`); adapts MTU dynamically with blackhole-proof **RFC 8899 PLPMTUD**.
* **Active-Active Multi-Path & Dual-Stack / IPv6 `/64` Striping:** Bonds IPv6 + IPv4 simultaneously (`network.multipath.bond_dual_stack`) or stripes across up to 4 source IPs inside an IPv6 `/64`, automatically degrading lossy paths and supporting emergency `redundant` replication.
* **Anti-ML-DPI Camouflage & Programmable Desync Engine:** Adds Adaptive Burst Record Coalescing, Smart Control PLD Padding, raw-packet `split_disorder`, `ttl_poison` (`ttl`/`badsum`), `custom_flags`, and a 5-step **Auto-Puncher** (`stealth.desync.strategy: auto`) that automatically probes and locks onto working DPI bypass techniques.
* **Pure-Go `eBPF TCX` Egress Zero-RST Guard:** Suppresses kernel TCP `RST` leaks directly at the Linux `>= 6.6` TCX hook (`CAP_BPF CAP_PERFMON`) with automatic fallback to isolated per-instance `nftables`.
* **Live Battle Telemetry, Prometheus `/metrics` & `doctor --evade`:** Real-time BtlBw, SRTT, loss, FEC, cipher, desync, and multi-path stats in `paqet-ir manage`, loopback-only Prometheus `GET /metrics`, and `paqet-ir doctor --evade` readiness audits.

> [!NOTE]
> **Upgrading from `v1.x`:** `v2.0.0` defaults both ends to `transport.engine: v2` and removes the `libpcap` runtime requirement. Upgrade **both** Iran and Foreign servers to `v2.0.0` together (or temporarily set `transport.engine: legacy_kcp` during a rolling migration). See [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md#9-v200-real-world-iran--europe-field-benchmark-iran-vps--europe-vps) for full field benchmarks.

---

<a id="overview"></a>
## Why `paqet-ir`?

Standard server-to-server tunnels (TCP, UDP, GRE, WireGuard) struggle on Iran ↔ Foreign routes: DPI throttles long-lived flows, stateful middleboxes drop `SYN` packets, and packet loss destroys throughput.

```text
Users ──▶ Iran Server (3x-ui / Marzban / Xray) ──▶ [ paqet-ir v2 Raw-TCP / irproto v2 ] ──▶ Foreign Server ──▶ Internet
```

* **What is upstream `paqet`?** [`hanselime/paqet`](https://github.com/hanselime/paqet) proved that sending KCP over **Raw TCP packets** (bypassing the Linux kernel TCP stack) evades stateful throttling. However, raw `paqet` is barebones: requires `libpcap`, has no TLS handshake, no survival under `SYN` drops, manual `iptables` rules, and manual YAML configs.
* **What does `paqet-ir` add?** It evolves raw-packet tunneling into a **production-grade Iran ↔ Foreign bridge**: pure-Go `AF_PACKET` + `irproto` v2 BBR transport, Active-Active multi-path bonding, real `uTLS` TLS 1.3 mimicry + zero-`SYN` `stateless_psk` fallback, programmable DPI desync/Auto-Puncher, `eBPF TCX` + `nftables` RST guard, guided pairing wizard, Prometheus `/metrics`, and a live TUI dashboard.

---

<a id="comparison"></a>
## How It Compares

| Capability | Standard Tunnels (WireGuard / GRE / TCP) | Upstream `paqet` (Raw) | `paqet-ir` `v2.0.0` |
| :--- | :--- | :--- | :--- |
| **Binary & Dataplane** | Kernel tunnel / UDP sockets | `cgo` + `libpcap` dependency | Pure-Go `CGO_ENABLED=0` static binary (`AF_PACKET TPACKET_V3` + `sendmmsg`) |
| **Transport Engine** | Kernel TCP/UDP (HoL & DPI throttled) | Raw KCP (`nc=0` stalls on high RTT) | Native `irproto` v2 (6B header, BBR pacing, 512-bit SACK, Adaptive FEC, 3-tier QoS, UDP datagram bypass) |
| **Multi-Path & Dual-Stack** | Single path or manual ECMP | Single path | Active-Active IPv6+IPv4 bonding & IPv6 `/64` striping + auto high-loss degradation |
| **DPI & Desync Defense** | Fingerprinted or throttled quickly | Raw KCP frames (no TLS handshake) | Real `uTLS` TLS 1.3 + HTTPS decoy + burst coalescing + `split_disorder`/`ttl_poison`/Auto-Puncher |
| **Under `SYN` Block / Drop** | Fails immediately | Breaks or stalls | Auto-switches to zero-`SYN` `stateless_psk` (`X25519` PFS) |
| **Kernel `RST` Leak Protection** | N/A or manual | Manual `iptables` (risky on Docker/SSH) | Pure-Go `eBPF TCX` egress guard (auto-fallback to isolated `nftables`) + live RST canary |
| **Operations & Observability** | Manual scripts | None | `paqet-ir init` pairing wizard, `manage` live battle TUI, Prometheus `/metrics`, `doctor --evade` |

---

<a id="use-cases"></a>
## Is `paqet-ir` Right for You?

> [!IMPORTANT]
> **Static Public IPs Required on Both Ends.** Because `paqet-ir` bypasses the kernel TCP stack and locks `eBPF TCX`/`nftables` + `BPF` rules to exact peer IPs, both servers must have **static public IPv4 and/or static IPv6 addresses**.

* ✅ **Use it if:** You run an Iran Linux VPS and one or more Foreign Linux VPSs with static public IPs and want a stealth, high-throughput encrypted loopback bridge for `3x-ui`, `Marzban`, `Xray`, `sing-box`, or any TCP/UDP backend.
* ❌ **Do NOT use it if:** You want to connect directly from a phone or laptop behind home NAT / mobile CGNAT / carrier SYN-Proxies, or if your server only has a dynamic IP.

---

<a id="quick-start"></a>
## 5-Minute Quick Start

**Requirements:** Two Linux servers (Ubuntu 24.04 / 26.04 recommended; kernel `>= 6.6` enables pure-Go `eBPF TCX`, older kernels automatically use isolated `nftables`) with `root` access and static public IPs. **No `libpcap` or external libraries required.**
*(Have a TLS cert on your Foreign server? Use the default `auto` mode. No cert yet? Pick `stateless_psk` in the wizard and start immediately with zero certificates.)*

### 1. Install on Both Servers

Run on your **Foreign** server (and on your **Iran** server if GitHub is reachable):

```bash
curl -fsSL https://raw.githubusercontent.com/lackofleak/paqet-ir/main/scripts/install.sh -o install.sh
sudo bash install.sh --from-release lackofleak/paqet-ir --version v2.1.3
```

This verifies the `SHA-256` checksum, installs the standalone pure-Go static binary at `/usr/local/bin/paqet-ir` (**zero `libpcap` dependency**), and registers the hardened `paqet-ir@.service` systemd unit (with `CAP_NET_RAW CAP_NET_ADMIN CAP_BPF CAP_PERFMON`).

<details>
<summary><strong>GitHub blocked on your Iran server?</strong> Install offline in 30 seconds</summary>

Download `paqet-ir-linux-amd64`, `paqet-ir-linux-amd64.sha256`, and `install.sh` from the [v2.1.3 Release](https://github.com/lackofleak/paqet-ir/releases/tag/v2.1.3) on your Foreign server, copy them to your Iran server via `scp`, then run:

```bash
cd /tmp
sha256sum -c paqet-ir-linux-amd64.sha256
sudo bash /tmp/install.sh --binary /tmp/paqet-ir-linux-amd64
```

</details>

### 2. Pair the Two Servers with the Interactive Wizard

Always start on your **Foreign** server first — `paqet-ir init` launches an interactive TUI wizard (arrow/`j`/`k` + `1..9` quick-select keys, `Esc` to go back, inline field explanations, bare-port shortcuts like `28001` → `127.0.0.1:28001`, live port collision checks, a Review card with overwrite protection, and an optional direct `systemctl enable --now` prompt at the end). Use `--plain` for the numbered text fallback or `--no-start` to skip service activation.

> [!TIP]
> Need a full port map diagram, every field's validation rule, or advanced v2 options? See the complete **[Setup Wizard & Uninstall Guide (`docs/SETUP_GUIDE.md`)](docs/SETUP_GUIDE.md)**.

1. **On your Foreign server:**
   ```bash
   sudo paqet-ir init
   ```
   Choose role **`kharej`**, pick an instance name (e.g. **`edge-eu`**), choose stealth mode (**`auto`** recommended, or **`stateless_psk`** without a cert), set your allowed local backend port (e.g. `28001` → `127.0.0.1:28001`), and enter your Iran server's IP.
   Confirm the Review card, optionally let the wizard enable & start `paqet-ir@edge-eu.service`, and copy the printed **`paqet-ir://...`** token.

2. **On your Iran server:**
   ```bash
   sudo paqet-ir init
   ```
   Choose role **`iran`**, paste the **`paqet-ir://...`** token (auto-fills peer IPs, port, PSK, SNI, MTU with Min-MTU Safeguard, and profile), and map your local loopback forward: **`18001` → `28001`** (`127.0.0.1:18001` → `127.0.0.1:28001`).

3. **Verify or start the tunnel on BOTH servers** *(if you skipped the wizard's start prompt or passed `--no-start`)*:
   ```bash
   sudo systemctl enable --now paqet-ir@edge-eu.service
   ```
   *(Systemd automatically configures the `eBPF TCX` or isolated `nftables` RST guard before starting and cleans up on stop.)*

### 3. Verify Tunnel Health & Evasion Readiness

```bash
sudo paqet-ir manage          # Launch live battle telemetry TUI
# or check from CLI:
sudo paqet-ir status edge-eu
sudo paqet-ir doctor --evade  # Audit AF_PACKET, AES-NI, eBPF TCX, desync & multi-path readiness
```

Confirm **`Health: OK`** and **`RST Leaks: 0`** (`RST:0`), meaning the tunnel is live and the Linux kernel is leaking zero stray `RST` packets.

<a id="connect-your-panel"></a>
### 4. Connect Your Panel (`3x-ui` / `Marzban` / `Xray` / `sing-box`)

Think of `paqet-ir` as a private encrypted cable between two loopback ports:

> **Send traffic from your Iran panel to `127.0.0.1:18001` — `paqet-ir` delivers it transparently to `127.0.0.1:28001` on your Foreign server.**

Since `paqet-ir` already encrypts the entire wire with hardware-accelerated `AES-128-GCM` (or `ChaCha20-Poly1305`), use plain `TCP` (`security: none`) on the loopback hop to avoid double-encryption overhead:

```jsonc
// 1) Foreign Server Inbound (Xray / 3x-ui / Marzban) — bound ONLY to 127.0.0.1:28001
{
  "tag": "paqet-in",
  "listen": "127.0.0.1",
  "port": 28001,
  "protocol": "vless",
  "settings": { "clients": [{ "id": "11111111-2222-3333-4444-555555555555" }], "decryption": "none" },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

```jsonc
// 2) Iran Server Outbound (Xray / 3x-ui / Marzban) — dials 127.0.0.1:18001
{
  "tag": "paqet-out",
  "protocol": "vless",
  "settings": {
    "vnext": [{ "address": "127.0.0.1", "port": 18001, "users": [{ "id": "11111111-2222-3333-4444-555555555555", "encryption": "none" }] }]
  },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

> [!TIP]
> `paqet-ir` is completely backend-agnostic — the exact same loopback forwarding works for `sing-box`, SSH jump hosts, or any TCP/UDP service (with zero-HoL UDP datagram bypass enabled by default).

---

<a id="dashboard-cli"></a>
## Live Battle TUI, Prometheus `/metrics` & CLI

Run `sudo paqet-ir manage` over SSH to monitor all tunnels with live `v2.0.0` battle telemetry (engine, cipher, `eBPF TCX`/`nftables` guard, active desync strategy, BtlBw, SRTT, loss, FEC ratio, multi-path health), switch stealth modes, profiles, or IPv4/IPv6 preferences, inspect pairing tokens, run `doctor`, and follow logs with single-key shortcuts:

<p align="center">
  <img src="assets/tui-preview.svg" alt="paqet-ir manage interactive TUI dashboard" width="100%" />
</p>

For scripting, monitoring, or quick checks, every operation is also available via CLI and loopback HTTP endpoints (`GET /status`, `GET /healthz`, and Prometheus `GET /metrics` on `status.listen`, e.g. `http://127.0.0.1:19101/metrics`):

<p align="center">
  <img src="assets/cli-preview.svg" alt="paqet-ir list and status CLI preview" width="100%" />
</p>

| Command | Purpose |
| :--- | :--- |
| `sudo paqet-ir init [--plain] [--no-start]` | Launch interactive TUI setup wizard (or numbered text fallback) for Kharej/Iran; see [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md) |
| `sudo paqet-ir manage` | Open the interactive full-screen TUI dashboard with live battle telemetry |
| `sudo paqet-ir list` | List all configured instances and live health summary |
| `sudo paqet-ir status <name> [--watch\|--json]` | Inspect live status, BtlBw, SRTT, cipher, desync, multi-path & RST counters |
| `sudo paqet-ir profile <name> <profile>` | Switch transport profile (`eco`, `balanced`, `throughput`, `gaming`, `rescue`) |
| `sudo paqet-ir mode <name> <mode>` | Switch stealth mode (`auto`, `tls13_real`, `stateless_psk`) |
| `sudo paqet-ir family <name> <dual-v6\|dual-v4\|ipv6\|ipv4>` | Change IP family preference |
| `sudo paqet-ir doctor -c <config> [--live] [--evade]` | Validate config, MTU, firewall, live peer reachability & evasion readiness |
| `sudo paqet-ir doctor --evade` | Host-level check for `AF_PACKET`, AES-NI, `eBPF TCX`, desync & multi-path |
| `curl -s http://127.0.0.1:19101/metrics` | Scrape loopback-only Prometheus telemetry (`paqet_ir_*` metrics) |
| `sudo paqet-ir remove <name>` | Remove a **single tunnel** (stops its service, removes its firewall guard, deletes its YAML) |
| `sudo paqet-ir uninstall [--dry-run] [--purge] [-y]` | **Full surgical host removal** (stops all instances & orphans, deletes only `paqet_ir_*`/`PAQET_IR_*` rules, template unit, state & binary; keeps `/etc/paqet-ir` unless `--purge`) |

---

<a id="advanced-reference"></a>
## Deep Dive & Reference

<details>
<summary><strong>1. Architecture &amp; <code>auto</code> Fallback Flow (Mermaid)</strong></summary>

#### End-to-End Topology (`v2.0.0`)

```mermaid
flowchart LR
    U["End Users<br/>(VLESS / Reality / Trojan / SSH)"] --> IR_BE["Iran Server Backend<br/>(Xray / 3x-ui / Marzban / sing-box)"]
    IR_BE -- "127.0.0.1:18001<br/>(Loopback TCP / UDP)" --> IR_P["paqet-ir v2 (role: iran)<br/>irproto v2 (BBR/SACK/FEC/QoS)<br/>AF_PACKET TPACKET_V3 + Desync<br/>eBPF TCX / nftables RST Guard"]
    IR_P == "Raw TCP / irproto v2 Wire<br/>TLS 1.3 AppData (AES-128-GCM / ChaCha20)<br/>Active-Active Multi-Path (IPv6 + IPv4)" ==> KH_P["paqet-ir v2 (role: kharej)<br/>Pre-TLS Auth + Fail-Closed Allowlist<br/>AF_PACKET TPACKET_V3<br/>eBPF TCX / nftables RST Guard"]
    KH_P -- "127.0.0.1:28001<br/>(Loopback TCP / UDP)" --> KH_BE["Foreign Server Backend<br/>(Xray / sing-box / SSH / Any)"]
    KH_BE --> NET["Open Internet"]
    PROBE["Active Prober / Scanner"] -. "Unauthenticated TLS" .-> KH_P
    KH_P -. "Transparent Relay<br/>(fallback_addr)" .-> DECOY["Local HTTPS Decoy<br/>(Nginx / Caddy)"]
```

#### Automatic Fallback Under `SYN` Drops (`stealth.mode: auto`)

```mermaid
flowchart TD
    START["New Tunnel Session<br/>(stealth.mode: auto)"] --> TRY_TLS["Try tls13_real<br/>Shadow TCP SYN + uTLS ClientHello<br/>(+ optional Desync / Auto-Puncher)<br/>+ Masked SessionID HMAC"]
    TRY_TLS --> CHECK{"Handshake<br/>Succeeded?"}
    CHECK -- "Yes" --> TLS_DATA["Active: tls13_real<br/>ExportKeyingMaterial -> AES-128-GCM / ChaCha20<br/>irproto v2 Data Mode (BBR + SACK + PLPMTUD)"]
    CHECK -- "No (SYN / ClientHello dropped)" --> FRESH["Close attempt & allocate<br/>fresh ephemeral source port"]
    FRESH --> FALLBACK["Fallback: stateless_psk (Zero-SYN)<br/>TLS AppData Init + Ephemeral X25519 C_pub<br/>Server Confirm S_pub -> HKDF-SHA256 PFS"]
    FALLBACK --> PSK_DATA["Active: stateless_psk<br/>Sticky cooldown (0 SYN emitted)<br/>Periodic tls13_real recovery probe on rotation"]
```

</details>

<details>
<summary><strong>2. Stealth Modes, Desync Engine, Multi-Path &amp; Transport Profiles</strong></summary>

#### Stealth Modes (`stealth.mode`) &amp; Cipher (`stealth.cipher`)

| Mode | Handshake | Key Exchange &amp; Cipher (`stealth.cipher: auto`) | Active Probe Handling |
| :--- | :--- | :--- | :--- |
| **`tls13_real`** | Shadow TCP + real `uTLS` TLS 1.3 | TLS 1.3 `ExportKeyingMaterial` → `AES-128-GCM` (AES-NI) or `ChaCha20-Poly1305` | Transparent relay to local HTTPS decoy (`fallback_addr`) |
| **`stateless_psk`** | Zero-`SYN`, zero-`ClientHello` inside TLS AppData | Ephemeral **X25519 PFS** + `PSK` (`HKDF-SHA256`) → `AES-128-GCM` / `ChaCha20-Poly1305` | Constant-time MAC verification; silent drop (0 reply bytes) |
| **`auto`** *(default)* | Tries `tls13_real`, falls back to `stateless_psk` | Matches active mode (PFS in both) | Decoy relay for TLS probes; silent drop for noise |

#### Programmable Desync Engine (`stealth.desync.strategy`)

| Strategy | Behavior |
| :--- | :--- |
| **`none`** *(default)* | Standard Shadow TCP + TLS 1.3 handshake (lowest overhead on clean routes) |
| **`auto`** | 5-step **Auto-Puncher** — automatically escalates through clean → `split_disorder` → `ttl_poison` (`ttl`) → `ttl_poison` (`badsum`) → `stateless_psk` and caches the winning strategy |
| **`split_disorder`** | Splits ClientHello at SNI offset and transmits segments out-of-order to defeat stateless DPI reassembly |
| **`ttl_poison`** | Injects decoy ClientHello with low TTL (`poison_mode: ttl`) or invalid TCP checksum (`poison_mode: badsum`) before the real handshake |
| **`custom_flags`** | Applies custom TCP flag schedule (`flag_schedule`, e.g. `["PA", "A", "FPA", "PA+ECE"]`) |

#### Active-Active Multi-Path (`network.multipath`)

* **`mode: "auto"` / `"stripe"`:** Stripes `irproto` v2 traffic across dual-stack IPv6 + IPv4 (`bond_dual_stack: true`) and/or up to `ipv6_stripes: 4` source addresses from `ipv6_rotation_cidr`. Automatically detects and degrades high-loss paths (shifting TX weight to clean paths).
* **`mode: "redundant"`:** Duplicates critical packets across active subflows for extreme packet-loss survival.

#### Transport Profiles (`transport.profile`, with `transport.engine: v2`)

> Match the profile on **both** servers whenever using FEC (`gaming` or `rescue`). Live `v2.0.0` field benchmarks are documented in [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md).

| Profile | Engine Tuning (`irproto` v2) | Adaptive FEC | Stream / Window Target | Best For |
| :--- | :--- | :---: | :---: | :--- |
| **`eco`** | BBR pacing, conservative window | Off | `2 MiB` / `512 KiB` | Metered Iran VPS bandwidth; minimizes wire overhead (`~1.02×`) |
| **`balanced`** *(default)* | BBR delivery-rate pacing, 512-bit SACK, 3-tier QoS | Adaptive | `4 MiB` / `1 MiB` | General daily multi-user workloads |
| **`throughput`** | High-BDP BBR window + PLPMTUD | Off | `8 MiB` / `2 MiB` | Unmetered links targeting peak line-rate speed |
| **`gaming`** | Low-latency 3-tier QoS + UDP datagram bypass | **4:1** | `4 MiB` / `2 MiB` | Low-jitter interactive TCP &amp; UDP (`0.56 ms` jitter) |
| **`rescue`** | Fixed safe MTU (PLPMTUD locked off) + aggressive recovery | **10:3** | `4 MiB` / `2 MiB` | Severe packet loss (`>5%`) or heavy throttling |
| **`custom`** | `balanced` base + `transport.kcp.*` overrides | Custom | Custom | Fine-grained per-route tuning or `legacy_kcp` |

</details>

<details>
<summary><strong>3. Manual YAML Configuration &amp; TLS Certificates</strong></summary>

Full commented `v2.0.0` templates live in [`examples/kharej.example.yaml`](examples/kharej.example.yaml) and [`examples/iran.example.yaml`](examples/iran.example.yaml).

* **Generate a 32-byte shared PSK:**
  ```bash
  openssl rand -hex 32
  ```
* **Supported PEM certificates on Foreign** (automatically hot-reloaded on renewal via `CertReloader`):
  * **Certbot (Let's Encrypt):** `/etc/letsencrypt/live/tunnel.example.com/fullchain.pem` &amp; `privkey.pem`
  * **Caddy:** `/var/lib/caddy/.local/share/caddy/certificates/.../tunnel.example.com.crt` &amp; `.key`
  * **`acme.sh`:** `/root/.acme.sh/tunnel.example.com_ecc/fullchain.cer` &amp; `tunnel.example.com.key`
  * **Nginx / Custom PEM:** `/etc/ssl/certs/tunnel.example.com.pem` &amp; `/etc/ssl/private/tunnel.example.com.key`
* **Lock permissions &amp; verify readiness:**
  ```bash
  sudo chmod 0600 /etc/paqet-ir/edge-eu.yaml
  sudo paqet-ir doctor -c /etc/paqet-ir/edge-eu.yaml --evade
  sudo paqet-ir fw show -c /etc/paqet-ir/edge-eu.yaml
  ```

</details>

<details>
<summary><strong>4. Building from Source (Pure-Go, Zero C Dependencies)</strong></summary>

Requires **only Go `>= 1.27`** — no `gcc`, `pkg-config`, or `libpcap-dev` needed (or Docker for reproducible builds):

```bash
git clone https://github.com/lackofleak/paqet-ir.git
cd paqet-ir

# Pure-Go static build (CGO_ENABLED=0) -> dist/paqet-ir-linux-amd64 + .sha256:
make build-local

# Reproducible Docker release build:
make release

# Or build & install directly on the current host:
sudo ./scripts/install.sh
```

</details>

<a id="troubleshooting"></a>
<details>
<summary><strong>5. Troubleshooting &amp; Clean Uninstall</strong></summary>

#### Common Issues
* **`RST Leaks > 0` or `/healthz` returns `503`:** On Linux `>= 6.6` with `firewall.backend: auto`, verify `CAP_BPF` and `CAP_PERFMON` are present in `/etc/systemd/system/paqet-ir@.service` (run `sudo paqet-ir doctor --evade`). On `nftables` fallback, another firewall (`ufw`, `firewalld`, or `nft flush ruleset`) may have cleared `table inet paqet_ir_<instance>` — restore via `sudo paqet-ir fw apply -c /etc/paqet-ir/<instance>.yaml` or restart the service.
* **Dynamic IPv6 or jumbo RA MTU:** Use a static IPv6 address (or switch to IPv4 via `sudo paqet-ir family <instance> ipv4`) and keep `mtu_ipv6: 1200`. Run `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml` to spot MTU mismatches.
* **Handshake succeeds, no data flows:** Ensure both servers run `v2.0.0` with matching `transport.engine` (`v2`) and matching FEC profile (e.g. `sudo paqet-ir profile <instance> balanced`).
* **End-to-end live check:** Run `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml --live --evade` from the Iran server.

#### Clean Removal &amp; Full Surgical Uninstall

```bash
# Remove a single tunnel cleanly (stops service, detaches eBPF/nftables guard & deletes YAML):
sudo paqet-ir remove edge-eu

# Preview full surgical host uninstall without making changes (no sudo needed):
paqet-ir uninstall --dry-run

# Full surgical uninstall (keeps /etc/paqet-ir configs by default; host firewalls untouched):
sudo paqet-ir uninstall

# Full surgical uninstall INCLUDING deleting /etc/paqet-ir configs:
sudo paqet-ir uninstall --purge
```

See [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md#7-removing-instances-vs-full-surgical-uninstall) for the exact 6-step surgical cleanup order and all flags.

</details>

---

## Security, Credits &amp; License

* Released under the [MIT License](LICENSE), built upon the raw-packet foundation of [`hanselime/paqet`](https://github.com/hanselime/paqet).
* See [`SECURITY.md`](SECURITY.md) for responsible disclosure and OPSEC practices.
* **Disclaimer:** Intended solely for lawful network administration, privacy, research, and resilient server-to-server connectivity. Users are solely responsible for complying with applicable laws and terms of service.
