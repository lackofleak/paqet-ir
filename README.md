<p align="center">
  <img src="assets/banner.svg" alt="paqet-ir — Stealth Raw-TCP / KCP Server-to-Server Tunnel" width="100%" />
</p>

<h3 align="center">Stealth Raw-TCP / KCP Tunnel Built for Iran ↔ Foreign Server Bridges</h3>

<p align="center">
  Real TLS 1.3 handshake · Zero-SYN fallback under blockades · Per-instance <code>nftables</code> RST guard · Live TUI dashboard
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F25C19?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27+" />
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20nftables-22C55E?style=flat-square&logo=linux&logoColor=white" alt="Platform: Linux | nftables" />
  <a href="https://github.com/lackofleak/paqet-ir/releases/latest"><img src="https://img.shields.io/badge/Release-v1.2.0-161B22?style=flat-square&labelColor=F25C19" alt="Release: v1.2.0" /></a>
</p>

<p align="center">
  <strong>🇬🇧 English</strong> &nbsp;·&nbsp; <a href="README.fa.md"><strong>🇮🇷 نسخه فارسی (Persian)</strong></a>
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#comparison">vs Raw <code>paqet</code></a> ·
  <a href="#use-cases">When to Use</a> ·
  <a href="#quick-start">5-Min Quick Start</a> ·
  <a href="#connect-your-panel">Connect Panel</a> ·
  <a href="#dashboard-cli">TUI &amp; CLI</a> ·
  <a href="#advanced-reference">Advanced Docs</a> ·
  <a href="#troubleshooting">Troubleshooting</a>
</p>

---

<a id="overview"></a>
## Why `paqet-ir`?

Standard server-to-server tunnels (TCP, UDP, GRE, WireGuard) struggle on Iran ↔ Foreign routes: DPI throttles long-lived flows, stateful middleboxes drop `SYN` packets, and packet loss destroys throughput.

```text
Users ──▶ Iran Server (3x-ui / Marzban / Xray) ──▶ [ paqet-ir Encrypted Raw-TCP/KCP ] ──▶ Foreign Server ──▶ Internet
```

* **What is upstream `paqet`?** [`hanselime/paqet`](https://github.com/hanselime/paqet) proved that sending KCP over **Raw TCP packets** (bypassing the Linux kernel TCP stack via `libpcap`) evades stateful throttling. However, raw `paqet` is barebones: no TLS handshake, no survival under `SYN` drops, manual `iptables` rules, and manual YAML configs.
* **What does `paqet-ir` add?** It turns that raw-packet engine into a **production-grade bridge** with real `uTLS` TLS 1.3 mimicry, automatic fallback to zero-`SYN` `stateless_psk` (with X25519 forward secrecy), isolated per-instance `nftables` RST protection, a guided pairing wizard, and a full-screen TUI manager.

---

<a id="comparison"></a>
## How It Compares

| Capability | Standard Tunnels (WireGuard / GRE / TCP) | Upstream `paqet` (Raw) | `paqet-ir` |
| :--- | :--- | :--- | :--- |
| **Setup Experience** | Manual routing & firewall rules | Hand-written YAML, MAC addresses & global `iptables` | Interactive `paqet-ir init` wizard + copy-paste `paqet-ir://` pairing token |
| **DPI & Active Probe Defense** | Fingerprinted or throttled quickly | Raw KCP frames (no TLS handshake) | Real `uTLS` TLS 1.3 handshake + transparent HTTPS decoy fallback |
| **Under `SYN` Block / Drop** | Fails immediately | Breaks or stalls | Auto-switches to zero-`SYN` `stateless_psk` (`X25519` PFS) |
| **Kernel `RST` Leak Protection** | N/A or manual | Manual `iptables` (easy to break Docker/SSH) | Scoped per-instance `nftables` table + live fail-closed RST canary |
| **Multi-Tunnel Operations** | Manual scripts | None | Full-screen `paqet-ir manage` TUI + CLI + `doctor` diagnostics |
| **Best Suited For** | General VPN / site-to-site | Experimental raw-packet testing | Production Iran ↔ Foreign VPS bridges |

---

<a id="use-cases"></a>
## Is `paqet-ir` Right for You?

> [!IMPORTANT]
> **Static Public IPs Required on Both Ends.** Because `paqet-ir` bypasses the kernel TCP stack and locks `nftables` + `BPF` rules to exact peer IPs, both servers must have **static public IPv4 and/or static IPv6 addresses**.

* ✅ **Use it if:** You run an Iran Linux VPS and one or more Foreign Linux VPSs with static public IPs and want a stealth, encrypted loopback bridge for `3x-ui`, `Marzban`, `Xray`, `sing-box`, or any TCP/UDP backend.
* ❌ **Do NOT use it if:** You want to connect directly from a phone or laptop behind home NAT / mobile CGNAT / carrier SYN-Proxies, or if your server only has a dynamic IP.

---

<a id="quick-start"></a>
## 5-Minute Quick Start

**Requirements:** Two Linux servers (Ubuntu 24.04 / 26.04 recommended) with `root` access and static public IPs.
*(Have a TLS cert on your Foreign server? Use the default `auto` mode. No cert yet? Pick `stateless_psk` in the wizard and start immediately with zero certificates.)*

### 1. Install on Both Servers

Run on your **Foreign** server (and on your **Iran** server if GitHub is reachable):

```bash
curl -fsSL https://raw.githubusercontent.com/lackofleak/paqet-ir/main/scripts/install.sh -o install.sh
sudo bash install.sh --from-release lackofleak/paqet-ir --version v1.2.0
```

This verifies the `SHA-256` checksum, installs `libpcap`, places the binary at `/usr/local/bin/paqet-ir`, and registers the `paqet-ir@.service` systemd unit.

<details>
<summary><strong>GitHub blocked on your Iran server?</strong> Install offline in 30 seconds</summary>

Download `paqet-ir-linux-amd64`, `paqet-ir-linux-amd64.sha256`, and `install.sh` from the [v1.2.0 Release](https://github.com/lackofleak/paqet-ir/releases/tag/v1.2.0) on your Foreign server, copy them to your Iran server via `scp`, then run:

```bash
cd /tmp
sha256sum -c paqet-ir-linux-amd64.sha256
sudo bash /tmp/install.sh --binary /tmp/paqet-ir-linux-amd64
```

</details>

### 2. Pair the Two Servers with the Wizard

Always start on your **Foreign** server first — the wizard auto-detects NICs, public IPs, MTUs, and open ports, then generates a single pairing token.

1. **On your Foreign server:**
   ```bash
   sudo paqet-ir init
   ```
   Choose role **`kharej`**, pick an instance name (e.g. **`edge-eu`**), choose stealth mode (**`auto`** recommended, or **`stateless_psk`** without a cert), set your allowed local backend port (e.g. `127.0.0.1:28001`), and enter your Iran server's IP.
   At the end, copy the printed **`paqet-ir://...`** token.

2. **On your Iran server:**
   ```bash
   sudo paqet-ir init
   ```
   Choose role **`iran`**, paste the **`paqet-ir://...`** token (auto-fills peer IPs, port, PSK, SNI, MTU, and profile), and map your local loopback forward: **`127.0.0.1:18001` → `127.0.0.1:28001`**.

3. **Start the tunnel on BOTH servers:**
   ```bash
   sudo systemctl enable --now paqet-ir@edge-eu.service
   ```
   *(Systemd automatically applies isolated `nftables` rules before starting and cleans them up on stop.)*

### 3. Verify Tunnel Health

```bash
sudo paqet-ir manage          # Launch live interactive TUI
# or check from CLI:
sudo paqet-ir status edge-eu
```

Confirm **`Health: OK`** and **`RST Leaks: 0`** (`RST:0`), meaning the tunnel is live and the Linux kernel is leaking zero stray `RST` packets.

<a id="connect-your-panel"></a>
### 4. Connect Your Panel (`3x-ui` / `Marzban` / `Xray` / `sing-box`)

Think of `paqet-ir` as a private encrypted cable between two loopback ports:

> **Send traffic from your Iran panel to `127.0.0.1:18001` — `paqet-ir` delivers it transparently to `127.0.0.1:28001` on your Foreign server.**

Since `paqet-ir` already encrypts the entire wire with `ChaCha20-Poly1305`, use plain `TCP` (`security: none`) on the loopback hop to avoid double-encryption overhead:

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
> `paqet-ir` is completely backend-agnostic — the exact same loopback forwarding works for `sing-box`, SSH jump hosts, or any TCP/UDP service.

---

<a id="dashboard-cli"></a>
## Live TUI Dashboard & CLI

Run `sudo paqet-ir manage` over SSH to monitor all tunnels in real time, switch stealth modes, KCP profiles, or IPv4/IPv6 preferences, inspect pairing tokens, run `doctor`, and follow logs with single-key shortcuts:

<p align="center">
  <img src="assets/tui-preview.svg" alt="paqet-ir manage interactive TUI dashboard" width="100%" />
</p>

For scripting or quick checks, every operation is also available via CLI:

<p align="center">
  <img src="assets/cli-preview.svg" alt="paqet-ir list and status CLI preview" width="100%" />
</p>

| Command | Purpose |
| :--- | :--- |
| `sudo paqet-ir manage` | Open the interactive full-screen TUI dashboard |
| `sudo paqet-ir list` | List all configured instances and live health summary |
| `sudo paqet-ir status <name> [--watch\|--json]` | Inspect live status, RTT, stealth mode, and RST counters |
| `sudo paqet-ir profile <name> <profile>` | Switch KCP profile (`eco`, `balanced`, `throughput`, `gaming`, `rescue`) |
| `sudo paqet-ir mode <name> <mode>` | Switch stealth mode (`auto`, `tls13_real`, `stateless_psk`) |
| `sudo paqet-ir family <name> <dual-v6\|dual-v4\|ipv6\|ipv4>` | Change IP family preference |
| `sudo paqet-ir doctor -c <config> [--live]` | Validate config, MTU, firewall, and live peer reachability |
| `sudo paqet-ir remove <name>` | Cleanly stop service, delete `nftables` table, and remove config |

---

<a id="advanced-reference"></a>
## Deep Dive & Reference

<details>
<summary><strong>1. Architecture &amp; <code>auto</code> Fallback Flow (Mermaid)</strong></summary>

#### End-to-End Topology

```mermaid
flowchart LR
    U["End Users<br/>(VLESS / Reality / Trojan / SSH)"] --> IR_BE["Iran Server Backend<br/>(Xray / 3x-ui / Marzban / sing-box)"]
    IR_BE -- "127.0.0.1:18001<br/>(Loopback TCP/UDP)" --> IR_P["paqet-ir (role: iran)<br/>smux v2 + KCP + Shadow TCP<br/>nftables RST Guard"]
    IR_P == "Raw TCP / KCP Wire<br/>TLS 1.3 AppData (ChaCha20-Poly1305)<br/>IPv6 / IPv4 Dual-Stack" ==> KH_P["paqet-ir (role: kharej)<br/>Pre-TLS Auth + Fail-Closed Allowlist<br/>nftables RST Guard"]
    KH_P -- "127.0.0.1:28001<br/>(Loopback TCP/UDP)" --> KH_BE["Foreign Server Backend<br/>(Xray / sing-box / SSH / Any)"]
    KH_BE --> NET["Open Internet"]
    PROBE["Active Prober / Scanner"] -. "Unauthenticated TLS" .-> KH_P
    KH_P -. "Transparent Relay<br/>(fallback_addr)" .-> DECOY["Local HTTPS Decoy<br/>(Nginx / Caddy)"]
```

#### Automatic Fallback Under `SYN` Drops (`stealth.mode: auto`)

```mermaid
flowchart TD
    START["New Tunnel Session<br/>(stealth.mode: auto)"] --> TRY_TLS["Try tls13_real<br/>Shadow TCP SYN + uTLS ClientHello<br/>+ Masked SessionID HMAC"]
    TRY_TLS --> CHECK{"Handshake<br/>Succeeded?"}
    CHECK -- "Yes" --> TLS_DATA["Active: tls13_real<br/>ExportKeyingMaterial -> ChaCha20-Poly1305<br/>KCP + smux v2 Data Mode"]
    CHECK -- "No (SYN / ClientHello dropped)" --> FRESH["Close attempt & allocate<br/>fresh ephemeral source port"]
    FRESH --> FALLBACK["Fallback: stateless_psk (Zero-SYN)<br/>TLS AppData Init + Ephemeral X25519 C_pub<br/>Server Confirm S_pub -> HKDF-SHA256 PFS"]
    FALLBACK --> PSK_DATA["Active: stateless_psk<br/>Sticky cooldown (0 SYN emitted)<br/>Periodic tls13_real recovery probe on rotation"]
```

</details>

<details>
<summary><strong>2. Stealth Modes &amp; KCP Profiles Reference</strong></summary>

#### Stealth Modes (`stealth.mode`)

| Mode | Handshake | Key Exchange & Cipher | Active Probe Handling |
| :--- | :--- | :--- | :--- |
| **`tls13_real`** | Shadow TCP + real `uTLS` TLS 1.3 | TLS 1.3 `ExportKeyingMaterial` → `ChaCha20-Poly1305` | Transparent relay to local HTTPS decoy (`fallback_addr`) |
| **`stateless_psk`** | Zero-`SYN`, zero-`ClientHello` inside TLS AppData | Ephemeral **X25519 PFS** + `PSK` (`HKDF-SHA256`) → `ChaCha20-Poly1305` | Constant-time MAC verification; silent drop (0 reply bytes) |
| **`auto`** *(default)* | Tries `tls13_real`, falls back to `stateless_psk` | Matches active mode (PFS in both) | Decoy relay for TLS probes; silent drop for noise |

#### KCP Profiles (`transport.profile`)

> Match the profile on **both** servers whenever using FEC (`gaming` or `rescue`). Live WAN test results are documented in [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md).

| Profile | KCP Tuning | FEC | `smux` / Stream Buffer | Best For |
| :--- | :--- | :---: | :---: | :--- |
| **`eco`** | `nc=1, nd=0, int=35ms, wnd=256` | Off | `2 MiB` / `512 KiB` | Metered Iran VPS bandwidth; minimizes retransmit overhead |
| **`balanced`** *(default)* | `nc=1, nd=1, int=20ms, wnd=1024` | Off | `4 MiB` / `1 MiB` | General daily multi-user workloads |
| **`throughput`** | `nc=1, nd=1, int=15ms, wnd=2048, acknd=true` | Off | `8 MiB` / `2 MiB` | Unmetered links targeting peak bulk speed |
| **`gaming`** | `nc=1, nd=1, int=10ms, wnd=512, acknd=true` | **4:1** | `4 MiB` / `2 MiB` | Low-jitter interactive TCP & UDP |
| **`rescue`** | `nc=1, nd=1, int=15ms, wnd=512, acknd=true` | **10:3** | `4 MiB` / `2 MiB` | Severe packet loss (`>5%`) or heavy throttling |
| **`custom`** | `balanced` base + `transport.kcp.*` overrides | Custom | Custom | Fine-grained per-route tuning |

</details>

<details>
<summary><strong>3. Manual YAML Configuration &amp; TLS Certificates</strong></summary>

Full commented templates live in [`examples/kharej.example.yaml`](examples/kharej.example.yaml) and [`examples/iran.example.yaml`](examples/iran.example.yaml).

* **Generate a 32-byte shared PSK:**
  ```bash
  openssl rand -hex 32
  ```
* **Supported PEM certificates on Foreign** (automatically hot-reloaded on renewal via `CertReloader`):
  * **Certbot (Let's Encrypt):** `/etc/letsencrypt/live/tunnel.example.com/fullchain.pem` & `privkey.pem`
  * **Caddy:** `/var/lib/caddy/.local/share/caddy/certificates/.../tunnel.example.com.crt` & `.key`
  * **`acme.sh`:** `/root/.acme.sh/tunnel.example.com_ecc/fullchain.cer` & `tunnel.example.com.key`
  * **Nginx / Custom PEM:** `/etc/ssl/certs/tunnel.example.com.pem` & `/etc/ssl/private/tunnel.example.com.key`
* **Lock permissions & preview firewall rules:**
  ```bash
  sudo chmod 0600 /etc/paqet-ir/edge-eu.yaml
  sudo paqet-ir doctor -c /etc/paqet-ir/edge-eu.yaml
  sudo paqet-ir fw show -c /etc/paqet-ir/edge-eu.yaml
  ```

</details>

<details>
<summary><strong>4. Building from Source</strong></summary>

Requires Go `>= 1.27`, `gcc`, `pkg-config`, and `libpcap-dev` (or Docker for reproducible Ubuntu 24.04 builds):

```bash
git clone https://github.com/lackofleak/paqet-ir.git
cd paqet-ir

# Native build -> dist/paqet-ir-linux-amd64 + .sha256:
make build-local

# Reproducible Ubuntu 24.04 Docker release build:
make release

# Or build & install directly on the current host:
sudo ./scripts/install.sh
```

</details>

<a id="troubleshooting"></a>
<details>
<summary><strong>5. Troubleshooting &amp; Clean Uninstall</strong></summary>

#### Common Issues
* **`RST Leaks > 0` or `/healthz` returns `503`:** Another firewall (`ufw`, `firewalld`, or `nft flush ruleset`) cleared `table inet paqet_ir_<instance>`. Inspect with `sudo nft list table inet paqet_ir_<instance>` and restore via `sudo paqet-ir fw apply -c /etc/paqet-ir/<instance>.yaml` or restart the service.
* **Dynamic IPv6 or jumbo RA MTU:** Use a static IPv6 address (or switch to IPv4 via `sudo paqet-ir family <instance> ipv4`) and keep `mtu_ipv6: 1200`. Run `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml` to spot MTU mismatches.
* **Handshake succeeds, no data flows:** Ensure both servers use the same FEC profile (e.g. `sudo paqet-ir profile <instance> balanced`).
* **End-to-end live check:** Run `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml --live` from the Iran server.

#### Clean Removal & Full Uninstall

```bash
# Remove a single tunnel cleanly (stops service, removes nftables table & YAML):
sudo paqet-ir remove edge-eu

# Confirm zero leftover nftables tables:
sudo nft list tables | grep paqet_ir || echo "Clean"

# Full uninstall after removing all instances:
sudo rm -f /usr/local/bin/paqet-ir /etc/systemd/system/paqet-ir@.service
sudo systemctl daemon-reload
sudo rm -rf /etc/paqet-ir /var/lib/paqet-ir
```

</details>

---

## Security, Credits & License

* Released under the [MIT License](LICENSE), built upon the raw-packet foundation of [`hanselime/paqet`](https://github.com/hanselime/paqet).
* See [`SECURITY.md`](SECURITY.md) for responsible disclosure and OPSEC practices.
* **Disclaimer:** Intended solely for lawful network administration, privacy, research, and resilient server-to-server connectivity. Users are solely responsible for complying with applicable laws and terms of service.
