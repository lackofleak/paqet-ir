<p align="center">
  <img src="assets/banner.svg" alt="paqet-ir — Stealth Raw-TCP / KCP Server-to-Server Tunnel" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F25C19?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27+" />
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20nftables-22C55E?style=flat-square&logo=linux&logoColor=white" alt="Platform: Linux | nftables" />
  <a href="https://github.com/lackofleak/paqet-ir/releases/latest"><img src="https://img.shields.io/badge/Release-v1.2.0-161B22?style=flat-square&labelColor=F25C19" alt="Release: v1.2.0" /></a>
</p>

<p align="center">
  <strong>🇬🇧 English</strong> &nbsp;|&nbsp; <a href="README.fa.md"><strong>🇮🇷 نسخه فارسی (Persian)</strong></a>
</p>

<p align="center">
  <a href="#what-is-paqet-ir">What is this?</a> ·
  <a href="#whats-the-difference">vs Raw <code>paqet</code></a> ·
  <a href="#is-this-tool-for-you">When to use</a> ·
  <a href="#5-minute-quick-start">5-Min Quick Start</a> ·
  <a href="#step-4-connect-your-panel">Connect to Panel</a> ·
  <a href="#tui-cli-showcase">TUI &amp; Management</a> ·
  <a href="#advanced-docs">Advanced / Manual Setup</a> ·
  <a href="#troubleshooting">Troubleshooting</a>
</p>

---

## What is `paqet-ir`?

**The Problem:** On Iran ↔ Foreign VPS links, standard tunnels (TCP, UDP, GRE, WireGuard) frequently get throttled, fingerprinted by DPI, or broken by `SYN` packet drops.

**What is `paqet`?** Upstream [`hanselime/paqet`](https://github.com/hanselime/paqet) is an open-source raw-packet tunnel (Raw TCP + KCP) that sends packets directly outside the OS TCP stack, making it much harder for stateful firewalls to track or throttle.

**What is `paqet-ir`?** `paqet-ir` is a production-ready evolution built specifically for **Iran ↔ Foreign server-to-server bridging**. It adds real TLS 1.3 mimicry, automatic fallback when `SYN` is blocked, automatic `nftables` RST-leak protection, a guided setup wizard with pairing tokens, and a live TUI dashboard.

---

## What's the difference?

| Feature | Standard Tunnels (WireGuard / GRE / TCP) | Raw `paqet` (Upstream) | `paqet-ir` |
|---|---|---|---|
| **Setup difficulty** | Manual routing & firewall rules | Manual YAML, static MACs & global `iptables` | Guided `paqet-ir init` wizard + one-line pairing token |
| **DPI / TLS mimicry** | Easily fingerprinted or throttled | Raw KCP payload, no TLS handshake | Real `uTLS` TLS 1.3 handshake + HTTPS decoy fallback |
| **Survival under `SYN` block** | Fails immediately | Fails or drops | Auto-fallback to zero-`SYN` `stateless_psk` (X25519 PFS) |
| **Kernel RST leak guard** | Not applicable / manual | Manual `iptables` (easy to break Docker/SSH) | Scoped per-instance `nftables` + live fail-closed RST canary |
| **Multi-server management & TUI** | None | None | Full-screen `paqet-ir manage` TUI + CLI + `doctor` |
| **Target use case** | General VPN / site-to-site | Experimental raw-packet proxy | Production Iran ↔ Foreign server-to-server bridge |

---

## Is this tool for you?

- ✅ **Use `paqet-ir` if:** You have an Iran Linux server and one or more Foreign Linux servers with **static public IPs** (IPv4 and/or IPv6), and you want a stealth, stable encrypted bridge for `3x-ui`, `Marzban`, `Xray`, `sing-box`, or any TCP/UDP backend.
- ❌ **Do NOT use `paqet-ir` if:** You want to run it directly on a phone or laptop behind home ADSL/fiber NAT, mobile CGNAT, carrier TCP SYN-Proxies, or on a server with a dynamic/changing IP.

---

## 5-Minute Quick Start

> **Prerequisites:** Two Linux servers (Ubuntu 24.04 / 26.04 recommended) with static public IP(s) and `root` access. If you want TLS 1.3 mimicry (`auto` / `tls13_real`), have any valid domain TLS certificate on your Foreign server — or choose `stateless_psk` in the wizard to start with **zero certificates**.

### Step 1: Install on Both Servers

Run on your **Foreign** server (and on your **Iran** server if GitHub is reachable):

```bash
curl -fsSL https://raw.githubusercontent.com/lackofleak/paqet-ir/main/scripts/install.sh -o install.sh
sudo bash install.sh --from-release lackofleak/paqet-ir --version v1.2.0
```

This verifies the `SHA-256` checksum, installs `libpcap`, copies `paqet-ir` to `/usr/local/bin/paqet-ir`, and sets up the `paqet-ir@.service` systemd template.

<details>
<summary>GitHub blocked on your Iran server? Install offline in 30 seconds</summary>

Download `paqet-ir-linux-amd64`, `paqet-ir-linux-amd64.sha256`, and `install.sh` from the [v1.2.0 Release](https://github.com/lackofleak/paqet-ir/releases/tag/v1.2.0) on your Foreign server, copy them to your Iran server via `scp`, and run:

```bash
cd /tmp
sha256sum -c paqet-ir-linux-amd64.sha256
sudo bash /tmp/install.sh --binary /tmp/paqet-ir-linux-amd64
```

</details>

### Step 2: Guided Setup with the Built-In Wizard

Always start on the **Foreign** server first — it generates a copy-pasteable `paqet-ir://...` pairing token for the Iran server.

1. **On your Foreign server:**
   ```bash
   sudo paqet-ir init
   ```
   The wizard auto-detects your NICs, public IPs, MTUs, and occupied ports, then asks for:
   - Role: **`kharej`**
   - Instance name (e.g. **`edge-eu`**)
   - Network mode (`dual`, `ipv6`, or `ipv4`) and a free tunnel port (e.g. **`9443`**)
   - Stealth mode: press Enter for **`auto`** (recommended), or pick `stateless_psk` if you don't have a TLS cert yet
   - TLS certificate path + SNI (only for `auto` / `tls13_real`) and optional local HTTPS decoy address
   - Allowed local backend port on Foreign (e.g. **`127.0.0.1:28001`**)
   - KCP profile (press Enter for **`balanced`**), your **Iran server IP(s)**, and a loopback status port (e.g. **`127.0.0.1:19101`**)

   At the end, copy the printed **`paqet-ir://...`** pairing token.

2. **On your Iran server:**
   ```bash
   sudo paqet-ir init
   ```
   - Role: **`iran`**
   - Paste the **`paqet-ir://...`** pairing token (auto-fills instance name, Foreign IPs, tunnel port, stealth mode, PSK, SNI, MTU, and profile)
   - Enter your local loopback forward: **`127.0.0.1:18001`** → **`127.0.0.1:28001`** (TCP) and loopback status port **`127.0.0.1:19101`**

3. **Start the tunnel on BOTH servers:**
   ```bash
   sudo systemctl enable --now paqet-ir@edge-eu.service
   ```
   *(Systemd automatically applies the isolated `nftables` rules before start and cleans them up on stop.)*

### Step 3: Verify the Tunnel Is Healthy

Run on either server:

```bash
sudo paqet-ir manage          # Opens the live interactive TUI dashboard
# or quick CLI check:
sudo paqet-ir status edge-eu
```

Look for **`Health: OK`** (tunnel is live and passing health checks) and **`RST Leaks: 0`** / **`RST:0`** (the Linux kernel is leaking zero stray `RST` packets on the tunnel port).

### Step 4: Connect Your Panel

Think of `paqet-ir` as an encrypted loopback cable between your two servers:

> **Tell your Iran panel (`3x-ui`, `Marzban`, `Xray`, `sing-box`) to send traffic to `127.0.0.1:18001`, and `paqet-ir` delivers it transparently to `127.0.0.1:28001` on your Foreign server.**

Because `paqet-ir` already encrypts the entire Iran ↔ Foreign link with `ChaCha20-Poly1305`, use plain `TCP` + `security: none` on the loopback hop (zero double-encryption overhead):

```json
// 1) Foreign server Inbound (Xray / 3x-ui / Marzban) — listen ONLY on 127.0.0.1:28001
{
  "tag": "paqet-in",
  "listen": "127.0.0.1",
  "port": 28001,
  "protocol": "vless",
  "settings": { "clients": [{ "id": "11111111-2222-3333-4444-555555555555" }], "decryption": "none" },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

```json
// 2) Iran server Outbound (Xray / 3x-ui / Marzban) — dial 127.0.0.1:18001
{
  "tag": "paqet-out",
  "protocol": "vless",
  "settings": {
    "vnext": [{ "address": "127.0.0.1", "port": 18001, "users": [{ "id": "11111111-2222-3333-4444-555555555555", "encryption": "none" }] }]
  },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

*(Works the exact same way for `sing-box`, SSH jump hosts, or any TCP/UDP service.)*

---

<a id="tui-cli-showcase"></a>
## Interactive TUI & CLI Showcase

Run `sudo paqet-ir manage` over SSH for a live full-screen dashboard — switch stealth modes, KCP profiles, or IPv4/IPv6 preferences, restart services, run `doctor`, view pairing tokens, and follow logs with single-key shortcuts:

<p align="center">
  <img src="assets/tui-preview.svg" alt="paqet-ir manage interactive Bubble Tea TUI preview" width="100%" />
</p>

Prefer scriptable terminal commands? Use `paqet-ir list`, `paqet-ir status <name> [--watch|--json]`, `paqet-ir profile`, `paqet-ir mode`, `paqet-ir family`, and `paqet-ir doctor --live`:

<p align="center">
  <img src="assets/cli-preview.svg" alt="paqet-ir list and status CLI output preview" width="100%" />
</p>

---

<a id="advanced-docs"></a>
## Deep Dive & Advanced Docs

<details>
<summary><strong>1. Architecture &amp; Auto-Fallback Diagrams (Mermaid)</strong></summary>

#### End-to-End Server-to-Server Topology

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

#### `auto` Stealth Mode Behavior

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
<summary><strong>2. Manual YAML Configuration &amp; TLS Certificate Setup</strong></summary>

Full annotated templates are available in [`examples/kharej.example.yaml`](examples/kharej.example.yaml) and [`examples/iran.example.yaml`](examples/iran.example.yaml).

- **Generate a shared 32-byte PSK:**
  ```bash
  openssl rand -hex 32
  ```
- **Supported PEM TLS certificates (`cert_file` / `key_file` on Foreign, auto hot-reloaded via `CertReloader`):**
  - **Certbot (Let's Encrypt):** `/etc/letsencrypt/live/tunnel.example.com/fullchain.pem` & `privkey.pem`
  - **Caddy:** `/var/lib/caddy/.local/share/caddy/certificates/.../tunnel.example.com.crt` & `.key`
  - **`acme.sh`:** `/root/.acme.sh/tunnel.example.com_ecc/fullchain.cer` & `tunnel.example.com.key`
  - **Nginx / Custom PEM:** `/etc/ssl/certs/tunnel.example.com.pem` & `/etc/ssl/private/tunnel.example.com.key`
- **File permissions & manual firewall preview:**
  ```bash
  sudo chmod 0600 /etc/paqet-ir/edge-eu.yaml
  sudo paqet-ir doctor -c /etc/paqet-ir/edge-eu.yaml
  sudo paqet-ir fw show -c /etc/paqet-ir/edge-eu.yaml
  ```

</details>

<details>
<summary><strong>3. Stealth Modes (<code>tls13_real</code>, <code>stateless_psk</code>, <code>auto</code>) &amp; KCP Profiles</strong></summary>

#### Stealth Modes (`stealth.mode`)

| Mode | Handshake | Key Exchange & Encryption | Active Probe Handling |
|---|---|---|---|
| **`tls13_real`** | Shadow TCP + real `uTLS` TLS 1.3 | TLS 1.3 ECDHE `ExportKeyingMaterial` → `ChaCha20-Poly1305` | Transparent relay to local HTTPS decoy (`fallback_addr`) |
| **`stateless_psk`** | Zero-`SYN`, zero-`ClientHello` TLS AppData | Ephemeral **X25519 PFS** + `PSK` (`HKDF-SHA256`) → `ChaCha20-Poly1305` | Constant-time MAC check; silent drop (0 reply bytes) |
| **`auto`** *(default)* | Tries `tls13_real`, falls back to `stateless_psk` | Matches active mode (PFS in both) | Decoy relay for TLS probes; silent drop for noise |

#### KCP Profiles (`transport.profile`)

> Match the profile on **both** servers when using FEC (`gaming` or `rescue`). See [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md) for live WAN benchmarks.

| Profile | KCP Settings | FEC | `smux` / Stream Buffer | Best For |
|---|---|---|---|---|
| **`eco`** | `nc=1, nd=0, int=35ms, wnd=256` | Off | `2 MiB` / `512 KiB` | Metered Iran VPS traffic; prevents retransmit bloat |
| **`balanced`** *(default)* | `nc=1, nd=1, int=20ms, wnd=1024` | Off | `4 MiB` / `1 MiB` | General daily multi-user traffic |
| **`throughput`** | `nc=1, nd=1, int=15ms, wnd=2048, acknd=true` | Off | `8 MiB` / `2 MiB` | Unmetered links needing peak bulk speed |
| **`gaming`** | `nc=1, nd=1, int=10ms, wnd=512, acknd=true` | **4:1** | `4 MiB` / `2 MiB` | Low-jitter interactive TCP & UDP |
| **`rescue`** | `nc=1, nd=1, int=15ms, wnd=512, acknd=true` | **10:3** | `4 MiB` / `2 MiB` | Heavy packet loss (`>5%`) or severe throttling |
| **`custom`** | `balanced` base + `transport.kcp.*` overrides | Custom | Custom | Advanced per-route tuning |

</details>

<details>
<summary><strong>4. Building from Source</strong></summary>

Requires Go `>= 1.27`, `gcc`, `pkg-config`, and `libpcap-dev` (or Docker for reproducible Ubuntu 24.04 builds):

```bash
git clone https://github.com/lackofleak/paqet-ir.git
cd paqet-ir

# Local native build -> dist/paqet-ir-linux-amd64 + .sha256:
make build-local

# Or reproducible cross-distro Ubuntu 24.04 Docker build:
make release

# Or build & install directly onto the current host:
sudo ./scripts/install.sh
```

</details>

<a id="troubleshooting"></a>
<details>
<summary><strong>5. Common Issues &amp; Clean Uninstall</strong></summary>

#### Common Issues
- **`RST Leaks > 0` / `/healthz` returns `503`:** Another firewall (`ufw`, `firewalld`, or `nft flush ruleset`) wiped `table inet paqet_ir_<instance>`. Check `sudo nft list table inet paqet_ir_<instance>`, re-apply with `sudo paqet-ir fw apply -c /etc/paqet-ir/<instance>.yaml`, or restart the service.
- **Unstable/dynamic IPv6 or jumbo RA MTU:** Use a static IPv6 address (or switch to IPv4 via `sudo paqet-ir family <instance> ipv4`) and keep `mtu_ipv6: 1200`. Run `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml` to diagnose route MTU mismatches.
- **Handshake succeeds, zero data flows:** Ensure both peers use the same FEC profile (`sudo paqet-ir profile <instance> balanced`).
- **Active live peer test:** Run `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml --live` from the Iran server.

#### Clean Removal & Full Uninstall

```bash
# Remove a single instance cleanly (stops service, deletes nftables table & YAML):
sudo paqet-ir remove edge-eu

# Verify zero leftover nftables tables:
sudo nft list tables | grep paqet_ir || echo "Clean"

# Full uninstall after removing all instances:
sudo rm -f /usr/local/bin/paqet-ir /etc/systemd/system/paqet-ir@.service
sudo systemctl daemon-reload
sudo rm -rf /etc/paqet-ir /var/lib/paqet-ir
```

</details>

---

## License & Disclaimer

- Released under the [MIT License](LICENSE), built upon the raw-packet foundation of [`hanselime/paqet`](https://github.com/hanselime/paqet).
- See [`SECURITY.md`](SECURITY.md) for responsible disclosure and OPSEC guidelines.
- **Disclaimer:** Provided strictly for lawful network administration, privacy, research, and resilient server-to-server connectivity. Users are solely responsible for complying with applicable laws and terms of service.
