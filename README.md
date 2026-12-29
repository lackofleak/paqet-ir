<p align="center">
  <img src="assets/banner.svg" alt="paqet-ir — Stealth Raw-TCP / KCP Server-to-Server Tunnel" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-F25C19?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.27+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27+" />
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20nftables-22C55E?style=flat-square&logo=linux&logoColor=white" alt="Platform: Linux | nftables" />
  <img src="https://img.shields.io/badge/Release-v1.2.0-161B22?style=flat-square&labelColor=F25C19" alt="Release: v1.2.0" />
</p>

<p align="center">
  <strong>English</strong> &nbsp;|&nbsp; <a href="README.fa.md">فارسی</a>
</p>

---

`paqet-ir` is a Linux-native, anti-DPI encrypted raw-TCP/KCP loopback tunnel (`127.0.0.1` ↔ `127.0.0.1`) built for reliable **Iran ↔ Foreign server-to-server** backbones. It combines a stateful Linux Shadow TCP stack, real `uTLS` TLS 1.3 handshakes with active-prober decoy fallback, an ephemeral X25519 PFS `stateless_psk` survival fallback, dual-stack IPv6/IPv4 failover, and per-instance `nftables` RST protection — with zero web panels and zero public management surface.

> [!IMPORTANT]
> **Intended Scope — Server-to-Server Links Only:** `paqet-ir` injects raw L2/L3/L4 TCP frames via `libpcap` and is designed strictly for **Server-to-Server (Iran VPS ↔ Foreign VPS) links with static public IPv4 and/or static public IPv6 addresses**. It is **not** intended for end-user phones/desktops behind home NAT, mobile CGNAT, or ISP TCP SYN-Proxies.

> **Upstream Attribution:** Built upon the raw-packet KCP / `smux` / `libpcap` foundation of [`hanselime/paqet`](https://github.com/hanselime/paqet) under the [MIT License](LICENSE).

---

## Key Features

- **Linux Shadow TCP State Machine:** Authentic `SYN → SYN-ACK → ACK → ESTABLISHED → FIN+ACK` lifecycle, Linux TCP option ordering (`MSS, SACK, TS, NOP, WScale=7`), receive-window autotuning up to `6 MiB`, delayed pure `ACK`s, `DSCP=0`, and deterministic non-zero IPv6 `FlowLabel`.
- **Three Selectable Wire Stealth Modes (`tls13_real`, `stateless_psk`, `auto`):**
  - **`tls13_real`**: Real `uTLS` TLS 1.3 handshake + masked anti-replay HMAC `SessionID` + transparent forwarding of unauthenticated probes to a local HTTPS decoy (`fallback_addr`) + automatic certificate hot-reload (`CertReloader`).
  - **`stateless_psk`**: Zero-`SYN`, zero-`ClientHello` survival mode using ephemeral **X25519 Perfect Forward Secrecy (PFS)** + `HKDF-SHA256` directional keys, masked timestamp anti-replay, and silent drop on probes.
  - **`auto`**: Foreign node accepts both modes simultaneously on the same `tunnel_port`; Iran tries `tls13_real` first and falls back to `stateless_psk` automatically if `SYN` or `ClientHello` is blocked.
- **GRO-Safe Framing & Single-Layer AEAD:** KCP datagrams are framed 1-per-segment inside TLS 1.3 Application Data records (`0x17 0x03 0x03`) encrypted with directional `ChaCha20-Poly1305` AEAD (zero double-encryption inside KCP) plus randomized initial packet padding.
- **Zero-Idle-Chatter:** Sleeps with **`0` wire packets** when no streams are active; lazy-wakes on first local connection and tears down cleanly with `FIN+ACK`.
- **Dual-Stack IPv6/IPv4 Failover & Split-NIC Discovery:** Automatic `netlink` ARP/NDP discovery supporting split-NIC hosts, link-local `fe80::` IPv6 gateways, Linux 7.0 `nhid` routes, RA jumbo-MTU guards, and hysteresis failover.
- **Transport-Agnostic Loopback Bridge:** Forwards `TCP` (with `CloseWrite` half-close propagation) and `UDP` (length-prefixed framing) for **any** backend (Xray/V2Ray, 3x-ui, Marzban, sing-box, Hysteria, SSH, etc.) with a fail-closed `allowed_targets` list on the Foreign node.
- **Atomic `nftables` Isolation & Live RST-Leak Canary:** Per-instance `table inet paqet_ir_<slug>` (with `iptables`/`ip6tables` fallback) scoped strictly to peer IP + `tunnel_port`, paired with a continuous outbound `RST` detector that fails closed (`/healthz` → `503`) if the kernel ever leaks a `RST`.
- **Operations-First SSH UX:** Zero-hardcode interactive setup wizard (`paqet-ir init`), SHA-256-verified `paqet-ir://` pairing tokens, full-screen Bubble Tea TUI (`paqet-ir manage`), scriptable CLI, and preflight/live diagnostics (`paqet-ir doctor [--live]`).

---

## Architecture & Auto-Fallback

### End-to-End Server-to-Server Topology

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

### `auto` Stealth Mode Behavior

```mermaid
flowchart TD
    START["New Tunnel Session<br/>(stealth.mode: auto)"] --> TRY_TLS["Try tls13_real<br/>Shadow TCP SYN + uTLS ClientHello<br/>+ Masked SessionID HMAC"]
    TRY_TLS --> CHECK{"Handshake<br/>Succeeded?"}
    CHECK -- "Yes" --> TLS_DATA["Active: tls13_real<br/>ExportKeyingMaterial -> ChaCha20-Poly1305<br/>KCP + smux v2 Data Mode"]
    CHECK -- "No (SYN / ClientHello dropped)" --> FRESH["Close attempt & allocate<br/>fresh ephemeral source port"]
    FRESH --> FALLBACK["Fallback: stateless_psk (Zero-SYN)<br/>TLS AppData Init + Ephemeral X25519 C_pub<br/>Server Confirm S_pub -> HKDF-SHA256 PFS"]
    FALLBACK --> PSK_DATA["Active: stateless_psk<br/>Sticky cooldown (0 SYN emitted)<br/>Periodic tls13_real recovery probe on rotation"]
```

---

## Management TUI & CLI Preview

Launch `sudo paqet-ir manage` over SSH for a full-screen Bubble Tea TUI with live 2-second telemetry, stealth/profile/family switching, service restart & isolated firewall lifecycle, `doctor` diagnostics, and live `journalctl` logs:

<p align="center">
  <img src="assets/tui-preview.svg" alt="paqet-ir manage interactive Bubble Tea TUI preview" width="100%" />
</p>

Or inspect tunnels directly via scriptable CLI commands (`paqet-ir list`, `paqet-ir status`):

<p align="center">
  <img src="assets/cli-preview.svg" alt="paqet-ir list and status CLI output preview" width="100%" />
</p>

---

## Prerequisites

| Requirement | Details |
|---|---|
| **Operating System** | Linux `x86_64` or `arm64` (tested on Ubuntu 24.04 LTS & Ubuntu 26.04 LTS; kernel `>= 5.15`) |
| **Firewall** | `nftables` (`nft`, preferred) — falls back to `iptables`/`ip6tables` automatically |
| **Capture Library** | `libpcap` runtime (`libpcap0.8` or `libpcap0.8t64`, installed automatically by `scripts/install.sh`) |
| **Privileges** | Root for installation; `systemd` runs each instance with least-privilege `CAP_NET_RAW` + `CAP_NET_ADMIN` |
| **Network** | Static public IPv4 and/or static public IPv6 on **both** Iran and Foreign servers |
| **TLS Certificate** | Any valid PEM cert + key for your domain on the Foreign server (required for `tls13_real` and `auto`; not needed for pure `stateless_psk`) |

---

## Quick Start Guide

### 1. Install `paqet-ir`

#### Option A — Prebuilt Binary from GitHub Releases (Recommended)

Run on the Foreign server (and on the Iran server if GitHub is reachable):

```bash
curl -fsSL https://raw.githubusercontent.com/lackofleak/paqet-ir/main/scripts/install.sh -o install.sh
chmod +x install.sh
sudo ./install.sh --from-release lackofleak/paqet-ir --version v1.2.0
```

`install.sh` downloads `paqet-ir-linux-<arch>`, verifies its `SHA-256` checksum, installs `libpcap`, creates `/etc/paqet-ir` (`0700`), and installs the hardened `paqet-ir@.service` systemd template.

#### Option B — Offline Binary Upload (For Filtered Iran VPS)

Download `paqet-ir-linux-amd64`, `paqet-ir-linux-amd64.sha256`, and `scripts/install.sh` on your Foreign server or local machine, copy them via `scp`, and install offline:

```bash
# On the Iran server:
cd /tmp
sha256sum -c paqet-ir-linux-amd64.sha256
sudo bash /tmp/install.sh --binary /tmp/paqet-ir-linux-amd64
rm -f /tmp/paqet-ir-linux-amd64 /tmp/paqet-ir-linux-amd64.sha256 /tmp/install.sh
```

#### Option C — Build from Source

Requires Go `>= 1.27`, `gcc`, `pkg-config`, and `libpcap-dev` (or Docker for reproducible Ubuntu 24.04 builds):

```bash
# Local native build (outputs dist/paqet-ir-linux-amd64 + .sha256):
make build-local

# Or reproducible cross-distro Ubuntu 24.04 Docker build:
make release

# Or build & install directly on the target host:
sudo ./scripts/install.sh
```

---

### 2. Generate a 32-Byte Pre-Shared Key (PSK)

If configuring YAML manually (note: `paqet-ir init` generates one automatically):

```bash
openssl rand -hex 32
```

Use the exact same 64-character hex (or 32-byte base64) PSK on both Iran and Foreign servers.

---

### 3. Prepare a TLS Certificate on the Foreign Server (for `tls13_real` / `auto`)

`paqet-ir` works with **any** valid PEM certificate and private key matching `stealth.sni`, and automatically **hot-reloads renewed certificates** via `CertReloader` without restarting the service:

| Certificate Tool | Typical `cert_file` | Typical `key_file` |
|---|---|---|
| **Certbot (Let's Encrypt)** | `/etc/letsencrypt/live/tunnel.example.com/fullchain.pem` | `/etc/letsencrypt/live/tunnel.example.com/privkey.pem` |
| **Caddy** | `/var/lib/caddy/.local/share/caddy/certificates/.../tunnel.example.com.crt` | `/var/lib/caddy/.local/share/caddy/certificates/.../tunnel.example.com.key` |
| **`acme.sh`** | `/root/.acme.sh/tunnel.example.com_ecc/fullchain.cer` | `/root/.acme.sh/tunnel.example.com_ecc/tunnel.example.com.key` |
| **Nginx / Custom PEM** | `/etc/ssl/certs/tunnel.example.com.pem` | `/etc/ssl/private/tunnel.example.com.key` |

*(The systemd unit sets `ProtectHome=read-only`, allowing read access to certs under `/root` or `/etc/letsencrypt` without granting write access.)*

---

### 4. Configure Foreign (`kharej`) & Iran (`iran`) Nodes

> **Fastest Path — Interactive Wizard:** Run `sudo paqet-ir init` on the **Foreign** server first. It auto-discovers interfaces, gateways, MTUs, and occupied ports, writes `/etc/paqet-ir/<slug>.yaml` (`0600`), and prints a checksummed `paqet-ir://...` pairing token. Then run `sudo paqet-ir init` on the **Iran** server and paste the token.

Alternatively, write minimal manual configs directly (see full annotated templates in [`examples/kharej.example.yaml`](examples/kharej.example.yaml) and [`examples/iran.example.yaml`](examples/iran.example.yaml)):

#### Foreign Server (`/etc/paqet-ir/edge-eu.yaml`)

```yaml
role: "kharej"
instance: "edge-eu"

network:
  interface: "auto"
  mode: "dual"
  prefer_ipv6: true
  peer_ipv4: "203.0.113.10"      # Iran server static public IPv4
  peer_ipv6: "2001:db8:1::10"    # Iran server static public IPv6
  tunnel_port: 9443

stealth:
  mode: "auto"                   # Accepts tls13_real + stateless_psk on port 9443
  sni: "tunnel.example.com"
  psk: "PLACEHOLDER_GENERATE_WITH_OPENSSL"
  cert_file: "/etc/letsencrypt/live/tunnel.example.com/fullchain.pem"
  key_file: "/etc/letsencrypt/live/tunnel.example.com/privkey.pem"
  fallback_addr: "127.0.0.1:8443" # Optional local HTTPS decoy (Nginx / Caddy)
  rst_canary: true

transport:
  profile: "balanced"

allowed_targets:
  - "127.0.0.1:28001"            # Fail-closed loopback backend port(s)

status:
  enabled: true
  listen: "127.0.0.1:19101"
```

#### Iran Server (`/etc/paqet-ir/edge-eu.yaml`)

```yaml
role: "iran"
instance: "edge-eu"

network:
  interface: "auto"
  mode: "dual"
  prefer_ipv6: true
  peer_ipv4: "198.51.100.20"     # Foreign server static public IPv4
  peer_ipv6: "2001:db8:2::20"    # Foreign server static public IPv6
  tunnel_port: 9443

stealth:
  mode: "auto"                   # Tries tls13_real, auto-falls back to stateless_psk
  sni: "tunnel.example.com"
  utls_fingerprint: "chrome"
  psk: "PLACEHOLDER_GENERATE_WITH_OPENSSL"
  rst_canary: true

transport:
  profile: "balanced"

forwards:
  - name: "backend-tcp"
    protocol: "tcp"
    listen: "127.0.0.1:18001"    # Local Iran backend connects here
    target: "127.0.0.1:28001"    # Reaches Foreign loopback target

status:
  enabled: true
  listen: "127.0.0.1:19101"
```

Lock down config permissions on both servers:

```bash
sudo chmod 0600 /etc/paqet-ir/edge-eu.yaml
```

---

### 5. Apply Firewall Rules, Start via `systemd`, & Verify

The `paqet-ir@.service` unit runs `paqet-ir fw apply` automatically in `ExecStartPre` and `paqet-ir fw remove` in `ExecStopPost`. You can also test preflight checks and firewall rules explicitly first:

```bash
# 1. Run preflight diagnostics (capabilities, libpcap, routes/MTU, certs, ports):
sudo paqet-ir doctor -c /etc/paqet-ir/edge-eu.yaml

# 2. (Optional) Preview or apply scoped nftables rules manually:
sudo paqet-ir fw show -c /etc/paqet-ir/edge-eu.yaml
sudo paqet-ir fw apply -c /etc/paqet-ir/edge-eu.yaml

# 3. Enable & start the instance on BOTH Foreign and Iran servers:
sudo systemctl enable --now paqet-ir@edge-eu.service

# 4. Verify live status & confirm RST_LEAKS == 0:
sudo paqet-ir list
sudo paqet-ir status edge-eu
```

For day-to-day operations, launch the interactive TUI or use direct scriptable commands:

```bash
sudo paqet-ir manage                          # Interactive Bubble Tea TUI (text fallback on non-TTY)
sudo paqet-ir status edge-eu --watch          # Live refreshing telemetry (--json also supported)
sudo paqet-ir doctor -c /etc/paqet-ir/edge-eu.yaml --live   # Active peer handshake + RST probe
sudo paqet-ir profile edge-eu eco             # Atomically switch KCP profile & verify /healthz
sudo paqet-ir family edge-eu dual-v4          # Switch IPv4/IPv6 preference (dual-v6|dual-v4|ipv6|ipv4)
sudo paqet-ir mode edge-eu auto               # Switch stealth mode (tls13_real|stateless_psk|auto)
sudo paqet-ir token edge-eu                   # Re-export Kharej paqet-ir:// pairing token
sudo paqet-ir logs edge-eu -f                 # Follow journald logs
```

---

### 6. Connect Any Backend (Transport-Agnostic Loopback Forwarding)

`paqet-ir` is completely **protocol-agnostic** — it simply bridges `Iran 127.0.0.1:18001` ══▶ `Foreign 127.0.0.1:28001` over an already-authenticated, `ChaCha20-Poly1305` encrypted WAN tunnel. Because traffic on `127.0.0.1` never leaves loopback unencrypted, inner TLS/Reality between the two servers is unnecessary (avoiding double encryption and extra handshake RTT).

<details>
<summary><strong>Xray / V2Ray / 3x-ui / Marzban (VLESS Loopback Snippet)</strong></summary>

**Foreign Server Inbound** (listen strictly on `127.0.0.1:28001`):

```json
{
  "tag": "paqet-in",
  "listen": "127.0.0.1",
  "port": 28001,
  "protocol": "vless",
  "settings": {
    "clients": [{ "id": "11111111-2222-3333-4444-555555555555" }],
    "decryption": "none"
  },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

**Iran Server Outbound** (dial `127.0.0.1:18001`):

```json
{
  "tag": "paqet-out",
  "protocol": "vless",
  "settings": {
    "vnext": [{
      "address": "127.0.0.1",
      "port": 18001,
      "users": [{ "id": "11111111-2222-3333-4444-555555555555", "encryption": "none" }]
    }]
  },
  "streamSettings": { "network": "tcp", "security": "none" }
}
```

</details>

<details>
<summary><strong>sing-box (Loopback Inbound & Outbound Snippet)</strong></summary>

**Foreign Server Inbound:**

```json
{
  "type": "vless",
  "tag": "paqet-in",
  "listen": "127.0.0.1",
  "listen_port": 28001,
  "users": [{ "uuid": "11111111-2222-3333-4444-555555555555" }]
}
```

**Iran Server Outbound:**

```json
{
  "type": "vless",
  "tag": "paqet-out",
  "server": "127.0.0.1",
  "server_port": 18001,
  "uuid": "11111111-2222-3333-4444-555555555555"
}
```

</details>

<details>
<summary><strong>SSH, Hysteria, WireGuard, or Any Custom TCP / UDP Service</strong></summary>

- **TCP services (e.g., SSH jump):** Point a forward entry to `target: "127.0.0.1:22"` (and allow it in Foreign `allowed_targets`), then run `ssh -p 18001 user@127.0.0.1` on the Iran server.
- **UDP services (e.g., Hysteria / WireGuard / gaming):** Add a forward entry with `protocol: "udp"` (`listen: "127.0.0.1:18002"` → `target: "127.0.0.1:28002"`). `paqet-ir` transports UDP datagrams over length-prefixed framing on top of KCP ARQ/FEC.

</details>

---

## Stealth Modes & Transport Profiles

### Stealth Modes (`stealth.mode`)

| Mode | Wire Handshake | Key Exchange & Encryption | Active Probe Handling | Best Used When |
|---|---|---|---|---|
| **`tls13_real`** | Full Linux Shadow TCP + real `uTLS` TLS 1.3 handshake | TLS 1.3 ECDHE `ExportKeyingMaterial` → directional `ChaCha20-Poly1305` | Transparent relay to local HTTPS decoy (`fallback_addr`) | Standard censorship environments where TLS 1.3 passes normally |
| **`stateless_psk`** | Zero-`SYN`, zero-`ClientHello` TLS AppData initiation | Ephemeral **X25519 PFS** + `PSK` via `HKDF-SHA256` → `ChaCha20-Poly1305` | Constant-time MAC check; **silent drop** (0 reply bytes) | Severe censorship blocking `SYN` or `ClientHello` / SNI |
| **`auto`** *(recommended)* | Tries `tls13_real`, auto-falls back to `stateless_psk` | Matches active mode (PFS in both modes) | Decoy relay on TLS probes; silent drop on non-TLS noise | Production deployments needing resilience without manual intervention |

### KCP Transport Profiles (`transport.profile`)

> **Important:** Match `transport.profile` on **both** Iran and Foreign servers whenever using FEC (`gaming` or `rescue`), because Reed-Solomon shard counts must match on both peers.

| Profile | Parameters (`internal/irconfig`) | Reed-Solomon FEC | `smux` / Stream Buffer | Best Use Case |
|---|---|---|---|---|
| **`eco`** | `nc=1, nodelay=0, int=35ms, wnd=256` | Off (`0/0`) | `2 MiB` / `512 KiB` | Metered Iran VPS bandwidth; prevents retransmit bloat on ~3–5% loss routes |
| **`balanced`** *(default)* | `nc=1, nodelay=1, int=20ms, wnd=1024` | Off (`0/0`) | `4 MiB` / `1 MiB` | General multi-user daily traffic with low overhead (~1.47× on clean links) |
| **`throughput`** | `nc=1, nodelay=1, int=15ms, wnd=2048, acknd=true` | Off (`0/0`) | `8 MiB` / `2 MiB` | Unmetered links needing maximum single-tunnel bulk speed on high-BDP paths |
| **`gaming`** | `nc=1, nodelay=1, int=10ms, wnd=512, acknd=true` | **4 : 1** | `4 MiB` / `2 MiB` | Low-jitter interactive TCP & UDP forwarding |
| **`rescue`** | `nc=1, nodelay=1, int=15ms, wnd=512, acknd=true` | **10 : 3** | `4 MiB` / `2 MiB` | Heavy packet loss (`>5%`) or aggressive ISP shaping/throttling |
| **`custom`** | Starts from `balanced` + `transport.kcp.*` overrides | Configurable | Configurable | Custom route-specific tuning |

See [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md) for live WAN A/B benchmarks across Iran ↔ Europe and Iran ↔ US paths.

---

## Troubleshooting & Clean Uninstall

### Common Issues

1. **Kernel `RST` Leaks / Canary Tripped (`/healthz` returns `503`)**
   - **Cause:** Another firewall manager (`ufw`, `firewalld`, or a manual `nft flush ruleset`) wiped or bypassed `table inet paqet_ir_<instance>`, causing the Linux kernel to emit TCP `RST` packets on the tunnel port.
   - **Fix:** Check the isolated table (`sudo nft list table inet paqet_ir_<instance>`), re-apply with `sudo paqet-ir fw apply -c /etc/paqet-ir/<instance>.yaml`, or restart `sudo systemctl restart paqet-ir@<instance>.service`.
2. **Dynamic IPv6 Expiry or RA Jumbo-MTU Blackholing**
   - **Cause:** Some VPS providers rotate temporary SLAAC IPv6 addresses or advertise an RA MTU of `8900` over a `1500`-byte link.
   - **Fix:** Ensure both servers use a **static** public IPv6 address (or set `network.mode: "ipv4"` if IPv6 is unstable), and keep `network.mtu_ipv6: 1200` (default). Run `sudo paqet-ir doctor -c /etc/paqet-ir/<instance>.yaml` to inspect route vs. link MTU warnings.
3. **NAT / CGNAT / Carrier TCP SYN-Proxy Failures**
   - **Cause:** `paqet-ir` requires direct L3 reachability between static public IPs. Intermediate NAT devices rewrite ports/sequence numbers and SYN-Proxies intercept raw TCP handshakes.
   - **Fix:** Deploy strictly on VPS/dedicated hosts with static public IPs. If a transit path selectively drops `SYN`/`ClientHello` between two public servers, switch both peers to `stealth.mode: "auto"` or `"stateless_psk"`.
4. **Handshake Succeeds, Zero Data Flows (FEC Mismatch)**
   - **Cause:** One peer is running a FEC profile (`gaming` or `rescue`) while the other is running a non-FEC profile (`eco`, `balanced`, `throughput`).
   - **Fix:** Align both peers with `sudo paqet-ir profile <instance> <profile>`.

### Clean Removal & Full Uninstall

```bash
# 1. Remove an instance cleanly (stops/disables systemd unit, deletes isolated nftables table & YAML):
sudo paqet-ir remove edge-eu

# 2. Verify zero leftover paqet_ir_* nftables tables:
sudo nft list tables | grep paqet_ir || echo "Clean"

# 3. Full binary & unit uninstall (after removing all instances):
sudo rm -f /usr/local/bin/paqet-ir /etc/systemd/system/paqet-ir@.service
sudo systemctl daemon-reload
sudo rm -rf /etc/paqet-ir /var/lib/paqet-ir
```

---

## Security & Disclaimer

- Please read [`SECURITY.md`](SECURITY.md) for vulnerability disclosure and operational security practices (never commit PSKs or expose `status.listen`).
- **Disclaimer:** This software is provided strictly for lawful network administration, privacy, research, and resilient server-to-server connectivity. Users are solely responsible for complying with applicable laws and terms of service.
- **License:** Released under the [MIT License](LICENSE).
