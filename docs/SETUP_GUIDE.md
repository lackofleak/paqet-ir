# `paqet-ir` Setup Wizard & Surgical Uninstall Guide

<p align="center">
  <strong>🇬🇧 English</strong> &nbsp;·&nbsp; <a href="SETUP_GUIDE.fa.md"><strong>🇮🇷 نسخه فارسی (Persian)</strong></a> &nbsp;·&nbsp; <a href="../README.md"><strong>← Back to README</strong></a>
</p>

This guide is the complete field-by-field reference for the `paqet-ir init` interactive setup wizard (Bubble Tea TUI + smart numbered text fallback) and the surgical `paqet-ir uninstall` host cleanup command.

> [!NOTE]
> All IP addresses and domains in this guide (`203.0.113.10`, `198.51.100.20`, `2001:db8:1::1`, `2001:db8:2::20`, `tunnel.example.com`) are RFC 5737 / RFC 3849 / RFC 2606 documentation placeholders. Replace them with your own servers' static public IPs and domain.

---

## Table of Contents

1. [Wizard Overview & Controls](#1-wizard-overview--controls)
2. [Port Map & Loopback Architecture](#2-port-map--loopback-architecture)
3. [Kharej (Foreign) Guided Inputs](#3-kharej-foreign-guided-inputs)
4. [Iran (Domestic) Guided Inputs](#4-iran-domestic-guided-inputs)
5. [Optional Advanced v2 Tuning](#5-optional-advanced-v2-tuning)
6. [Review, Confirmation & Systemd Activation](#6-review-confirmation--systemd-activation)
7. [Removing Instances vs Full Surgical Uninstall](#7-removing-instances-vs-full-surgical-uninstall)

---

## 1. Wizard Overview & Controls

`paqet-ir init` is a zero-hardcode guided setup tool that inspects the host, validates every setting live, and generates a `0600` YAML config under `/etc/paqet-ir/<instance>.yaml` (plus a `paqet-ir://...` pairing token on Kharej).

### Hybrid Execution Mode & CLI Flags

```bash
sudo paqet-ir init [--config-dir /etc/paqet-ir] [--plain] [--no-start]
```

| Flag / Env Var | Default | Behavior |
| :--- | :--- | :--- |
| *(default on TTY)* | Interactive TUI | Automatically launches the full-screen Bubble Tea TUI whenever `stdin` and `stdout` are interactive terminals and `TERM` is not `dumb`. |
| `--plain` | `false` | Forces the smart numbered text fallback even on an interactive TTY. Automatically used on non-TTY pipes or `TERM=dumb`. Accepts **both** option numbers (`1..N`) and case-insensitive option names (e.g., `1` or `kharej`), plus empty `Enter` for defaults. |
| `--no-start` | `false` | Skips the optional post-setup `systemctl enable --now paqet-ir@<instance>.service` prompt. |
| `--config-dir <path>` | `/etc/paqet-ir` | Target directory where `<instance>.yaml` is saved (created with mode `0700` if absent). |
| `NO_COLOR=1` | *(unset)* | Disables ANSI colors in the TUI (switches to a clean monochrome profile with bold/reverse selection highlights). |

### Interactive TUI Keybindings

| Key | Context | Action |
| :--- | :--- | :--- |
| `↑` / `↓` or `j` / `k` | Choice steps | Move highlight cursor up or down |
| `1` .. `9` | Choice steps | Instant quick-select by option number and advance |
| `y` / `n` | Boolean steps | Quick Yes / No selection (`prefer_ipv6`, `zero_chatter`, add forward, `status.enabled`, advanced options, `bond_dual_stack`) |
| `Enter` | All steps | Confirm highlighted choice or submit text input |
| `Esc` | All steps | Step backward to the previous screen (preserves prior answers; stepping back from *"Add another forward?"* re-opens the just-added forward for editing) |
| `Ctrl+U` | Text steps | Clear the entire text input field |
| `Ctrl+W` | Text steps | Delete the last word/segment in text input |
| `Backspace` | Text steps | Delete one character |
| `Ctrl+C` | All steps | Abort setup immediately without writing or modifying any file |

> [!TIP]
> **Multi-line token pasting:** In TUI mode, embedded carriage returns and newlines (`\r`, `\n`) are automatically stripped when you paste a wrapped `paqet-ir://...` pairing token.

### Automatic Host Discovery

Before asking the first question, `paqet-ir init` runs five zero-dependency Linux probes:

1. **NICs, IPv4/IPv6 Routes & Split-NIC Detection:** Discovers active IPv4 and IPv6 addresses, prefix lengths, interface names, default gateways, link MTUs, and IPv6 route MTU. Auto-selects the default `network.mode` (`dual`, `ipv6`, or `ipv4`). If IPv4 and IPv6 reside on different interfaces, `network.interface` remains `"auto"` so split-NIC routing works seamlessly.
2. **MTU & Min-MTU Safeguard:**
   * Defaults are `mtu_ipv4: 1320` and `mtu_ipv6: 1200`. If an IPv6 Router Advertisement (RA) advertises a route MTU larger than the NIC's actual link MTU, the wizard warns and keeps `mtu_ipv6: 1200` to prevent PMTU blackholing.
   * When importing a pairing token on Iran, the **Min-MTU Safeguard** automatically clamps imported `mtu_ipv4` and `mtu_ipv6` against `local_NIC_link_MTU - 80` bytes (80 B L3/L4 + TCP options headroom, bounded to `576..1460` for IPv4 and `1120..1420` for IPv6), strictly using the physical NIC link MTU—never a jumbo RA route MTU. Any clamp is reported clearly on screen.
3. **IPv6 `/64` vs `/128` Rotation Detection:** Checks whether the host's IPv6 interface has a routed `/64` (or broader) prefix. If yes, the Iran wizard offers `ipv6_rotation_cidr` pre-filled with the detected prefix. On single-host `/128` VPS assignments, IPv6 source rotation is automatically skipped/disabled (shown as `/128 rot:off` in the TUI topology bar).
4. **Occupied Port Collision Check:** Parses `/proc/net/{tcp,tcp6,udp,udp6}` directly (TCP `LISTEN` and bound UDP sockets, including IPv6 `::` dual-stack wildcards) to detect live port conflicts for Kharej `tunnel_port`, Iran `forwards[].listen`, and `status.listen`.
5. **Caddy ACME Certificate Discovery (Kharej):** Scans standard Caddy storage paths (`/var/lib/caddy/.local/share/caddy/certificates`, `/root/.local/share/caddy/certificates`, `/etc/caddy/certificates`, `$XDG_DATA_HOME/caddy/certificates`, `$HOME/.local/share/caddy/certificates`) up to depth 4 for matching `<domain>.crt`/`.pem` and `<domain>.key` pairs and checks readability.

---

## 2. Port Map & Loopback Architecture

Users most commonly run into trouble by mixing up the **four distinct port roles** in `paqet-ir`. Use the diagram and table below to keep them strictly separate:

```mermaid
flowchart LR
    subgraph IRAN["Iran Server (203.0.113.10 / 2001:db8:1::1)"]
        direction TB
        IR_PANEL["Iran Panel / Xray Outbound<br/>(3x-ui / Marzban / sing-box)"]
        IR_PAQET["paqet-ir (role: iran)<br/>Loopback Forwarder + Raw-TCP"]
        IR_STATUS["Local Monitoring / manage TUI<br/>GET /status · /healthz · /metrics"]

        IR_PANEL -- "② forwards[].listen<br/>127.0.0.1:18001<br/>(Loopback TCP/UDP)" --> IR_PAQET
        IR_STATUS -. "④ status.listen<br/>127.0.0.1:19101<br/>(Loopback-only HTTP)" .-> IR_PAQET
    end

    subgraph KHAREJ["Kharej Server (198.51.100.20 / 2001:db8:2::20)"]
        direction TB
        KH_PAQET["paqet-ir (role: kharej)<br/>Raw-TCP / TLS 1.3 + Allowlist"]
        KH_PANEL["Kharej Panel / Xray Inbound<br/>(3x-ui / Marzban / sing-box)"]
        KH_STATUS["Local Monitoring / manage TUI<br/>GET /status · /healthz · /metrics"]

        KH_PAQET -- "③ forwards[].target & allowed_targets<br/>127.0.0.1:28001<br/>(Loopback TCP/UDP)" --> KH_PANEL
        KH_STATUS -. "④ status.listen<br/>127.0.0.1:19101<br/>(Loopback-only HTTP)" .-> KH_PAQET
    end

    IR_PAQET == "① Kharej External tunnel_port<br/>198.51.100.20:9443 / [2001:db8:2::20]:9443<br/>(Encrypted Raw-TCP / TLS 1.3 Wire)" ==> KH_PAQET
```

| # | Port Role | Config Field | Where It Lives | Visibility & Example |
| :-: | :--- | :--- | :--- | :--- |
| **①** | **Kharej External Tunnel Port** | `network.tunnel_port` | Kharej (public) | Public TCP port Iran connects to over the encrypted raw-TCP/TLS wire (e.g., `9443`). Never exposed on Iran. |
| **②** | **Iran Local Loopback Listen** | `forwards[].listen` | Iran (loopback) | Local port where Iran's Xray/3x-ui **Outbound** sends traffic into `paqet-ir` (e.g., `127.0.0.1:18001`). |
| **③** | **Kharej Loopback Target & Allowlist** | `forwards[].target` (Iran) & `allowed_targets` (Kharej) | Kharej (loopback) | Local port where Kharej's Xray/3x-ui **Inbound** listens (e.g., `127.0.0.1:28001`). Kharej enforces `allowed_targets` as a fail-closed whitelist. |
| **④** | **Local Telemetry / Status Port** | `status.listen` | Iran and/or Kharej (loopback) | Strictly loopback-only (`127.0.0.1` or `::1`) HTTP endpoint serving `/status`, `/healthz`, and Prometheus `/metrics` (e.g., `127.0.0.1:19101`). |

> [!TIP]
> **Bare-Port Shortcut:** Anywhere the wizard asks for a local endpoint (`forwards[].listen`, `forwards[].target`, `allowed_targets`, `fallback_addr`, or `status.listen`), you can type a bare port number such as `2053` and the wizard automatically normalizes it to `127.0.0.1:2053` (with a live preview in TUI mode). Full literal IPv4 `IP:port` (e.g., `127.0.0.1:2053`) and bracketed IPv6 loopback (`[::1]:2053`) are also accepted.
>
> *Scope rules:* `forwards[].listen`, `forwards[].target`, and `allowed_targets` accept loopback (`127.0.0.1` / `::1`) or private IPs (wildcards `0.0.0.0`/`::` and public IPs are rejected). `status.listen` strictly requires loopback (`127.0.0.1` or `::1`) only.

---

## 3. Kharej (Foreign) Guided Inputs

Always run `sudo paqet-ir init` on your **Kharej** server first so it generates the `paqet-ir://...` pairing token for Iran.

| Field / YAML Key | Condition / When Shown | Default | Validation Rules & Behavior |
| :--- | :--- | :--- | :--- |
| `role` | Always (Step 1) | — | Select `kharej` (Foreign exit) or `iran` (Domestic relay). |
| `instance` | Always | — | Unique lowercase slug matching `^[a-z0-9][a-z0-9_-]{0,31}$` (1–32 chars, e.g., `edge-eu`). Maps to `<config-dir>/<instance>.yaml` and `paqet-ir@<instance>.service`. If the file already exists, an overwrite guard protects it at confirmation time. |
| `network.mode` | Always | Auto-detected (`dual`, `ipv6`, or `ipv4`) | Selects IP families carrying tunnel traffic (`dual`, `ipv6`, or `ipv4`). |
| `network.prefer_ipv6` | Only when `mode == dual` | `true` (Yes) | Chooses IPv6 as primary path with automatic IPv4 failover (`false` when `mode == ipv4`, `true` when `mode == ipv6`). |
| Kharej public IPv4 / IPv6 *(for pairing token)* | Only if required by `mode` **and** not auto-detected by `netdisc` | Auto-detected | Validated non-unspecified, non-multicast literal IPv4/IPv6 (e.g., `198.51.100.20`, `2001:db8:2::20`). Embedded into the pairing token for Iran; Kharej YAML keeps `local_ipv4: auto`, `local_ipv6: auto`, `interface: auto`. |
| `network.tunnel_port` | Always | *(no default)* | Integer `1..65535`. Checked live against all occupied host TCP sockets. If occupied, rejected unless you append `!` (e.g., `443!`) to force override when intentionally sharing the port with a decoy fallback. |
| `stealth.mode` | Always | `auto` | • `auto` *(Recommended)*: Real TLS 1.3 handshake with automatic zero-SYN `stateless_psk` fallback.<br>• `tls13_real`: Real Shadow TCP + uTLS 1.3 handshake with certificate & decoy fallback.<br>• `stateless_psk`: Zero-SYN X25519 PFS 0-RTT PSK mode (no TLS cert, SNI, or fallback needed).<br>*(A 32-byte cryptographic `stealth.psk` is automatically generated on Kharej.)* |
| TLS Certificate (`sni`, `cert_file`, `key_file`) | Skipped when `stealth.mode == stateless_psk` | Discovered Caddy certs, or manual | If Caddy ACME certs are found, choose one directly (readability is checked immediately) or select `Manual entry` (`0` / `manual` in `--plain`). Manual mode prompts for:<br>• `stealth.sni`: Valid FQDN (`<= 253` chars, at least 2 DNS labels, not an IP).<br>• `stealth.cert_file` & `stealth.key_file`: Readable PEM file paths. *(If paths are under `/root/` or `/home/`, the wizard prints a reminder about systemd `ProtectHome=true`.)* |
| `stealth.fallback_addr` | Skipped when `stealth.mode == stateless_psk` | *(empty = built-in TLS 404)* | Optional decoy server for unauthenticated/active-probe TLS connections. Accepts bare port (`443` → `127.0.0.1:443`), `host:port`, or empty for built-in TLS 404. |
| `allowed_targets` | Always | *(empty = any loopback)* | Comma-separated fail-closed whitelist of local endpoints Iran forwards are permitted to dial (e.g., `28001` or `127.0.0.1:28001,[::1]:28002`). Bare ports normalize to `127.0.0.1:<port>`. Rejects duplicates, wildcards, and public IPs. Empty allows any loopback (`127.0.0.1`/`::1`). |
| `transport.profile` | Always | `balanced` | `balanced` *(default, daily multi-user)*, `eco` *(metered VPS, 40 ms tick)*, `gaming` *(10 ms tick, 4:1 RS FEC)*, `throughput` *(high-BDP bulk speed, no FEC)*, `rescue` *(heavy loss, 10:3 FEC, locked safe MTU)*, or `custom` *(balanced baseline for manual YAML overrides)*. |
| Iran `network.peer_ipv4` / `network.peer_ipv6` | Prompted for each family enabled by `network.mode` | *(required)* | Static public IPv4/IPv6 of your Iran relay server (e.g., `203.0.113.10`, `2001:db8:1::1`). **Required** to strictly scope kernel BPF capture filters and `eBPF TCX` / `nftables` Zero-RST suppression so unrelated host traffic (SSH, web servers, Docker) is never touched. |
| `status.enabled` & `status.listen` | Always (`listen` only if enabled) | `false` (disabled) | Enables loopback-only `/status`, `/healthz`, and Prometheus `/metrics` HTTP server. `status.listen` accepts bare port (`19101` → `127.0.0.1:19101`) or loopback `IP:port` / `[::1]:port`; checked against `tunnel_port` and occupied host TCP sockets. |

---

## 4. Iran (Domestic) Guided Inputs

### Pairing Token Import vs Manual Setup

On Iran (`role: iran`), the first step prompts for a Kharej pairing token (`paqet-ir://...`):

* **Token Import (Recommended):** Paste the token printed at the end of Kharej setup. The wizard verifies its embedded SHA-256 checksum and auto-fills `instance`, `mode`, `prefer_ipv6`, `peer_ipv4`/`peer_ipv6`, `tunnel_port`, `stealth.mode`, `stealth.cipher`, `stealth.sni`, `stealth.psk`, `transport.profile` (pre-selected), `transport.engine`, `network.multipath.mode` (plus `bond_dual_stack=true` when `mode == dual`), `utls_fingerprint`, `idle.zero_chatter`, and clamps imported `mtu_ipv4`/`mtu_ipv6` via the **Min-MTU Safeguard** (`local_NIC_link_MTU - 80`).
* **Manual Setup:** Press `Enter` on an empty input to enter every peer and stealth field manually.

### Iran Field Reference

| Field / YAML Key | Condition / When Shown | Default | Validation Rules & Behavior |
| :--- | :--- | :--- | :--- |
| Pairing Token | Always (Step 2 on Iran) | *(empty = manual)* | Must start with `paqet-ir://` and pass SHA-256 envelope & schema validation. |
| `instance` | Manual setup only | — | `^[a-z0-9][a-z0-9_-]{0,31}$`. |
| `network.mode` & `prefer_ipv6` | Manual setup only (`prefer_ipv6` only if `dual`) | Auto-detected / `true` | Must match Kharej's `network.mode`. |
| Kharej `peer_ipv4` / `peer_ipv6` | Manual setup only (per `mode`) | — | Reachable static public IPv4/IPv6 of your Kharej server. |
| `network.tunnel_port` | Manual setup only | *(no default)* | Kharej's public TCP tunnel port (`1..65535`; no local collision check since it is remote). |
| `stealth.mode` | Manual setup only | `auto` | Must match Kharej (`auto`, `tls13_real`, or `stateless_psk`). |
| `stealth.sni` | Manual setup only; skipped if `stateless_psk` | — | Valid FQDN matching Kharej's TLS certificate. |
| `stealth.psk` | Manual setup only | — | 32-byte shared secret from Kharej YAML (44-char base64 or 64-char hex). |
| `stealth.utls_fingerprint` | Manual setup only; skipped if `stateless_psk` | `chrome` | Browser TLS 1.3 ClientHello fingerprint: `chrome` *(Recommended)*, `firefox`, `safari`, or `randomized`. |
| `stealth.idle.zero_chatter` | Manual setup only | `true` (Yes) | When `true`, closes idle tunnel sockets cleanly so zero periodic keepalive beacons leak during silence. |
| `network.ipv6_rotation_cidr` | Only when `mode` includes IPv6 **and** host auto-discovery detects a routed `/64` (or broader) prefix | Detected `/64` prefix | Accepts any routable unicast IPv6 CIDR with prefix length `/64..128` (auto-masked), or `"none"` / `"off"` / `"no"` to disable. **Auto-skipped** on `/128` single-host VPSes. |
| `transport.profile` | Always | Imported profile (or `balanced`) | `balanced`, `eco`, `gaming`, `throughput`, `rescue`, or `custom`. Match on both servers when using FEC (`gaming` or `rescue`). |
| `forwards[].name` | Always (repeats per forward) | — | Non-empty unique name within the instance (e.g., `vless-main`), used in generated Xray/3x-ui outbound tags (`paqet-ir-<name>`) and telemetry. |
| `forwards[].protocol` | Always (per forward) | `tcp` | • `tcp`: TCP stream forward (VLESS / VMess / Trojan / HTTP proxy).<br>• `udp`: UDP datagram forward (DNS / QUIC / WireGuard / gaming). **v2 UDP Datagram Bypass:** With `transport.engine: v2`, UDP forwards default to `transport.udp_mode: datagram`, sending unreliable datagrams directly without TCP Head-of-Line blocking. |
| `forwards[].listen` | Always (per forward) | *(no default)* | Iran local loopback address where your Iran Xray/3x-ui Outbound connects. Accepts bare port (`18001` → `127.0.0.1:18001`), loopback/private `IP:port`, or `[::1]:port`. Live-checked against occupied sockets (for the selected protocol) and intra-session duplicates. |
| `forwards[].target` | Always (per forward) | *(no default)* | Kharej loopback target address where your Kharej Xray/3x-ui Inbound listens. Accepts bare port (`28001` → `127.0.0.1:28001`), loopback/private `IP:port`, or `[::1]:port`. Must be allowed by Kharej's `allowed_targets` if set. |
| Add another forward? | After each forward | `No` | Choose `Yes` to add multiple TCP and/or UDP mappings over the same encrypted tunnel. |
| `status.enabled` & `status.listen` | Always (`listen` only if enabled) | `false` (disabled) | Loopback-only `/status`, `/healthz`, and `/metrics` endpoint. Checked against all configured Iran TCP `forwards[].listen` ports and occupied host TCP sockets. |

---

## 5. Optional Advanced v2 Tuning

Near the end of both Kharej and Iran setup, the wizard asks:

> **Configure advanced v2 options (Multi-Path, Anti-DPI Desync, Engine, Cipher, Firewall)?** *(default: `No`)*

Leaving this at `No` applies optimal `v2.0.0` defaults (`engine=v2`, `cipher=auto`, `firewall=auto`, `multipath=off` or imported value, `desync=none`, `pool.sessions=2`, `rotate=20m..45m`). Choose `Yes` to customize:

| Setting / YAML Key | Role | Condition | Options / Range | Default | Notes |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `stealth.desync.strategy` | Iran | Advanced = Yes | `none`, `auto`, `split_disorder`, `ttl_poison` | `none` | `auto` activates the 5-step **Auto-Puncher** that probes and locks onto a working DPI bypass. `split_disorder` splits ClientHello out-of-order across SNI. `ttl_poison` injects a decoy segment before the real handshake. *(Custom TCP flag schedules via `custom_flags` are configurable in YAML.)* |
| `stealth.desync.poison_mode` | Iran | `strategy == ttl_poison` | `ttl`, `badsum` | `ttl` | `ttl` expires the decoy at low IP TTL / HopLimit before Kharej; `badsum` uses a corrupted TCP checksum silently dropped by Kharej's kernel. |
| `stealth.desync.poison_ttl` | Iran | `strategy == ttl_poison` | Integer `1..16` | `5` | Hop limit for decoy packets (`3..6` typically crosses ISP DPI while expiring before Kharej). |
| `network.multipath.mode` | Both | Advanced = Yes | `off`, `auto`, `stripe`, `redundant` | `off` *(or token)* | Active-Active multi-path scheduling (`stripe` aggregates bandwidth; `redundant` duplicates packets for severe loss). Kharej embeds this choice in its pairing token. |
| `network.multipath.bond_dual_stack` | Iran | `multipath.mode != off` **and** `mode == dual` | `true` / `false` | `true` | Sends traffic concurrently over both IPv6 and IPv4 peers when both are healthy. |
| `network.multipath.ipv6_stripes` | Iran | `multipath.mode != off` **and** `ipv6_rotation_cidr != ""` | Integer `1..4` | `2` | Number of concurrent distinct source IPv6 addresses striped from `ipv6_rotation_cidr`. |
| `pool.sessions` | Iran | Advanced = Yes | Integer `1..8` | `2` | Number of concurrent encrypted tunnel sessions maintained in the pool. |
| `pool.rotate_min_duration` | Iran | Advanced = Yes | Go duration `>= 1m` | `20m` | Minimum session lifetime before proactive rotation to a fresh ephemeral port / IPv6 source. |
| `pool.rotate_max_duration` | Iran | Advanced = Yes | Go duration `>= rotate_min_duration` | `45m` | Maximum lifetime before forced rotation (actual interval is randomized uniformly between min and max). |
| `firewall.backend` | Both | Advanced = Yes | `auto`, `ebpf`, `nftables` | `auto` | `auto` prefers pure-Go `eBPF TCX` egress RST guard (Linux `>= 6.6`) with automatic fallback to isolated `nftables`; `ebpf` requires kernel `>= 6.6`; `nftables` uses isolated `nftables`/`iptables` only. |
| `transport.engine` | Both | Advanced = Yes | `v2`, `legacy_kcp` | `v2` *(or token)* | `v2` enables native `irproto` v2 (BBRv2 pacing, 512-bit SACK, Multi-Path, UDP datagram bypass); `legacy_kcp` is for rolling migrations with v1 peers. **Must match on both servers.** |
| `stealth.cipher` | Both | Advanced = Yes | `auto`, `aes128gcm`, `chacha20poly1305` | `auto` *(or token)* | `auto` selects hardware-accelerated `AES-128-GCM` on AES-NI CPUs or `ChaCha20-Poly1305` otherwise. Propagated in Kharej's pairing token. |

---

## 6. Review, Confirmation & Systemd Activation

### Review Card & Overwrite Safety

* **TUI Mode:** Displays a full **Configuration Summary** card showing the target path (`mode 0600`), role/instance, network mode, peer endpoint & port, stealth & cipher settings, TLS paths/decoy (Kharej), desync/pool/forwards (Iran), transport engine/profile/multipath, firewall backend, and status endpoint.
  * If `<config-dir>/<instance>.yaml` **does not exist**, the default choice is `1) Save configuration`.
  * If `<config-dir>/<instance>.yaml` **already exists**, a warning banner is shown and the cursor defaults safely to `2) Go back (do not overwrite)` so pressing `Enter` accidentally never clobbers an active tunnel.
* **Plain Mode (`--plain`):** If `<config-dir>/<instance>.yaml` already exists, prompts `Overwrite existing configuration <path>? [y/N]` (default `No` → aborts cleanly without touching the file).

### Post-Save Outputs & Systemd Activation

After passing full schema validation (`ApplyDefaults` + `Validate`), the wizard writes the YAML file with `0600` permissions (creating the config directory with `0700` if needed) and prints:

* **On Kharej:** The single-line `paqet-ir://...` pairing token and a 3x-ui / Xray loopback inbound reminder.
* **On Iran:** Ready-to-paste 3x-ui / Xray VLESS Outbound JSON snippets (`security: none`, `encryption: none`) for every TCP forward (and port-mapping hints for UDP forwards).

Next, the wizard offers automatic systemd activation:

```text
Enable and start paqet-ir@<instance>.service now? [Y/n]
```

If you confirm, it runs `systemctl enable --now paqet-ir@<instance>.service` and verifies the active unit state via `systemctl is-active`.

**When the systemd activation prompt is automatically skipped:**
* You passed `--no-start`
* The wizard is not running as `root` (`euid != 0`)
* Systemd is not booted (`/run/systemd/system` is absent, e.g., inside a container)
* `/etc/systemd/system/paqet-ir@.service` is not installed
* `systemctl` is not found in `PATH`

### Recommended Verification Commands

```bash
sudo paqet-ir manage                        # Live battle telemetry TUI dashboard
sudo paqet-ir doctor --evade                # Verify AF_PACKET, AES-NI, eBPF TCX, desync & multi-path
sudo paqet-ir status <instance>             # One-shot status, BtlBw, SRTT, RST leaks
sudo systemctl status paqet-ir@<instance>   # Confirm active systemd unit
```

---

## 7. Removing Instances vs Full Surgical Uninstall

Choose the right command depending on whether you are retiring **one tunnel** or removing **`paqet-ir` completely from the host**:

| Aspect | `sudo paqet-ir remove <instance>` | `sudo paqet-ir uninstall` |
| :--- | :--- | :--- |
| **Scope** | Single named tunnel instance (`<instance>`) | Entire `paqet-ir` installation on the host (all instances, including orphaned systemd units) |
| **Stops & disables systemd units** | Only `paqet-ir@<instance>.service` | All `paqet-ir@*.service` units (configured, live, and orphaned `.wants` symlinks) |
| **Firewall cleanup** | Removes only that instance's isolated guard | Removes all `paqet_ir_*` nftables tables & `PAQET_IR_*` iptables/ip6tables rules/chains |
| **Config files (`/etc/paqet-ir`)** | Deletes `<instance>.yaml` | **Kept by default** (`--keep-config`); deleted **only** with `--purge` |
| **Template unit, state dir & binary** | Untouched | Removes `/etc/systemd/system/paqet-ir@.service`, `/var/lib/paqet-ir`, and `/usr/local/bin/paqet-ir` (last) |
| **Dry-run preview** | No | Yes (`paqet-ir uninstall --dry-run`, works without `sudo`) |

### `paqet-ir uninstall` Flags

```bash
# 1. Preview the exact 6-step removal plan without modifying anything (no sudo required):
paqet-ir uninstall --dry-run

# 2. Surgical host uninstall (keeps /etc/paqet-ir/*.yaml backups by default):
sudo paqet-ir uninstall

# 3. Full surgical uninstall INCLUDING deleting /etc/paqet-ir configs:
sudo paqet-ir uninstall --purge

# 4. Non-interactive automation (skip confirmation prompt):
sudo paqet-ir uninstall --purge -y
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--dry-run` | `false` | Inspects the host in read-only mode, prints the exact 6-step removal plan, and exits with zero modifications. Does not require root. |
| `--keep-config` | `true` *(implicit default)* | Preserves the config directory and all `<instance>.yaml` files. Cannot be combined with `--purge`. |
| `--purge` | `false` | Also deletes the config directory (`/etc/paqet-ir`) and all `<instance>.yaml` files. Cannot be combined with `--keep-config`. |
| `-y`, `--yes` | `false` | Skips the interactive `[y/N]` confirmation prompt. |
| `--config-dir <path>` | `/etc/paqet-ir` | Custom directory containing `<instance>.yaml` files. Protected system paths (`/`, `/etc`, `/var`, `/usr`, `/home`, `/root`, `/tmp`, etc.) are refused if targeted for deletion. |

### The 6-Step Surgical Cleanup Order

`paqet-ir uninstall` executes strictly in this order so no stray kernel filters or orphaned services are left behind:

1. **Stop & disable all `paqet-ir@*.service` instances** — Stops and disables every discovered instance unit (from config YAMLs, live `systemd` units, and orphaned `/etc/systemd/system/*.wants/paqet-ir@*.service` symlinks) and removes leftover `.wants` symlinks.
2. **Remove `paqet-ir` firewall artifacts (`paqet_ir_*` / `PAQET_IR_*` only)** — Deletes **only** `inet paqet_ir_*` nftables tables by exact name and **only** `PAQET_IR_*` jump rules/chains in `iptables`/`ip6tables`, plus per-instance firewall cleanup.
3. **Remove systemd template unit & reload daemon** — Deletes `/etc/systemd/system/paqet-ir@.service`, then runs `systemctl daemon-reload` and `systemctl reset-failed 'paqet-ir@*.service'`.
4. **Remove runtime state directory** — Deletes `/var/lib/paqet-ir`.
5. **Preserve or purge configuration directory** — Keeps `/etc/paqet-ir` by default (`--keep-config`); deletes it **only** when `--purge` is passed.
6. **Remove the `paqet-ir` binary last** — Deletes `/usr/local/bin/paqet-ir` (and the running `paqet-ir` executable if located in standard system bin directories) **only if steps 1–5 all succeeded without error**, ensuring the CLI remains available to retry if an earlier step encounters an error.

> [!IMPORTANT]
> **Zero-Impact Host Firewall Guarantee:** `paqet-ir uninstall` **never** runs `nft flush ruleset`, `iptables -F`, or any global firewall reset. UFW, firewalld, Docker bridges/chains, Caddy, SSH, fail2ban, custom nftables/iptables rules, and all non-`paqet-ir` systemd services remain completely untouched.
