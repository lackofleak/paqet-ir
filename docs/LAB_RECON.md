# Lab Host Reconnaissance (`ir-relay`, `us-exit` & `eu-exit`)

> **Collection Method:** Strictly read-only SSH (`ssh -o BatchMode=yes -o ConnectTimeout=8`). Zero remote mutations, zero firewall/service changes, zero private key reads. Secret-free operational inventory for Phase 4 deployment and `doctor` validation.  
> **OPSEC Note:** All IPv4/IPv6 addresses, MAC addresses, hostnames, SSH ports, and domain names below have been anonymized using RFC 5737 / RFC 3849 / RFC 2606 documentation ranges. Kernel versions, NIC topology (split-NIC, `nhid`, RA MTU 8900), and latency measurements are preserved verbatim.

---

## Summary Comparison

| Property | `ir-relay` (Iran Relay) | `us-exit` (US Kharej Exit) | `eu-exit` (EU Kharej Exit) |
|---|---|---|---|
| **SSH Status** | Reachable (read-only) | Reachable (read-only) | Reachable (read-only) |
| **OS** | Ubuntu 24.04.5 LTS (`noble`, `glibc 2.39`) | Ubuntu 26.04.1 LTS (`resolute`, `glibc 2.43`) | Ubuntu 26.04.1 LTS (`resolute`, `glibc 2.43`) |
| **Kernel** | `6.8.0-149-generic` (`x86_64`) | `7.0.0-48-generic` (`x86_64`) | `7.0.0-48-generic` (`x86_64`) |
| **Firewall Binaries** | `nft`, `iptables`, `ip6tables` | `nft`, `iptables`, `ip6tables` | `nft`, `iptables`, `ip6tables` |
| **IPv4 Default NIC / IP** | `ens192` / `198.51.100.29` (gw `198.51.100.1`) | `eth0` / `203.0.113.192` (gw `203.0.113.1`) | `eth0` / `192.0.2.140` (gw `192.0.2.1`) |
| **IPv6 Default NIC / IP** | `ens224` / `2001:db8:100::641/128` (gw `fe80::1:ff:fe00:1`) | `eth0` / `2001:db8:200::192/64` (gw `fe80::2:ff:fe00:1`) | `eth0` / `2001:db8:300::140/64` (gw `fe80::3:ff:fe00:1`) |
| **Dual-NIC Split?** | **YES** (`ens192` for IPv4, `ens224` for IPv6) | No (both IPv4 & IPv6 on `eth0`) | No (both IPv4 & IPv6 on `eth0`) |
| **NIC Offloads (TSO/GSO/GRO)** | `on` / `on` / `on` on both `ens192` and `ens224` | `on` / `on` / `on` on `eth0` | `on` / `on` / `on` on `eth0` |
| **Existing `nft` Tables** | `ip nat`, `ip filter`, `ip6 nat`, `ip6 filter`, `ip raw` | `ip nat`, `ip filter`, `ip6 nat`, `ip6 filter`, `ip raw` | `ip nat`, `ip filter`, `ip6 nat`, `ip6 filter` |
| **TLS ACME Cert Dir** | Not present (Iran client role does not need server certs) | Present under `/etc/letsencrypt/live/` (or Caddy ACME dir) | Present under `/etc/letsencrypt/live/` (or Caddy ACME dir) |

---

## Host 1: `ir-relay` (Iran Relay VPS)

### System & Firewall
- **Kernel:** `Linux ir-relay-01 6.8.0-149-generic #149-Ubuntu SMP PREEMPT_DYNAMIC x86_64`
- **OS:** Ubuntu 24.04.5 LTS (`noble`)
- **Available Tools:** `/usr/sbin/nft`, `/usr/sbin/iptables`, `/usr/sbin/ip6tables`
- **Existing `nft` Tables:** `table ip nat`, `table ip filter`, `table ip6 nat`, `table ip6 filter`, `table ip raw` (no `paqet_ir_*` tables present).

### Routing, IPv6 & Neighbors
- **IPv4 Default Route:** `default via 198.51.100.1 dev ens192 proto dhcp src 198.51.100.29 metric 100`
- **IPv6 Default Route:** `default via fe80::1:ff:fe00:1 dev ens224 proto ra metric 100 expires 1799sec mtu 8900 hoplimit 64 pref medium`
- **Global IPv6 Address:** `2001:db8:100::641/128` on `ens224` (`mtu 1500`, `scope global dynamic noprefixroute`).
  - Note: Single `/128` host address (not a routed `/64` prefix), so leave `network.ipv6_rotation_cidr` empty on `ir-relay`.
- **Gateway Neighbor Entries:**
  - `198.51.100.1 dev ens192 lladdr 02:00:5e:10:00:01 REACHABLE`
  - `2001:db8:100::1 dev ens224 lladdr 02:00:5e:10:00:01 router REACHABLE`
  - `fe80::1:ff:fe00:1 dev ens224 lladdr 02:00:5e:10:00:01 router STALE`
- **NIC Offloads:**
  - `ens192`: `tcp-segmentation-offload: on`, `generic-segmentation-offload: on`, `generic-receive-offload: on`
  - `ens224`: `tcp-segmentation-offload: on`, `generic-segmentation-offload: on`, `generic-receive-offload: on`

### Typical Occupied Ports on `ir-relay` (Do Not Collide)
- **Public / Wildcard TCP:** `22` (`sshd`), `80`/`443` (web server), plus co-located proxy inbound ports
- **Loopback TCP:** local proxy/panel API ports and `127.0.0.53:53` (`systemd-resolve`)

---

## Host 2: `us-exit` (US Kharej Exit VPS)

### System & Firewall
- **Kernel:** `Linux kharej-us-01 7.0.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC x86_64`
- **OS:** Ubuntu 26.04.1 LTS (`resolute`)
- **Available Tools:** `/usr/sbin/nft`, `/usr/sbin/iptables`, `/usr/sbin/ip6tables`
- **Existing `nft` Tables:** `table ip nat`, `table ip filter`, `table ip6 nat`, `table ip6 filter`, `table ip raw` (no `paqet_ir_*` tables present).

### Routing, IPv6 & Neighbors
- **IPv4 Default Route:** `default via 203.0.113.1 dev eth0 proto dhcp src 203.0.113.192 metric 100`
- **IPv6 Default Routes:**
  - `default nhid 100001 via fe80::2:ff:fe00:1 dev eth0 proto ra metric 100 expires 1685sec pref medium`
  - `default via fe80::2:ff:fe00:1 dev eth0 proto ra metric 1024 expires 1685sec hoplimit 64 pref medium`
- **Global IPv6 Address:** `2001:db8:200::192/64` on `eth0` (`mtu 1500`, `scope global dynamic mngtmpaddr noprefixroute`).
- **Gateway Neighbor Entries:**
  - `203.0.113.1 dev eth0 lladdr 02:00:5e:20:00:01 REACHABLE`
  - IPv6 gateway `fe80::2:ff:fe00:1` corresponds to the same router MAC (`02:00:5e:20:00:01`).
- **NIC Offloads (`eth0`):** `tcp-segmentation-offload: on`, `generic-segmentation-offload: on`, `generic-receive-offload: on`

### Typical Occupied Ports on `us-exit` (Do Not Collide)
- **Public / Wildcard TCP:** `22` (`sshd`), `80`/`443` (web server / proxy), `8443` (proxy)
- **Loopback TCP:** local proxy/decoy HTTPS listeners (e.g., `127.0.0.1:8443`), `127.0.0.53:53` (`systemd-resolve`)

### TLS Certificate Inventory on `us-exit` (Example)
- Standard PEM certs (Certbot `/etc/letsencrypt/live/tunnel.example.com/`, Caddy, or `acme.sh`) with valid CN/SAN matching `stealth.sni`.

---

## Host 3: `eu-exit` (Europe Kharej Exit VPS)

### System, Runtime & Firewall
- **Kernel:** `Linux kharej-eu-01 7.0.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC x86_64`
- **OS / glibc:** Ubuntu 26.04.1 LTS (`resolute`), `glibc 2.43`
- **libpcap:** `/usr/lib/x86_64-linux-gnu/libpcap.so.0.8`
- **Available Tools:** `/usr/sbin/nft`, `/usr/sbin/iptables`, `/usr/sbin/ip6tables`, `/usr/sbin/ethtool`, `/usr/bin/tcpdump`
- **Existing `nft` Tables:** `table ip nat`, `table ip filter`, `table ip6 nat`, `table ip6 filter` (no `paqet_ir_*` tables present).
- **Co-located Services:** Web server and proxy backends running alongside `paqet-ir`.

### Routing, IPv6 & Neighbors
- **IPv4 Default Route:** `default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.140 metric 100`
- **IPv6 Default Routes:**
  - `default nhid 100002 via fe80::3:ff:fe00:1 dev eth0 proto ra metric 100 expires 1694sec pref medium`
  - `default via fe80::3:ff:fe00:1 dev eth0 proto ra metric 1024 expires 1694sec hoplimit 64 pref medium`
- **Global IPv6 Address:** `2001:db8:300::140/64` on `eth0` (`mtu 1500`, `scope global dynamic mngtmpaddr noprefixroute`).
- **Gateway Neighbor Entries:**
  - `192.0.2.1 dev eth0 lladdr 02:00:5e:30:00:01 REACHABLE`
  - `fe80::3:ff:fe00:1 dev eth0 lladdr 02:00:5e:30:00:01 router REACHABLE`
- **NIC Offloads (`eth0`):** `tcp-segmentation-offload: on`, `generic-segmentation-offload: on`, `generic-receive-offload: on`

### Verified Free Lab Ports on `eu-exit`
- **Verified Free Lab Ports (on both `ir-relay` and `eu-exit`):** `9443`, `18001`, `18002`, `19101`, `19102`, `28001`, `28002`.

### TLS Certificate & Decoy on `eu-exit` (Example)
- Valid Let's Encrypt PEM cert for `tunnel-eu.example.com` alongside a local HTTPS decoy serving `HTTP/2 200` on `127.0.0.1:8443`.

### Direct Baseline Ping (`ir-relay` → `eu-exit`, 20 probes @ 0.2 s)
- **IPv6 (`2001:db8:100::641` → `2001:db8:300::140`):** `86.65 / 90.36 / 102.96 ms` (min/avg/max, mdev `4.67 ms`, `5%` loss / 19 of 20 received)
- **IPv4 (`198.51.100.29` → `192.0.2.140`):** `79.80 / 83.09 / 96.59 ms` (min/avg/max, mdev `5.11 ms`, `0%` loss / 20 of 20 received)

---

## Key Operational Findings for Phase 4

1. **Split-NIC Dual-Stack on `ir-relay` (`ens192` IPv4 vs `ens224` IPv6):**
   - `ir-relay` routes IPv4 out `ens192` and IPv6 out `ens224`. Phase 4 `init`, `doctor`, and `netdisc`/`PcapTransport` dual-stack wiring MUST use the per-family interface (`LinkSnapshot.IPv4.InterfaceName` vs `LinkSnapshot.IPv6.InterfaceName`) rather than assuming a single interface for both address families.
2. **Kernel 7.0 Nexthop-ID IPv6 Route on `us-exit` / `eu-exit`:**
   - Ubuntu 26.04 (`7.0.0-48-generic`) installs the primary metric-100 IPv6 default route with a netlink nexthop object (`nhid`) alongside a metric-1024 route. Phase 4 `doctor` and live testing verified `netdisc` resolves the IPv6 gateway cleanly under kernel 7.0.
3. **IPv6 RA MTU Mismatch on `ir-relay`:**
   - `ir-relay` receives an IPv6 RA advertising `mtu 8900` on `ens224` while the NIC link MTU is `1500`. Keeping `network.mtu_ipv6: 1200` safely avoids path MTU blackholing.
4. **GRO/GSO/TSO Enabled on All Active NICs:**
   - All hosts have `GRO`, `GSO`, and `TSO` set to `on`. `paqet-ir`'s GRO-safe deframer handles coalesced inbound TLS records; `doctor` reports offload status clearly during preflight.
5. **Safe Unoccupied Ports for Deployment:**
   - Check occupied listening ports with `ss -tulpn` (the `paqet-ir init` wizard also scans `/proc/net/*` automatically and blocks collisions).
   - Example free ports: `tunnel_port: 9443` (or `2443`), loopback forwards `127.0.0.1:18001` -> `127.0.0.1:28001`, and loopback status `127.0.0.1:19101`.
6. **TLS Cert Reuse & Service Coexistence on Kharej:**
   - Kharej nodes can point `cert_file`/`key_file` to any valid PEM certificate (Certbot/Let's Encrypt, Caddy, `acme.sh`, or Nginx). `paqet-ir@.service` uses `ProtectHome=read-only` so Kharej instances can read PEMs stored under `/root` cleanly without write access to home directories.
   - Because all hosts run `nft` (with Docker/iptables-nft tables in `ip`/`ip6`), `paqet-ir`'s isolated `table inet paqet_ir_<instance>` coexists cleanly without touching existing web server, proxy, or Docker rules.
