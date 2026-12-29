# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability, cryptographic flaw, DPI-fingerprinting leak, or firewall isolation bug in `paqet-ir`, please report it responsibly **without** opening a public issue:

1. Use **GitHub Private Vulnerability Reporting** (*Security → Advisories → Report a vulnerability*) on this repository.
2. Include the affected `paqet-ir version`, Linux distribution/kernel version, minimal reproduction steps, and expected vs. observed behavior.
3. **Never include real server IPs, domains, PSKs, pairing tokens, or private keys** in bug reports or packet captures.

We aim to acknowledge reports promptly and coordinate a fix before public disclosure.

---

## Operational Security (OPSEC) Guidelines

When deploying `paqet-ir` in production:

- **Never commit real configs or secrets:** Keep real `/etc/paqet-ir/*.yaml` files, 32-byte PSKs, `paqet-ir://` pairing tokens, and `.pem`/`.key` certificates out of Git repositories, shell history, and public chat logs.
- **Protect file permissions:** Store instance YAML files with `0600` (`root:root`) inside `/etc/paqet-ir` (`0700`).
- **Keep telemetry strictly loopback:** `status.listen` is enforced in code to bind only to `127.0.0.1` or `[::1]`. Never reverse-proxy `/status` or `/healthz` to a public interface.
- **Lock down `allowed_targets`:** On the Foreign (`kharej`) node, explicitly list only the exact local loopback `127.0.0.1:<port>` of your backend service so the exit node cannot be abused as an open relay.
- **Keep `rst_canary: true`:** The outbound RST-Leak Canary fails closed if the Linux kernel ever emits a stray `RST` (for example, if `ufw`/`firewalld` flushes `nftables` rules). Do not disable it in production.
- **Verify release checksums:** Always validate `paqet-ir-linux-<arch>.sha256` before installing prebuilt binaries.
- **Rotate PSKs if compromised:** If a pairing token or config file is ever exposed, generate a new 32-byte PSK (`openssl rand -hex 32`) on both peers and restart the tunnel instances.
