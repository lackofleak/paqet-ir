#!/usr/bin/env bash
# Reproducible real-kernel Linux veth + tc netem + nftables verification lab for paqet-ir v2.5.
# Exercises the static CGO_ENABLED=0 binary with real kernel AF_PACKET TPACKET_V3,
# SO_ATTACH_FILTER (Classic BPF), sendmmsg(2), nftables RST isolation, and Live RST-Leak Canary.
#
# Usage: sudo ./scripts/netem-lab.sh
# Optional env: PAQET_BIN=/path/to/paqet-ir

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: scripts/netem-lab.sh requires root privileges (network namespaces, tc netem, nftables, AF_PACKET)." >&2
  exit 1
fi

for tool in ip tc nft openssl python3 curl; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "ERROR: required tool '${tool}' not found in PATH." >&2
    exit 1
  fi
done

NS_IR="paqet-ns-ir"
NS_EU="paqet-ns-eu"
VETH_IR="veth-ir"
VETH_EU="veth-eu"

# RFC 5737 / RFC 3849 documentation-only test subnets (zero real IPs).
IR_V4="198.51.100.1"
EU_V4="198.51.100.2"
IR_V6="2001:db8:cafe::1"
EU_V6="2001:db8:cafe::2"
TUNNEL_PORT="9443"

TMPDIR_LAB="$(mktemp -d -t paqet-netem-lab.XXXXXX)"
PIDS=()

cleanup() {
  set +e
  for pid in "${PIDS[@]:-}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
    fi
  done
  ip netns del "${NS_IR}" 2>/dev/null || true
  ip netns del "${NS_EU}" 2>/dev/null || true
  rm -rf "${TMPDIR_LAB}"
}
trap cleanup EXIT INT TERM

# 1. Build pure-Go static binary (CGO_ENABLED=0) unless PAQET_BIN is provided.
BIN="${PAQET_BIN:-${TMPDIR_LAB}/paqet-ir}"
if [[ -z "${PAQET_BIN:-}" ]]; then
  echo "[lab] Building static CGO_ENABLED=0 paqet-ir binary..."
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "${BIN}" ./cmd/paqet-ir
fi

# 2. Generate ephemeral self-signed TLS 1.3 cert/key and random 32-byte PSK.
PSK="$(openssl rand -hex 32)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout "${TMPDIR_LAB}/key.pem" -out "${TMPDIR_LAB}/cert.pem" \
  -days 1 -nodes -subj "/CN=lab.example.test" \
  -addext "subjectAltName=DNS:lab.example.test" >/dev/null 2>&1

# 3. Create isolated namespaces ns-ir <-> ns-eu via veth pair.
echo "[lab] Creating isolated network namespaces ${NS_IR} <-> ${NS_EU}..."
ip netns del "${NS_IR}" 2>/dev/null || true
ip netns del "${NS_EU}" 2>/dev/null || true
ip netns add "${NS_IR}"
ip netns add "${NS_EU}"

ip link add "${VETH_IR}" type veth peer name "${VETH_EU}"
ip link set "${VETH_IR}" netns "${NS_IR}"
ip link set "${VETH_EU}" netns "${NS_EU}"

ip -n "${NS_IR}" link set lo up
ip -n "${NS_EU}" link set lo up
ip -n "${NS_IR}" link set "${VETH_IR}" up
ip -n "${NS_EU}" link set "${VETH_EU}" up

ip -n "${NS_IR}" addr add "${IR_V4}/24" dev "${VETH_IR}"
ip -n "${NS_EU}" addr add "${EU_V4}/24" dev "${VETH_EU}"
ip -n "${NS_IR}" -6 addr add "${IR_V6}/64" dev "${VETH_IR}" nodad
ip -n "${NS_EU}" -6 addr add "${EU_V6}/64" dev "${VETH_EU}" nodad

ip -n "${NS_IR}" route add default via "${EU_V4}" dev "${VETH_IR}"
ip -n "${NS_EU}" route add default via "${IR_V4}" dev "${VETH_EU}"
ip -n "${NS_IR}" -6 route add default via "${EU_V6}" dev "${VETH_IR}"
ip -n "${NS_EU}" -6 route add default via "${IR_V6}" dev "${VETH_EU}"

# Warm ARP/NDP neighbor tables so netdisc resolves L2 gateway MACs cleanly.
ip netns exec "${NS_IR}" ping -c 1 -W 2 "${EU_V4}" >/dev/null
ip netns exec "${NS_IR}" ping -6 -c 1 -W 2 "${EU_V6}" >/dev/null

write_configs() {
  local stealth_mode="$1"
  local profile="$2"
  local mp_mode="$3"

  cat > "${TMPDIR_LAB}/kharej.yaml" <<EOF
role: kharej
instance: lab_kharej
network:
  interface: ${VETH_EU}
  mode: dual
  prefer_ipv6: false
  local_ipv4: ${EU_V4}
  local_ipv6: ${EU_V6}
  peer_ipv4: ${IR_V4}
  peer_ipv6: ${IR_V6}
  tunnel_port: ${TUNNEL_PORT}
  mtu_ipv4: 1320
  mtu_ipv6: 1200
  multipath:
    enabled: true
    mode: ${mp_mode}
    bond_dual_stack: true
stealth:
  mode: ${stealth_mode}
  cipher: aes128gcm
  sni: lab.example.test
  utls_fingerprint: chrome
  psk: ${PSK}
  cert_file: ${TMPDIR_LAB}/cert.pem
  key_file: ${TMPDIR_LAB}/key.pem
  record_coalesce: auto
  coalesce_max_segments: 3
  control_pad_max_bytes: 64
  rst_canary: true
transport:
  engine: v2
  profile: ${profile}
allowed_targets:
  - 127.0.0.1:28080
status:
  enabled: true
  listen: 127.0.0.1:19102
EOF

  cat > "${TMPDIR_LAB}/iran.yaml" <<EOF
role: iran
instance: lab_iran
network:
  interface: ${VETH_IR}
  mode: dual
  prefer_ipv6: false
  local_ipv4: ${IR_V4}
  local_ipv6: ${IR_V6}
  peer_ipv4: ${EU_V4}
  peer_ipv6: ${EU_V6}
  tunnel_port: ${TUNNEL_PORT}
  mtu_ipv4: 1320
  mtu_ipv6: 1200
  multipath:
    enabled: true
    mode: ${mp_mode}
    bond_dual_stack: true
stealth:
  mode: ${stealth_mode}
  cipher: aes128gcm
  sni: lab.example.test
  utls_fingerprint: chrome
  psk: ${PSK}
  record_coalesce: auto
  coalesce_max_segments: 3
  control_pad_max_bytes: 64
  rst_canary: true
pool:
  sessions: 1
transport:
  engine: v2
  profile: ${profile}
forwards:
  - name: lab-tcp
    protocol: tcp
    listen: 127.0.0.1:18080
    target: 127.0.0.1:28080
status:
  enabled: true
  listen: 127.0.0.1:19101
EOF
}

run_scenario() {
  local name="$1"
  local delay_oneway="$2"
  local loss_oneway="$3"
  local drop_syn="$4"
  local stealth_mode="$5"
  local profile="$6"
  local mp_mode="$7"
  local payload_bytes="$8"

  echo ""
  echo "================================================================="
  echo "[lab] Scenario: ${name}"
  echo "      netem=${delay_oneway} one-way / ${loss_oneway} loss one-way | drop_syn=${drop_syn} | stealth=${stealth_mode} | profile=${profile} | mp=${mp_mode}"
  echo "================================================================="

  write_configs "${stealth_mode}" "${profile}" "${mp_mode}"

  # Configure tc netem symmetrically on both veth ends.
  ip netns exec "${NS_IR}" tc qdisc replace dev "${VETH_IR}" root netem delay "${delay_oneway}" loss "${loss_oneway}"
  ip netns exec "${NS_EU}" tc qdisc replace dev "${VETH_EU}" root netem delay "${delay_oneway}" loss "${loss_oneway}"

  # Apply nftables RST isolation on both namespaces.
  ip netns exec "${NS_EU}" "${BIN}" fw apply -c "${TMPDIR_LAB}/kharej.yaml"
  ip netns exec "${NS_IR}" "${BIN}" fw apply -c "${TMPDIR_LAB}/iran.yaml"

  # Optional DPI SYN-drop emulation on ns-eu ingress.
  ip netns exec "${NS_EU}" nft delete table inet paqet_lab_dpi 2>/dev/null || true
  if [[ "${drop_syn}" == "yes" ]]; then
    ip netns exec "${NS_EU}" nft -f - <<EOF
table inet paqet_lab_dpi {
  chain input {
    type filter hook input priority -200; policy accept;
    tcp dport ${TUNNEL_PORT} tcp flags syn / syn,ack drop
  }
}
EOF
  fi

  # Start loopback TCP sink in ns-eu (counts received bytes and replies 8-byte uint64).
  ip netns exec "${NS_EU}" python3 -c '
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 28080))
s.listen(8)
conn, _ = s.accept()
total = 0
while True:
    data = conn.recv(65536)
    if not data:
        break
    total += len(data)
conn.sendall(struct.pack("!Q", total))
conn.close()
s.close()
' &
  local sink_pid=$!
  PIDS+=("${sink_pid}")

  ip netns exec "${NS_EU}" "${BIN}" run -c "${TMPDIR_LAB}/kharej.yaml" >"${TMPDIR_LAB}/kharej-${name}.log" 2>&1 &
  local eu_pid=$!
  PIDS+=("${eu_pid}")

  ip netns exec "${NS_IR}" "${BIN}" run -c "${TMPDIR_LAB}/iran.yaml" >"${TMPDIR_LAB}/iran-${name}.log" 2>&1 &
  local ir_pid=$!
  PIDS+=("${ir_pid}")

  sleep 1.5

  # Execute TCP bulk transfer through the live AF_PACKET tunnel inside ns-ir.
  ip netns exec "${NS_IR}" python3 - "${payload_bytes}" <<'PY'
import socket, struct, sys, time
want = int(sys.argv[1])
t0 = time.monotonic()
s = socket.create_connection(("127.0.0.1", 18080), timeout=15)
s.settimeout(30)
chunk = b"P" * 32768
rem = want
while rem > 0:
    n = min(len(chunk), rem)
    s.sendall(chunk[:n])
    rem -= n
s.shutdown(socket.SHUT_WR)
ack = b""
while len(ack) < 8:
    part = s.recv(8 - len(ack))
    if not part:
        raise RuntimeError("EOF before 8-byte sink ack")
    ack += part
dt = time.monotonic() - t0
got = struct.unpack("!Q", ack)[0]
if got != want:
    raise RuntimeError(f"byte count mismatch: got {got}, want {want}")
mbps = (want * 8.0) / (dt * 1_000_000.0)
print(f"[lab] Transfer OK: {got} bytes in {dt:.2f}s ({mbps:.2f} Mbps)")
PY

  # Verify 0 kernel RST leaks and active telemetry via loopback GET /status.
  local status_json
  status_json="$(ip netns exec "${NS_IR}" curl -sf http://127.0.0.1:19101/status)"
  echo "[lab] Iran /status: ${status_json}"
  echo "${status_json}" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("rst_canary_ok") is True, f"rst_canary_ok != true: {d}"
assert d.get("rst_leaks", 1) == 0, f"rst_leaks != 0: {d}"
print(f"[lab] Canary verified: rst_canary_ok=true rst_leaks=0 active_stealth={d.get(\"active_stealth_mode\")} active_paths={d.get(\"active_paths\")}")
'

  # Tear down scenario processes before next scenario.
  kill "${ir_pid}" "${eu_pid}" "${sink_pid}" 2>/dev/null || true
  wait "${ir_pid}" "${eu_pid}" "${sink_pid}" 2>/dev/null || true
  ip netns exec "${NS_EU}" nft delete table inet paqet_lab_dpi 2>/dev/null || true
}

# Scenario 1: Realistic Iran <-> EU WAN (90ms RTT, ~5% bidirectional loss, active-active striping).
run_scenario "iran_eu_90ms_5pct" "45ms" "2.5%" "no" "stateless_psk" "balanced" "stripe" $((4 * 1024 * 1024))

# Scenario 2: Emergency Blackout (90ms RTT, ~20% bidirectional loss, 100% SYN-drop -> auto->stateless_psk + rescue + redundant).
run_scenario "emergency_20pct_syndrop" "45ms" "10%" "yes" "auto" "rescue" "redundant" $((1 * 1024 * 1024))

echo ""
echo "[lab] ALL REAL-KERNEL AF_PACKET + TC NETEM + NFTABLES SCENARIOS PASSED!"
