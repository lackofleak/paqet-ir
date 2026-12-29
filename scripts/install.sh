#!/usr/bin/env bash
set -euo pipefail

# paqet-ir Ubuntu 24.04 / 26.04 installer.
# Zero hardcoded ports, IPs, domains, NIC names, or certificate paths.
# Supports offline binary install (--binary), GitHub Releases including private
# repos (--from-release), or building from source when run inside the repo.

INSTALL_BIN="/usr/local/bin/paqet-ir"
CONFIG_DIR="/etc/paqet-ir"
STATE_DIR="/var/lib/paqet-ir"
SYSTEMD_UNIT_DST="/etc/systemd/system/paqet-ir@.service"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SYSTEMD_UNIT_SRC="${REPO_ROOT}/deploy/systemd/paqet-ir@.service"

PREBUILT_BIN="${PAQET_IR_BIN:-}"
RELEASE_REPO=""
RELEASE_VERSION="latest"
GH_TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
NON_INTERACTIVE=0
TMP_WORKDIR=""

usage() {
    cat <<'EOF'
Usage: sudo ./scripts/install.sh [OPTIONS]

Options:
  --binary PATH             Install a prebuilt/offline paqet-ir binary (recommended for Iran VPS)
  --from-release OWNER/REPO Download paqet-ir-linux-<arch> + .sha256 from GitHub Releases
  --version TAG             Release tag to install with --from-release (default: latest, e.g. v1.0.0)
  --token TOKEN             GitHub token for private repositories (or set GITHUB_TOKEN env var)
  --non-interactive         Do not prompt to launch `paqet-ir init` after installation
  -h, --help                Show this help message
EOF
}

log() {
    printf '[paqet-ir] %s\n' "$*"
}

die() {
    printf '[paqet-ir] ERROR: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [[ -n "${TMP_WORKDIR}" && -d "${TMP_WORKDIR}" ]]; then
        rm -rf "${TMP_WORKDIR}"
    fi
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary)
            [[ $# -ge 2 ]] || die "--binary requires a file path"
            PREBUILT_BIN="$2"
            shift 2
            ;;
        --from-release)
            [[ $# -ge 2 ]] || die "--from-release requires OWNER/REPO"
            RELEASE_REPO="$2"
            shift 2
            ;;
        --version)
            [[ $# -ge 2 ]] || die "--version requires a tag (e.g. v1.0.0)"
            RELEASE_VERSION="$2"
            shift 2
            ;;
        --token)
            [[ $# -ge 2 ]] || die "--token requires a GitHub token"
            GH_TOKEN="$2"
            shift 2
            ;;
        --non-interactive)
            NON_INTERACTIVE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown argument: $1"
            ;;
    esac
done

require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        die "This installer must be run as root (try: sudo $0)"
    fi
}

check_linux() {
    if [[ "$(uname -s)" != "Linux" ]]; then
        die "paqet-ir requires Linux"
    fi
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)
            printf 'amd64'
            ;;
        aarch64|arm64)
            printf 'arm64'
            ;;
        *)
            die "Unsupported CPU architecture: $(uname -m)"
            ;;
    esac
}

has_libpcap_runtime() {
    if command -v ldconfig >/dev/null 2>&1; then
        if ldconfig -p 2>/dev/null | grep -qE 'libpcap\.so(\.[0-9]+)?'; then
            return 0
        fi
    fi
    return 1
}

apt_pkg_exists() {
    local pkg="$1"
    apt-cache show "${pkg}" >/dev/null 2>&1
}

install_dependencies() {
    local building_from_source="$1"
    local need_curl="$2"

    if ! command -v apt-get >/dev/null 2>&1; then
        if ! has_libpcap_runtime; then
            die "apt-get not found and libpcap is missing; install libpcap manually and re-run"
        fi
        return 0
    fi

    local pkgs=()
    local need_update=0

    if [[ "${need_curl}" -eq 1 ]] && ! command -v curl >/dev/null 2>&1; then
        pkgs+=("curl")
        need_update=1
    fi

    if [[ "${building_from_source}" -eq 1 ]]; then
        if ! dpkg -s libpcap-dev >/dev/null 2>&1; then
            pkgs+=("libpcap-dev")
            need_update=1
        fi
        if ! command -v gcc >/dev/null 2>&1; then
            pkgs+=("build-essential")
            need_update=1
        fi
        if ! command -v pkg-config >/dev/null 2>&1; then
            pkgs+=("pkg-config")
            need_update=1
        fi
    else
        if ! has_libpcap_runtime; then
            DEBIAN_FRONTEND=noninteractive apt-get update -qq
            need_update=0
            if apt_pkg_exists libpcap0.8t64; then
                pkgs+=("libpcap0.8t64")
            elif apt_pkg_exists libpcap0.8; then
                pkgs+=("libpcap0.8")
            else
                pkgs+=("libpcap-dev")
            fi
        fi
    fi

    if [[ "${#pkgs[@]}" -gt 0 ]]; then
        log "Installing required packages: ${pkgs[*]}"
        if [[ "${need_update}" -eq 1 ]]; then
            DEBIAN_FRONTEND=noninteractive apt-get update -qq
        fi
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}"
    else
        log "Runtime dependencies (libpcap) already satisfied"
    fi
}

extract_github_asset_url() {
    local json_file="$1"
    local asset_name="$2"

    if command -v python3 >/dev/null 2>&1; then
        python3 - "${json_file}" "${asset_name}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
target = sys.argv[2]
for asset in data.get("assets", []):
    if asset.get("name") == target:
        print(asset.get("url", ""))
        sys.exit(0)
sys.exit(1)
PY
        return $?
    fi

    # Pure-shell fallback when python3 is unavailable.
    awk -v target="\"name\": \"${asset_name}\"" '
        /"url": "https:\/\/api\.github\.com\/repos\/.*\/releases\/assets\// {
            gsub(/.*"url": "/, ""); gsub(/".*/, ""); last_url = $0
        }
        $0 ~ target && last_url != "" {
            print last_url; exit 0
        }
    ' "${json_file}"
}

download_from_release() {
    local arch
    arch="$(detect_arch)"
    local asset_bin="paqet-ir-linux-${arch}"
    local asset_sha="${asset_bin}.sha256"

    command -v curl >/dev/null 2>&1 || die "curl is required for --from-release"
    command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required to verify release checksums"

    TMP_WORKDIR="$(mktemp -d)"
    local bin_path="${TMP_WORKDIR}/${asset_bin}"
    local sha_path="${TMP_WORKDIR}/${asset_sha}"

    log "Fetching release ${RELEASE_VERSION} from github.com/${RELEASE_REPO} (${asset_bin})..."

    if [[ -n "${GH_TOKEN}" ]]; then
        local api_url
        if [[ "${RELEASE_VERSION}" == "latest" ]]; then
            api_url="https://api.github.com/repos/${RELEASE_REPO}/releases/latest"
        else
            api_url="https://api.github.com/repos/${RELEASE_REPO}/releases/tags/${RELEASE_VERSION}"
        fi

        local meta_json="${TMP_WORKDIR}/release.json"
        curl -fsSL \
            -H "Authorization: token ${GH_TOKEN}" \
            -H "Accept: application/vnd.github+json" \
            -H "X-GitHub-Api-Version: 2022-11-28" \
            "${api_url}" -o "${meta_json}" || die "Failed to fetch release metadata from ${api_url} (check repo, version, and token)"

        local bin_asset_url sha_asset_url
        bin_asset_url="$(extract_github_asset_url "${meta_json}" "${asset_bin}")" || true
        sha_asset_url="$(extract_github_asset_url "${meta_json}" "${asset_sha}")" || true

        [[ -n "${bin_asset_url}" ]] || die "Release asset ${asset_bin} not found in ${RELEASE_REPO}@${RELEASE_VERSION}"
        [[ -n "${sha_asset_url}" ]] || die "Release checksum ${asset_sha} not found in ${RELEASE_REPO}@${RELEASE_VERSION}"

        curl -fsSL \
            -H "Authorization: token ${GH_TOKEN}" \
            -H "Accept: application/octet-stream" \
            "${bin_asset_url}" -o "${bin_path}" || die "Failed to download ${asset_bin}"

        curl -fsSL \
            -H "Authorization: token ${GH_TOKEN}" \
            -H "Accept: application/octet-stream" \
            "${sha_asset_url}" -o "${sha_path}" || die "Failed to download ${asset_sha}"

        # Optionally fetch systemd unit if not present locally
        local unit_asset_url
        unit_asset_url="$(extract_github_asset_url "${meta_json}" "paqet-ir@.service" || true)"
        if [[ -n "${unit_asset_url}" && ! -f "${SYSTEMD_UNIT_SRC}" ]]; then
            if curl -fsSL \
                -H "Authorization: token ${GH_TOKEN}" \
                -H "Accept: application/octet-stream" \
                "${unit_asset_url}" -o "${TMP_WORKDIR}/paqet-ir@.service"; then
                SYSTEMD_UNIT_SRC="${TMP_WORKDIR}/paqet-ir@.service"
            fi
        fi
    else
        local base_url
        if [[ "${RELEASE_VERSION}" == "latest" ]]; then
            base_url="https://github.com/${RELEASE_REPO}/releases/latest/download"
        else
            base_url="https://github.com/${RELEASE_REPO}/releases/download/${RELEASE_VERSION}"
        fi

        curl -fsSL "${base_url}/${asset_bin}" -o "${bin_path}" || die "Failed to download ${base_url}/${asset_bin} (for private repos, pass --token or set GITHUB_TOKEN)"
        curl -fsSL "${base_url}/${asset_sha}" -o "${sha_path}" || die "Failed to download ${base_url}/${asset_sha}"

        if [[ ! -f "${SYSTEMD_UNIT_SRC}" ]]; then
            if curl -fsSL "${base_url}/paqet-ir@.service" -o "${TMP_WORKDIR}/paqet-ir@.service" 2>/dev/null; then
                SYSTEMD_UNIT_SRC="${TMP_WORKDIR}/paqet-ir@.service"
            fi
        fi
    fi

    log "Verifying SHA-256 checksum (${asset_sha})..."
    local expected_hash actual_hash
    expected_hash="$(awk '{print $1}' "${sha_path}")"
    actual_hash="$(sha256sum "${bin_path}" | awk '{print $1}')"
    if [[ -z "${expected_hash}" || "${expected_hash}" != "${actual_hash}" ]]; then
        die "SHA-256 mismatch for ${asset_bin} (expected: ${expected_hash}, got: ${actual_hash})"
    fi
    log "SHA-256 verified: ${actual_hash}"

    PREBUILT_BIN="${bin_path}"
}

install_binary() {
    if [[ -n "${RELEASE_REPO}" ]]; then
        download_from_release
    fi

    if [[ -n "${PREBUILT_BIN}" ]]; then
        [[ -f "${PREBUILT_BIN}" ]] || die "Prebuilt binary not found: ${PREBUILT_BIN}"
        log "Installing prebuilt binary from ${PREBUILT_BIN} to ${INSTALL_BIN}"
        install -m 0755 "${PREBUILT_BIN}" "${INSTALL_BIN}"
        return 0
    fi

    if ! command -v go >/dev/null 2>&1; then
        die "Go toolchain not found in PATH. Install Go, pass --binary /path/to/paqet-ir, or use --from-release OWNER/REPO"
    fi

    [[ -f "${REPO_ROOT}/go.mod" ]] || die "Repository root (${REPO_ROOT}) does not contain go.mod"
    [[ -d "${REPO_ROOT}/cmd/paqet-ir" ]] || die "Source directory ${REPO_ROOT}/cmd/paqet-ir not found"

    local tmp_bin
    tmp_bin="$(mktemp)"
    trap 'rm -f "${tmp_bin}"; cleanup' EXIT

    log "Building paqet-ir from source (${REPO_ROOT}/cmd/paqet-ir)..."
    (
        cd "${REPO_ROOT}"
        CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o "${tmp_bin}" ./cmd/paqet-ir
    )
    install -m 0755 "${tmp_bin}" "${INSTALL_BIN}"
    rm -f "${tmp_bin}"
    log "Installed ${INSTALL_BIN}"
}

prepare_directories() {
    log "Ensuring ${CONFIG_DIR} and ${STATE_DIR} exist (mode 0700)"
    install -d -m 0700 "${CONFIG_DIR}"
    install -d -m 0700 "${STATE_DIR}"
}

write_embedded_systemd_unit() {
    cat <<'EOF' > "${SYSTEMD_UNIT_DST}"
[Unit]
Description=paqet-ir stealth tunnel instance (%i)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=10

[Service]
Type=simple
ExecStartPre=/usr/local/bin/paqet-ir fw apply -c /etc/paqet-ir/%i.yaml
ExecStart=/usr/local/bin/paqet-ir run -c /etc/paqet-ir/%i.yaml
ExecStopPost=-/usr/local/bin/paqet-ir fw remove -c /etc/paqet-ir/%i.yaml
Restart=on-failure
RestartSec=3s
TimeoutStopSec=15s
LimitNOFILE=65536
StateDirectory=paqet-ir
StateDirectoryMode=0700

CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/run /var/lib/paqet-ir
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictRealtime=true
RestrictNamespaces=true

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "${SYSTEMD_UNIT_DST}"
}

install_systemd_unit() {
    if [[ -f "${SYSTEMD_UNIT_SRC}" ]]; then
        log "Installing systemd template unit from ${SYSTEMD_UNIT_SRC} to ${SYSTEMD_UNIT_DST}"
        install -m 0644 "${SYSTEMD_UNIT_SRC}" "${SYSTEMD_UNIT_DST}"
    elif [[ -f "${SCRIPT_DIR}/paqet-ir@.service" ]]; then
        log "Installing systemd template unit from ${SCRIPT_DIR}/paqet-ir@.service to ${SYSTEMD_UNIT_DST}"
        install -m 0644 "${SCRIPT_DIR}/paqet-ir@.service" "${SYSTEMD_UNIT_DST}"
    else
        log "Writing embedded systemd template unit to ${SYSTEMD_UNIT_DST}"
        write_embedded_systemd_unit
    fi

    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        systemctl daemon-reload
        log "Reloaded systemd daemon"
    else
        log "systemd is not active in this environment; skipped systemctl daemon-reload"
    fi
}

offer_init_wizard() {
    if [[ "${NON_INTERACTIVE}" -eq 1 ]] || [[ ! -t 0 ]] || [[ ! -t 1 ]]; then
        log "Installation complete. Run '${INSTALL_BIN} init' or '${INSTALL_BIN} manage' to configure an instance."
        return 0
    fi

    printf '\n'
    read -r -p "Launch interactive 'paqet-ir init' setup wizard now? [y/N]: " reply
    case "${reply}" in
        [yY]|[yY][eE][sS])
            exec "${INSTALL_BIN}" init
            ;;
        *)
            log "Configure an instance later with: ${INSTALL_BIN} init"
            log "Open the interactive control menu with: ${INSTALL_BIN} manage"
            log "Enable & start a tunnel with: systemctl enable --now paqet-ir@<instance>.service"
            ;;
    esac
}

main() {
    require_root
    check_linux

    if [[ -n "${PREBUILT_BIN}" && -n "${RELEASE_REPO}" ]]; then
        die "Use either --binary or --from-release, not both"
    fi

    local building_from_source=1
    local need_curl=0
    if [[ -n "${PREBUILT_BIN}" ]]; then
        building_from_source=0
    elif [[ -n "${RELEASE_REPO}" ]]; then
        building_from_source=0
        need_curl=1
    fi

    install_dependencies "${building_from_source}" "${need_curl}"
    install_binary
    prepare_directories
    install_systemd_unit
    offer_init_wizard
}

main "$@"
