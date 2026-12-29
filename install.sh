#!/usr/bin/env bash
set -euo pipefail

REPO="${SUBSEEK_AGENT_REPO:-AoiTrace/subseek-agent}"
BIN_PATH="${SUBSEEK_AGENT_BIN_PATH:-/usr/local/bin/subseek-agent}"
CFG_DIR="${SUBSEEK_AGENT_CFG_DIR:-/etc/subseek-agent}"
CFG_PATH="${CFG_DIR}/agent.yaml"
DATA_DIR="${SUBSEEK_AGENT_DATA_DIR:-/var/lib/subseek-agent}"
SERVICE_NAME="subseek-agent"
UNIT_PATH="${SUBSEEK_AGENT_UNIT_PATH:-/etc/systemd/system/${SERVICE_NAME}.service}"

ACTION="install"
VERSION="latest"
MASTER_URL=""
AGENT_DOMAIN=""
BACKUP_MASTER_URLS=""
TOKEN=""
SECRET=""
ROLE="full"
MODE="ws"
XRAY_MODE=""
SERVER_ID=""

usage() {
  cat <<'EOF'
Usage: install.sh [install|upgrade|uninstall|status] [options]

Options:
  --version <ver>        Release tag (default: latest)
  --master-url <url>           Master panel URL
  --agent-domain <host>        Dedicated agent domain (optional)
  --backup-master-urls <csv>   Comma-separated backup master URLs (optional)
  --token <token>              Agent token
  --secret <secret>      Agent HMAC secret
  --server-id <id>       Optional server ID
  --role <role>          full | monitor_only | lite_landing (default: full)
  --mode <mode>          ws | http | pull (default: ws)
  --xray-mode <mode>     embedded | external | disabled (default: embedded for full, disabled otherwise)
  -h, --help             Show this help message
EOF
}

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "Error: please run as root (sudo)." >&2
    exit 1
  fi
}

detect_arch() {
  local raw
  raw="$(uname -m)"
  case "${raw}" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "Error: unsupported architecture: ${raw}" >&2
      exit 1
      ;;
  esac
}

detect_os() {
  local raw
  raw="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "${raw}" in
    linux) echo "linux" ;;
    darwin) echo "darwin" ;;
    *)
      echo "Error: unsupported OS: ${raw}" >&2
      exit 1
      ;;
  esac
}

validate_enum() {
  local name="$1" val="$2"; shift 2
  local allowed
  for allowed in "$@"; do
    if [[ "${val}" == "${allowed}" ]]; then
      return 0
    fi
  done
  echo "Error: invalid ${name}: ${val}" >&2
  exit 1
}

download_and_verify() {
  local os="$1" arch="$2" ver="$3"
  local asset="subseek-agent-${os}-${arch}"
  local base_url
  if [[ "${ver}" == "latest" ]]; then
    base_url="https://github.com/${REPO}/releases/latest/download"
  else
    base_url="https://github.com/${REPO}/releases/download/${ver}"
  fi

  local tmpdir
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "${tmpdir}"' RETURN

  echo "Downloading ${base_url}/${asset} ..."
  curl -fsSL --proto '=https' --tlsv1.2 "${base_url}/${asset}" -o "${tmpdir}/${asset}"
  curl -fsSL --proto '=https' --tlsv1.2 "${base_url}/checksums.txt" -o "${tmpdir}/checksums.txt"

  local expected actual
  expected="$(awk -v f="${asset}" '$2 == f || $2 == ("*" f) { print $1; exit }' "${tmpdir}/checksums.txt")"
  if [[ -z "${expected}" ]]; then
    echo "Error: checksum entry for ${asset} not found in checksums.txt" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "${tmpdir}/${asset}" | awk '{ print $1 }')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "${tmpdir}/${asset}" | awk '{ print $1 }')"
  else
    echo "Error: sha256sum or shasum is required for integrity verification" >&2
    exit 1
  fi
  if [[ "${actual}" != "${expected}" ]]; then
    echo "Error: SHA-256 mismatch for ${asset} (got ${actual}, expected ${expected})" >&2
    exit 1
  fi

  chmod 0755 "${tmpdir}/${asset}"
  install -m 0755 "${tmpdir}/${asset}" "${BIN_PATH}.new"
  mv -f "${BIN_PATH}.new" "${BIN_PATH}"
  echo "Verified and installed ${BIN_PATH}"
}

yaml_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '"%s"' "${s}"
}

write_config_if_requested() {
  mkdir -p "${CFG_DIR}" "${DATA_DIR}/geodata"
  chmod 0700 "${CFG_DIR}"

  if [[ -f "${CFG_PATH}" && -z "${TOKEN}" && -z "${SECRET}" && -z "${MASTER_URL}" ]]; then
    echo "Preserving existing ${CFG_PATH}"
    return 0
  fi

  if [[ -z "${MASTER_URL}" && -z "${AGENT_DOMAIN}" ]]; then
    if [[ -f "${CFG_PATH}" ]]; then
      echo "Preserving existing ${CFG_PATH}"
      return 0
    fi
    echo "Error: --master-url or --agent-domain is required for initial install" >&2
    exit 1
  fi
  if [[ -z "${TOKEN}" || -z "${SECRET}" ]]; then
    echo "Error: --token and --secret are required for initial install" >&2
    exit 1
  fi

  local tmpcfg="${CFG_PATH}.tmp"
  {
    if [[ -n "${SERVER_ID}" ]]; then
      printf 'server_id: %s\n' "${SERVER_ID}"
    fi
    printf 'token: %s\n' "$(yaml_escape "${TOKEN}")"
    printf 'secret: %s\n' "$(yaml_escape "${SECRET}")"
    printf 'role: %s\n' "$(yaml_escape "${ROLE}")"
    printf 'mode: %s\n' "$(yaml_escape "${MODE}")"
    if [[ -n "${MASTER_URL}" ]]; then
      printf 'master_url: %s\n' "$(yaml_escape "${MASTER_URL}")"
    fi
    if [[ -n "${AGENT_DOMAIN}" ]]; then
      printf 'agent_domain: %s\n' "$(yaml_escape "${AGENT_DOMAIN}")"
    fi
    if [[ -n "${BACKUP_MASTER_URLS}" ]]; then
      local IFS=','
      local -a raw_backups=()
      read -r -a raw_backups <<< "${BACKUP_MASTER_URLS}"
      local -a clean_backups=()
      local item
      for item in "${raw_backups[@]}"; do
        item="${item#"${item%%[![:space:]]*}"}"
        item="${item%"${item##*[![:space:]]}"}"
        if [[ -n "${item}" ]]; then
          clean_backups+=("${item}")
        fi
      done
      if [[ "${#clean_backups[@]}" -gt 0 ]]; then
        printf 'backup_master_urls:\n'
        for item in "${clean_backups[@]}"; do
          printf '  - %s\n' "$(yaml_escape "${item}")"
        done
      fi
    fi
    printf 'xray_mode: %s\n' "$(yaml_escape "${XRAY_MODE}")"
    printf 'geodata_dir: %s\n' "$(yaml_escape "${DATA_DIR}/geodata")"
    printf 'state_file: %s\n' "$(yaml_escape "${DATA_DIR}/state.json")"
  } > "${tmpcfg}"
  chmod 0600 "${tmpcfg}"
  mv -f "${tmpcfg}" "${CFG_PATH}"
  "${BIN_PATH}" -config "${CFG_PATH}" -check-config
}

write_systemd_unit() {
  if ! command -v systemctl >/dev/null 2>&1; then
    echo "Warning: systemctl not found; skipping systemd unit setup." >&2
    return 0
  fi
  cat > "${UNIT_PATH}" <<EOF
[Unit]
Description=Subseek Agent
Documentation=https://github.com/${REPO}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN_PATH} -config ${CFG_PATH}
Restart=always
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=true
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}" >/dev/null
  systemctl restart "${SERVICE_NAME}"
}

if [[ $# -gt 0 ]]; then
  case "$1" in
    install|upgrade|uninstall|status)
      ACTION="$1"
      shift
      ;;
  esac
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2:-}"; shift 2 ;;
    --master-url) MASTER_URL="${2:-}"; shift 2 ;;
    --agent-domain) AGENT_DOMAIN="${2:-}"; shift 2 ;;
    --backup-master-urls) BACKUP_MASTER_URLS="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --secret) SECRET="${2:-}"; shift 2 ;;
    --server-id) SERVER_ID="${2:-}"; shift 2 ;;
    --role) ROLE="${2:-}"; shift 2 ;;
    --mode) MODE="${2:-}"; shift 2 ;;
    --xray-mode) XRAY_MODE="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Error: unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

validate_enum "role" "${ROLE}" full monitor_only lite_landing
validate_enum "mode" "${MODE}" ws http pull
if [[ -z "${XRAY_MODE}" ]]; then
  if [[ "${ROLE}" == "monitor_only" || "${ROLE}" == "lite_landing" ]]; then
    XRAY_MODE="disabled"
  else
    XRAY_MODE="embedded"
  fi
fi
validate_enum "xray-mode" "${XRAY_MODE}" embedded external disabled
if [[ "${ROLE}" == "monitor_only" || "${ROLE}" == "lite_landing" ]]; then
  XRAY_MODE="disabled"
fi
if [[ -n "${SERVER_ID}" && ! "${SERVER_ID}" =~ ^[0-9]+$ ]]; then
  echo "Error: --server-id must be a positive integer" >&2
  exit 1
fi

case "${ACTION}" in
  install)
    require_root
    os="$(detect_os)"
    arch="$(detect_arch)"
    download_and_verify "${os}" "${arch}" "${VERSION}"
    write_config_if_requested
    write_systemd_unit
    echo "subseek-agent installed successfully."
    ;;
  upgrade)
    require_root
    os="$(detect_os)"
    arch="$(detect_arch)"
    download_and_verify "${os}" "${arch}" "${VERSION}"
    if command -v systemctl >/dev/null 2>&1 && [[ -f "${UNIT_PATH}" ]]; then
      systemctl restart "${SERVICE_NAME}"
    fi
    echo "subseek-agent upgraded successfully."
    ;;
  uninstall)
    require_root
    if command -v systemctl >/dev/null 2>&1; then
      systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
      systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
      rm -f "${UNIT_PATH}"
      systemctl daemon-reload
    fi
    rm -f "${BIN_PATH}"
    echo "subseek-agent binary and systemd unit removed (config kept at ${CFG_PATH})."
    ;;
  status)
    if command -v systemctl >/dev/null 2>&1; then
      systemctl status --no-pager "${SERVICE_NAME}"
    else
      echo "systemctl unavailable"
      exit 1
    fi
    ;;
esac
