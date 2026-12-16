#!/usr/bin/env bash
#
# ca-lin-win-crt.sh
#
# Dual-mode PKI manager for cross-platform Linux (strongSwan) + Windows (WFP) IKEv2 IPsec:
#
#   1. Dedicated step-ca CSR mode (recommended — zero endpoint private keys on CA server):
#        sudo ./ca-lin-win-crt.sh --init-step-ca [options]
#        sudo ./ca-lin-win-crt.sh --issue-token <hostname>[=IPv4] [...]
#        sudo ./ca-lin-win-crt.sh --status
#
#   2. Legacy offline bundle / PFX mode (backward-compatible fallback):
#        ./ca-lin-win-crt.sh --legacy <hostname>[=IPv4] [...]
#

if [ -z "${BASH_VERSION:-}" ]; then
    if command -v bash >/dev/null 2>&1; then
        exec bash "$0" "$@"
    fi
    echo "ERROR: Bash is required. Install Bash first." >&2
    exit 127
fi

set -Eeuo pipefail
umask 077

DEFAULT_STEPPATH="/etc/step-ca"
DEFAULT_CA_NAME="Network IPsec CA"
DEFAULT_CA_ADDR=":9000"
DEFAULT_PROVISIONER="ipsec-jwk"
DEFAULT_CERT_DUR="2160h"
DEFAULT_MAX_CERT_DUR="8760h"
SERVICE_USER="step"
SERVICE_UNIT="/etc/systemd/system/step-ca.service"

declare -a CLEANUP_DIRS=()

die() {
    echo "ERROR: $*" >&2
    exit 1
}

require_arg() {
    local opt="$1" count="$2"
    [[ "$count" -ge 2 ]] || die "Option '$opt' requires a value."
}

usage() {
    cat <<'EOF'
Usage:
  step-ca Server Initialization (run as root on the CA host):
    sudo ./ca-lin-win-crt.sh --init-step-ca [options]
      --ca-name <name>           CA display name (default: "Network IPsec CA")
      --dns <hosts/ips>          Comma-separated SANs for step-ca TLS cert (default: auto IP + hostname + localhost)
      --address <bind:port>      Listen address (default: :9000)
      --ca-url <https://...>     External CA URL printed to clients (default: derived from --dns and --address)
      --provisioner <name>       JWK provisioner name (default: ipsec-jwk)
      --cert-duration <dur>      Default leaf certificate lifetime (default: 2160h / 90d)
      --max-cert-duration <dur>  Maximum leaf certificate lifetime (default: 8760h / 365d)
      --steppath <dir>           step-ca state directory (default: /etc/step-ca)
      --prompt-passwords         Prompt interactively for CA & provisioner passwords instead of random ones
      --force                    Allow re-initializing an existing step-ca directory (backs up old state)

  One-Time Token (OTT) Issuance (run as root on the CA host; creates NO private keys):
    sudo ./ca-lin-win-crt.sh --issue-token [options] <hostname>[=IPv4] [<hostname2>[=IPv4] ...]
      --steppath <dir>           step-ca state directory (default: /etc/step-ca)
      --ca-url <https://...>     Override CA URL from saved metadata
      --provisioner <name>       Override provisioner name from saved metadata
      --cert-duration <dur>      Optional per-host cert lifetime passed to client sign command

  CA Status & Fingerprint:
    sudo ./ca-lin-win-crt.sh --status [--steppath <dir>]

  Legacy Offline Mode (generates keys, Linux .tar.gz bundles, and Windows .pfx centrally):
    ./ca-lin-win-crt.sh --legacy <hostname>[=IPv4] [...]
EOF
}

valid_name() {
    local name="$1"
    local pattern='^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$'

    [[ ${#name} -le 253 ]] &&
    [[ "$name" =~ $pattern ]] &&
    [[ "$name" != *..* ]]
}

valid_ipv4() {
    local value="$1"
    local -a octets
    local octet number

    IFS='.' read -r -a octets <<< "$value"
    [[ ${#octets[@]} -eq 4 ]] || return 1

    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^[0-9]{1,3}$ ]] || return 1
        number=$((10#$octet))
        (( number <= 255 )) || return 1
    done
    return 0
}

valid_duration() {
    [[ "$1" =~ ^[0-9]+(s|m|h)$ ]]
}

secure_cleanup() {
    local dir path
    for dir in ${CLEANUP_DIRS[@]+"${CLEANUP_DIRS[@]}"}; do
        if [[ -n "$dir" && -d "$dir" ]]; then
            if command -v shred >/dev/null 2>&1; then
                while IFS= read -r -d '' path; do
                    shred -u -- "$path" 2>/dev/null || rm -f -- "$path"
                done < <(find "$dir" -type f -print0 2>/dev/null)
            fi
            rm -rf -- "$dir"
        fi
    done
}

trap secure_cleanup EXIT

detect_primary_ipv4() {
    if command -v ip >/dev/null 2>&1; then
        ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}'
    fi
}

detect_arch() {
    local m
    m="$(uname -m)"
    case "$m" in
        x86_64|amd64)  echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        armv7l)        echo "armv7" ;;
        *) die "Unsupported CPU architecture for Smallstep binary download: $m" ;;
    esac
}

ensure_basic_tools() {
    local missing=() c
    for c in openssl tar curl sha256sum install mktemp awk grep; do
        command -v "$c" >/dev/null 2>&1 || missing+=("$c")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        die "Missing required command(s): ${missing[*]}. Install them and re-run."
    fi
}

install_smallstep_from_release() {
    local component="$1" # "cli" or "certificates"
    local bin_name="$2"  # "step" or "step-ca"
    local prefix="$3"    # "step" or "step-ca"
    local arch latest_url tag ver archive base_url dl_dir expected_line found_bin

    arch="$(detect_arch)"
    echo "Installing $bin_name (linux/$arch) from official Smallstep release with SHA-256 verification..."

    latest_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/smallstep/${component}/releases/latest")" ||
        die "Failed to query latest release for smallstep/${component}."
    tag="${latest_url##*/}"
    ver="${tag#v}"
    [[ -n "$ver" && "$ver" != "latest" ]] || die "Could not determine release version for smallstep/${component} (got: $tag)."

    archive="${prefix}_linux_${ver}_${arch}.tar.gz"
    base_url="https://github.com/smallstep/${component}/releases/download/${tag}"

    dl_dir="$(mktemp -d)"
    CLEANUP_DIRS+=("$dl_dir")

    curl -fsSL "${base_url}/${archive}" -o "${dl_dir}/${archive}" ||
        die "Failed to download ${base_url}/${archive}"
    curl -fsSL "${base_url}/checksums.txt" -o "${dl_dir}/checksums.txt" ||
        die "Failed to download ${base_url}/checksums.txt"

    expected_line="$(awk -v f="$archive" '($2 == f || $2 == "*"f) {print $1 "  " f; exit}' "${dl_dir}/checksums.txt")"
    [[ -n "$expected_line" ]] || die "Archive $archive not found in official checksums.txt."

    (
        cd "$dl_dir"
        printf '%s\n' "$expected_line" | sha256sum -c - >/dev/null
    ) || die "SHA-256 checksum verification FAILED for ${archive}."

    mkdir -p "${dl_dir}/extract"
    tar -xzf "${dl_dir}/${archive}" -C "${dl_dir}/extract" ||
        die "Failed to extract ${archive}."

    found_bin="$(find "${dl_dir}/extract" -type f -name "$bin_name" | head -n 1)"
    [[ -n "$found_bin" && -f "$found_bin" ]] || die "Binary '$bin_name' not found inside ${archive}."

    install -m 755 "$found_bin" "/usr/local/bin/${bin_name}"
    echo "Verified and installed /usr/local/bin/${bin_name} (${tag})."
}

ensure_step_binaries() {
    local need_cli=0 need_ca=0
    command -v step >/dev/null 2>&1 || need_cli=1
    command -v step-ca >/dev/null 2>&1 || need_ca=1

    if [[ "$need_cli" -eq 0 && "$need_ca" -eq 0 ]]; then
        echo "step-cli ($(step version | head -n 1)) and step-ca ($(step-ca version | head -n 1)) are already installed."
        return 0
    fi

    if command -v pacman >/dev/null 2>&1; then
        local pkgs=()
        [[ "$need_cli" -eq 1 ]] && pkgs+=(step-cli)
        [[ "$need_ca" -eq 1 ]] && pkgs+=(step-ca)
        echo "Attempting install via pacman: ${pkgs[*]}"
        pacman -S --needed --noconfirm "${pkgs[@]}" >/dev/null 2>&1 || true
        command -v step >/dev/null 2>&1 && need_cli=0
        command -v step-ca >/dev/null 2>&1 && need_ca=0
    fi

    [[ "$need_cli" -eq 1 ]] && install_smallstep_from_release "cli" "step" "step"
    [[ "$need_ca" -eq 1 ]]  && install_smallstep_from_release "certificates" "step-ca" "step-ca"

    command -v step >/dev/null 2>&1 || die "step CLI is still unavailable after installation."
    command -v step-ca >/dev/null 2>&1 || die "step-ca binary is still unavailable after installation."
}

# --------------------------------------------------
# MODE 1: INITIALIZE DEDICATED STEP-CA SERVER
# --------------------------------------------------

run_init_step_ca() {
    local steppath="$DEFAULT_STEPPATH"
    local ca_name="$DEFAULT_CA_NAME"
    local ca_dns=""
    local ca_addr="$DEFAULT_CA_ADDR"
    local ca_url=""
    local provisioner="$DEFAULT_PROVISIONER"
    local cert_dur="$DEFAULT_CERT_DUR"
    local max_cert_dur="$DEFAULT_MAX_CERT_DUR"
    local prompt_passwords=0
    local force_init=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --ca-name)             require_arg "$1" "$#"; ca_name="$2"; shift 2 ;;
            --ca-name=*)           ca_name="${1#*=}"; shift ;;
            --dns)                 require_arg "$1" "$#"; ca_dns="$2"; shift 2 ;;
            --dns=*)               ca_dns="${1#*=}"; shift ;;
            --address)             require_arg "$1" "$#"; ca_addr="$2"; shift 2 ;;
            --address=*)           ca_addr="${1#*=}"; shift ;;
            --ca-url)              require_arg "$1" "$#"; ca_url="$2"; shift 2 ;;
            --ca-url=*)            ca_url="${1#*=}"; shift ;;
            --provisioner)         require_arg "$1" "$#"; provisioner="$2"; shift 2 ;;
            --provisioner=*)       provisioner="${1#*=}"; shift ;;
            --cert-duration)       require_arg "$1" "$#"; cert_dur="$2"; shift 2 ;;
            --cert-duration=*)     cert_dur="${1#*=}"; shift ;;
            --max-cert-duration)   require_arg "$1" "$#"; max_cert_dur="$2"; shift 2 ;;
            --max-cert-duration=*) max_cert_dur="${1#*=}"; shift ;;
            --steppath)            require_arg "$1" "$#"; steppath="$2"; shift 2 ;;
            --steppath=*)          steppath="${1#*=}"; shift ;;
            --prompt-passwords)    prompt_passwords=1; shift ;;
            --force)               force_init=1; shift ;;
            -h|--help)             usage; exit 0 ;;
            *)                     die "Unknown option for --init-step-ca: $1" ;;
        esac
    done

    [[ "$(id -u)" -eq 0 ]] || die "--init-step-ca must be run as root (sudo $0 --init-step-ca ...)."
    ensure_basic_tools
    ensure_step_binaries

    [[ -n "$ca_name" ]] || die "--ca-name cannot be empty."
    [[ -n "$provisioner" ]] || die "--provisioner cannot be empty."
    valid_duration "$cert_dur" || die "Invalid --cert-duration '$cert_dur' (expected e.g. 2160h)."
    valid_duration "$max_cert_dur" || die "Invalid --max-cert-duration '$max_cert_dur' (expected e.g. 8760h)."
    [[ "$ca_addr" == *:* ]] || die "Invalid --address '$ca_addr' (expected host:port or :port, e.g. :9000)."

    local primary_ip host_short host_fqdn
    primary_ip="$(detect_primary_ipv4 || true)"
    host_short="$(hostname -s 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
    host_fqdn="$(hostname -f 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"

    local -a dns_list=()
    local -A seen_dns=()
    local d
    if [[ -z "$ca_dns" ]]; then
        for d in "$primary_ip" "$host_fqdn" "$host_short" "localhost" "127.0.0.1"; do
            [[ -n "$d" && -z "${seen_dns[$d]:-}" ]] || continue
            seen_dns[$d]=1
            dns_list+=("$d")
        done
    else
        local -a raw_dns=()
        IFS=',' read -r -a raw_dns <<< "$ca_dns"
        for d in "${raw_dns[@]}"; do
            d="${d// /}"
            [[ -n "$d" && -z "${seen_dns[$d]:-}" ]] || continue
            seen_dns[$d]=1
            dns_list+=("$d")
        done
    fi
    [[ ${#dns_list[@]} -gt 0 ]] || die "Could not determine any DNS/IP SANs for step-ca. Pass --dns <ip,host>."

    # Build repeated --dns flags as required by step ca init
    local -a dns_flags=()
    for d in "${dns_list[@]}"; do
        dns_flags+=(--dns "$d")
    done

    if [[ -z "$ca_url" ]]; then
        local first_san="${dns_list[0]}"
        local port_num="${ca_addr##*:}"
        if [[ "$port_num" == "443" ]]; then
            ca_url="https://${first_san}"
        else
            ca_url="https://${first_san}:${port_num}"
        fi
    fi

    echo
    echo "=========================================="
    echo "      STEP-CA IPSEC SERVER BOOTSTRAP"
    echo "=========================================="
    echo "  STEPPATH          : $steppath"
    echo "  CA Name           : $ca_name"
    echo "  Listen Address    : $ca_addr"
    echo "  CA TLS SANs       : ${dns_list[*]}"
    echo "  Client CA_URL     : $ca_url"
    echo "  JWK Provisioner   : $provisioner"
    echo "  Leaf Lifetime     : $cert_dur (max: $max_cert_dur)"
    echo

    if [[ -f "${steppath}/config/ca.json" ]]; then
        if [[ "$force_init" -ne 1 ]]; then
            die "Existing step-ca configuration found at ${steppath}/config/ca.json. Re-run with --force to back up and re-initialize."
        fi
        systemctl stop step-ca.service >/dev/null 2>&1 || true
        local backup_dir="${steppath}.backup-$(date +%Y%m%d_%H%M%S)"
        echo "Backing up existing ${steppath} -> ${backup_dir}"
        mv "$steppath" "$backup_dir"
        chmod 700 "$backup_dir"
    fi

    if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
        local nologin_shell="/usr/sbin/nologin"
        [[ -x "$nologin_shell" ]] || nologin_shell="/sbin/nologin"
        [[ -x "$nologin_shell" ]] || nologin_shell="/bin/false"
        useradd --system --home-dir "$steppath" --shell "$nologin_shell" --user-group "$SERVICE_USER"
        echo "Created system user '$SERVICE_USER'."
    fi

    install -d -m 750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$steppath"

    local work
    work="$(mktemp -d)"
    chmod 700 "$work"
    CLEANUP_DIRS+=("$work")

    local ca_pw_tmp="$work/ca.pw"
    local prov_pw_tmp="$work/prov.pw"

    if [[ "$prompt_passwords" -eq 1 ]]; then
        local p1 p2
        read -r -s -p "Enter Intermediate/Root CA key password: " p1 || die "Failed to read CA password."
        echo
        read -r -s -p "Repeat CA key password: " p2 || die "Failed to read confirmation."
        echo
        [[ -n "$p1" && "$p1" == "$p2" ]] || die "CA passwords are empty or do not match."
        printf '%s\n' "$p1" > "$ca_pw_tmp"

        read -r -s -p "Enter JWK provisioner password: " p1 || die "Failed to read provisioner password."
        echo
        read -r -s -p "Repeat JWK provisioner password: " p2 || die "Failed to read confirmation."
        echo
        [[ -n "$p1" && "$p1" == "$p2" ]] || die "Provisioner passwords are empty or do not match."
        printf '%s\n' "$p1" > "$prov_pw_tmp"
        unset p1 p2
    else
        openssl rand -base64 36 > "$ca_pw_tmp"
        openssl rand -base64 36 > "$prov_pw_tmp"
    fi

    STEPPATH="$steppath" step ca init \
        --deployment-type standalone \
        --name "$ca_name" \
        "${dns_flags[@]}" \
        --address "$ca_addr" \
        --with-ca-url "$ca_url" \
        --provisioner "$provisioner" \
        --password-file "$ca_pw_tmp" \
        --provisioner-password-file "$prov_pw_tmp"

    local ca_pw_file="${steppath}/password.txt"
    local prov_pw_file="${steppath}/provisioner-password.txt"
    install -m 600 -o "$SERVICE_USER" -g "$SERVICE_USER" "$ca_pw_tmp" "$ca_pw_file"
    install -m 600 -o root -g root "$prov_pw_tmp" "$prov_pw_file"

    # Custom IPsec X.509 template:
    #   - Standard EKUs in extKeyUsage
    #   - Numeric IPsec IKE Intermediate OID (1.3.6.1.5.5.8.2.2) MUST go in unknownExtKeyUsage
    #   - Zero CRL/OCSP URIs embedded (prevents plaintext timeout inside ESP subnet)
    local template_dir="${steppath}/templates"
    local template_file="${template_dir}/ipsec.tpl"
    install -d -m 755 -o "$SERVICE_USER" -g "$SERVICE_USER" "$template_dir"

    cat > "$template_file" <<'JSON'
{
  "subject": {{ toJson .Subject }},
  "sans": {{ toJson .SANs }},
  "keyUsage": [
    "digitalSignature",
    "keyEncipherment"
  ],
  "extKeyUsage": [
    "serverAuth",
    "clientAuth"
  ],
  "unknownExtKeyUsage": [
    "1.3.6.1.5.5.8.2.2"
  ]
}
JSON
    chmod 644 "$template_file"
    chown "$SERVICE_USER:$SERVICE_USER" "$template_file"

    STEPPATH="$steppath" step ca provisioner update "$provisioner" \
        --ca-config "${steppath}/config/ca.json" \
        --x509-template "$template_file" \
        --x509-default-dur "$cert_dur" \
        --x509-max-dur "$max_cert_dur" \
        --ssh=false

    openssl x509 -in "${steppath}/certs/root_ca.crt" -outform DER -out "${steppath}/certs/network-ca.cer"
    chmod 644 "${steppath}/certs/network-ca.cer"

    install -d -m 700 -o "$SERVICE_USER" -g "$SERVICE_USER" "${steppath}/db"
    chown -R "$SERVICE_USER:$SERVICE_USER" "$steppath"
    chown root:root "$prov_pw_file"
    chmod 750 "$steppath"
    chmod 700 "${steppath}/secrets" "${steppath}/db"
    chmod 600 "${steppath}/secrets/"* "$ca_pw_file" "$prov_pw_file"
    chmod 640 "${steppath}/config/ca.json"
    chmod 644 "${steppath}/certs/"* "$template_file"

    local step_ca_bin protect_home_line="ProtectHome=yes"
    step_ca_bin="$(command -v step-ca)"
    if [[ "$steppath" == /home/* || "$steppath" == /root/* ]]; then
        protect_home_line="ProtectHome=no"
    fi

    cat > "$SERVICE_UNIT" <<EOF
[Unit]
Description=Smallstep IPsec Certificate Authority (step-ca)
Documentation=https://smallstep.com/docs/step-ca
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=30
StartLimitBurst=5

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
Environment=STEPPATH=$steppath
WorkingDirectory=$steppath
ExecStart=$step_ca_bin $steppath/config/ca.json --password-file $ca_pw_file
ExecReload=/bin/kill --signal HUP \$MAINPID
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
$protect_home_line
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ReadWritePaths=$steppath/db
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$SERVICE_UNIT"

    systemctl daemon-reload
    systemctl enable --now step-ca.service

    local healthy=0 i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if step ca health --ca-url "$ca_url" --root "${steppath}/certs/root_ca.crt" >/dev/null 2>&1; then
            healthy=1
            break
        fi
        sleep 1
    done

    if [[ "$healthy" -ne 1 ]]; then
        echo "WARNING: step-ca health check at $ca_url did not succeed within 10s." >&2
        echo "Inspect logs with: sudo journalctl -u step-ca -n 40 --no-pager" >&2
    fi

    local fingerprint
    fingerprint="$(step certificate fingerprint "${steppath}/certs/root_ca.crt")"

    cat > "${steppath}/ipsec-ca.env" <<EOF
CA_URL="$ca_url"
PROVISIONER="$provisioner"
DEFAULT_CERT_DUR="$cert_dur"
MAX_CERT_DUR="$max_cert_dur"
FINGERPRINT="$fingerprint"
TEMPLATE_FILE="$template_file"
EOF
    chmod 644 "${steppath}/ipsec-ca.env"
    chown root:root "${steppath}/ipsec-ca.env"

    echo
    echo "=========================================="
    echo "        STEP-CA READY FOR ENROLLMENT"
    echo "=========================================="
    echo "  Service status    : $(systemctl is-active step-ca.service 2>/dev/null || echo unknown)"
    echo "  CA_URL            : $ca_url"
    echo "  Root Fingerprint  : $fingerprint"
    echo "  Provisioner       : $provisioner"
    echo "  X.509 Template    : $template_file"
    echo "  Root CA (PEM)     : ${steppath}/certs/root_ca.crt"
    echo "  Root CA (DER)     : ${steppath}/certs/network-ca.cer"
    echo
    echo "Next step — mint a single-use, 5-minute enrollment token for a host:"
    echo "  sudo $0 --issue-token lin1"
    echo "  sudo $0 --issue-token win1"
}

# --------------------------------------------------
# MODE 2: ISSUE ONE-TIME ENROLLMENT TOKEN (OTT)
# --------------------------------------------------

run_issue_token() {
    local steppath="$DEFAULT_STEPPATH"
    local ca_url_override=""
    local prov_override=""
    local cert_dur_override=""
    local hosts=()

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --steppath)        require_arg "$1" "$#"; steppath="$2"; shift 2 ;;
            --steppath=*)      steppath="${1#*=}"; shift ;;
            --ca-url)          require_arg "$1" "$#"; ca_url_override="$2"; shift 2 ;;
            --ca-url=*)        ca_url_override="${1#*=}"; shift ;;
            --provisioner)     require_arg "$1" "$#"; prov_override="$2"; shift 2 ;;
            --provisioner=*)   prov_override="${1#*=}"; shift ;;
            --cert-duration)   require_arg "$1" "$#"; cert_dur_override="$2"; shift 2 ;;
            --cert-duration=*) cert_dur_override="${1#*=}"; shift ;;
            -h|--help)         usage; exit 0 ;;
            --)                shift; hosts+=("$@"); break ;;
            -*)                die "Unknown option for --issue-token: $1" ;;
            *)                 hosts+=("$1"); shift ;;
        esac
    done

    [[ "$(id -u)" -eq 0 ]] || die "--issue-token must be run as root so it can read ${steppath}/provisioner-password.txt."
    [[ ${#hosts[@]} -ge 1 ]] || die "Usage: sudo $0 --issue-token <hostname>[=IPv4] [...]"
    command -v step >/dev/null 2>&1 || die "Smallstep step CLI is not installed."

    local env_file="${steppath}/ipsec-ca.env"
    local root_crt="${steppath}/certs/root_ca.crt"
    local prov_pw_file="${steppath}/provisioner-password.txt"

    [[ -f "$root_crt" ]] || die "Root CA not found at $root_crt. Run --init-step-ca first."
    [[ -f "$prov_pw_file" ]] || die "Provisioner password file not found at $prov_pw_file."

    local CA_URL="" PROVISIONER="$DEFAULT_PROVISIONER" DEFAULT_CERT_DUR="$DEFAULT_CERT_DUR" FINGERPRINT=""
    if [[ -f "$env_file" ]]; then
        # shellcheck disable=SC1090
        source "$env_file"
    fi

    [[ -n "$ca_url_override" ]] && CA_URL="$ca_url_override"
    [[ -n "$prov_override" ]] && PROVISIONER="$prov_override"
    [[ -n "$CA_URL" ]] || die "CA_URL is not set. Pass --ca-url https://<ca-host>:9000 or initialize via --init-step-ca."
    if [[ -n "$cert_dur_override" ]]; then
        valid_duration "$cert_dur_override" || die "Invalid --cert-duration '$cert_dur_override'."
    fi

    FINGERPRINT="$(step certificate fingerprint "$root_crt")"

    local arg name ip token lin_extra=""
    local -a san_args
    [[ -n "$cert_dur_override" ]] && lin_extra=" --cert-duration '$cert_dur_override'"

    for arg in "${hosts[@]}"; do
        name="${arg%%=*}"
        ip=""
        if [[ "$arg" == *=* ]]; then
            ip="${arg#*=}"
        fi

        valid_name "$name" || die "Invalid hostname '$name' (must match ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$)."
        san_args=(--san "$name")
        if [[ -n "$ip" ]]; then
            valid_ipv4 "$ip" || die "Invalid IPv4 address '$ip' for host '$name'."
            san_args+=(--san "$ip")
        fi

        # --not-after on 'step ca token' sets the JWT token expiry (strictly 5 minutes, single-use).
        # Leaf certificate lifetime comes from the provisioner's --x509-default-dur (or client sign --not-after).
        token="$(
            STEPPATH="$steppath" step ca token "$name" \
                --ca-url "$CA_URL" \
                --root "$root_crt" \
                --issuer "$PROVISIONER" \
                --password-file "$prov_pw_file" \
                "${san_args[@]}" \
                --not-after 5m
        )" || die "Failed to mint enrollment token for '$name'."

        echo
        echo "=========================================="
        echo "  ENROLLMENT TOKEN: $name (single-use, 5m TTL)"
        echo "=========================================="
        echo "  Subject / DNS SAN : $name"
        [[ -n "$ip" ]] && echo "  IP SAN            : $ip"
        echo "  Cert Lifetime     : ${cert_dur_override:-$DEFAULT_CERT_DUR (provisioner default)}"
        echo "  CA_URL            : $CA_URL"
        echo "  Root Fingerprint  : $FINGERPRINT"
        echo "  Private key on CA : NONE (generated locally on endpoint)"
        echo
        echo "Token:"
        echo "$token"
        echo
        echo "Linux enrollment command:"
        if [[ -n "$ip" ]]; then
            echo "  sudo ./cert-network-linux.sh --enroll --ca-url '$CA_URL' --fingerprint '$FINGERPRINT' --name '$name' --ip-san '$ip'${lin_extra} --token '$token'"
        else
            echo "  sudo ./cert-network-linux.sh --enroll --ca-url '$CA_URL' --fingerprint '$FINGERPRINT' --name '$name'${lin_extra} --token '$token'"
        fi
        echo
        echo "Windows enrollment command (elevated PowerShell):"
        echo "  .\\ca-ipsec-purge1.ps1 -CaUrl '$CA_URL' -RootFingerprint '$FINGERPRINT' -HostName '$name' -Token '$token'"
    done
}

# --------------------------------------------------
# MODE 3: STATUS
# --------------------------------------------------

run_status() {
    local steppath="$DEFAULT_STEPPATH"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --steppath)   require_arg "$1" "$#"; steppath="$2"; shift 2 ;;
            --steppath=*) steppath="${1#*=}"; shift ;;
            -h|--help)    usage; exit 0 ;;
            *)            die "Unknown option for --status: $1" ;;
        esac
    done

    local env_file="${steppath}/ipsec-ca.env"
    local root_crt="${steppath}/certs/root_ca.crt"
    [[ -f "$root_crt" ]] || die "No step-ca installation found at $steppath."

    local CA_URL="" PROVISIONER="" DEFAULT_CERT_DUR="" MAX_CERT_DUR="" FINGERPRINT="" TEMPLATE_FILE=""
    # shellcheck disable=SC1090
    [[ -f "$env_file" ]] && source "$env_file"
    FINGERPRINT="$(step certificate fingerprint "$root_crt")"

    echo "step-ca service    : $(systemctl is-active step-ca.service 2>/dev/null || echo inactive) (enabled: $(systemctl is-enabled step-ca.service 2>/dev/null || echo no))"
    echo "STEPPATH           : $steppath"
    echo "CA_URL             : ${CA_URL:-unknown}"
    echo "Root Fingerprint   : $FINGERPRINT"
    echo "Provisioner        : ${PROVISIONER:-unknown}"
    echo "Default Lifetime   : ${DEFAULT_CERT_DUR:-unknown} (max: ${MAX_CERT_DUR:-unknown})"
    echo "Template           : ${TEMPLATE_FILE:-${steppath}/templates/ipsec.tpl}"
    if [[ -n "$CA_URL" ]]; then
        printf "Health check       : "
        step ca health --ca-url "$CA_URL" --root "$root_crt" 2>&1 || true
    fi
}

# --------------------------------------------------
# MODE 4: LEGACY OFFLINE CA / BUNDLE / PFX FALLBACK
# --------------------------------------------------

run_legacy() {
    command -v step >/dev/null 2>&1 || die "Smallstep step-cli is not installed."
    command -v openssl >/dev/null 2>&1 || die "OpenSSL is not installed."
    command -v tar >/dev/null 2>&1 || die "tar is not installed."
    command -v install >/dev/null 2>&1 || die "install command is not available."

    [[ $# -ge 1 ]] || die "Usage: $0 --legacy hostname [hostname=IPv4 ...]"

    local DIR="${CA_DIR:-$HOME/network-ca}"
    mkdir -p -- "$DIR"
    DIR="$(cd -- "$DIR" && pwd -P)"
    chmod 700 "$DIR"
    cd "$DIR"

    local work
    work="$(mktemp -d "$DIR/.ca-work.XXXXXX")"
    CLEANUP_DIRS+=("$work")
    local CA_PWFILE="$work/ca-password"
    local LEAF_TEMPLATE="$work/leaf-template.json"

    echo
    echo "=========================================="
    echo "     NETWORK CERTIFICATE CA (LEGACY)"
    echo "=========================================="
    echo

    local ca_password="" ca_password2=""
    if [[ -f ca.pem && -f ca.key ]]; then
        echo "Existing Network CA found."
        read -r -s -p "CA private-key password: " ca_password || die "Could not read CA password."
        echo
    else
        [[ ! -e ca.pem && ! -e ca.key ]] || die "Incomplete CA detected. Both ca.pem and ca.key must exist."
        echo "Creating a new Network CA."
        read -r -s -p "Choose CA password: " ca_password || die "Could not read CA password."
        echo
        read -r -s -p "Repeat CA password: " ca_password2 || die "Could not read confirmation password."
        echo
        [[ -n "$ca_password" && "$ca_password" == "$ca_password2" ]] || die "CA passwords are empty or do not match."
        unset ca_password2
    fi

    [[ -n "$ca_password" ]] || die "CA password cannot be empty."
    printf '%s\n' "$ca_password" > "$CA_PWFILE"
    unset ca_password

    if [[ ! -f ca.pem ]]; then
        echo
        echo "Generating RSA-4096 root CA..."
        step certificate create "Network CA" \
            ca.pem ca.key \
            --profile root-ca \
            --kty RSA \
            --size 4096 \
            --not-after 87600h \
            --password-file "$CA_PWFILE"
        chmod 600 ca.key
        chmod 644 ca.pem
    fi

    echo
    echo "Verifying CA..."
    openssl x509 -in ca.pem -noout >/dev/null || die "Invalid CA certificate."

    local cert_pub key_pub ca_constraints
    cert_pub="$(openssl x509 -in ca.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256)" ||
        die "Cannot read CA public key."
    key_pub="$(openssl pkey -in ca.key -passin "file:$CA_PWFILE" -pubout -outform DER | openssl dgst -sha256)" ||
        die "Cannot unlock or read CA private key. Check its password."
    [[ -n "$cert_pub" && "$cert_pub" == "$key_pub" ]] || die "CA certificate and private key do not match."

    ca_constraints="$(openssl x509 -in ca.pem -noout -ext basicConstraints)"
    grep -q 'CA:TRUE' <<< "$ca_constraints" || die "The supplied CA certificate is not marked as a CA."

    openssl x509 -in ca.pem -outform DER -out network-ca.cer
    chmod 644 network-ca.cer
    echo "CA successfully verified."
    echo "Windows CA file: $DIR/network-ca.cer"

    cat > "$LEAF_TEMPLATE" <<'JSON'
{
    "subject": {{ toJson .Subject }},
    "sans": {{ toJson .SANs }},
    "keyUsage": [
        "keyEncipherment",
        "digitalSignature"
    ],
    "extKeyUsage": [
        "serverAuth",
        "clientAuth"
    ],
    "unknownExtKeyUsage": [
        "1.3.6.1.5.5.8.2.2"
    ]
}
JSON

    declare -A seen_names=()
    local issued=0 arg name ip host_work san_output eku_output
    local pfx_password_file pfx_password pfx_password2 pfx_fingerprint pem_fingerprint linux_bundle
    local -a sans

    for arg in "$@"; do
        name="${arg%%=*}"
        ip=""
        if [[ "$arg" == *=* ]]; then
            ip="${arg#*=}"
        fi

        echo
        echo "=========================================="
        echo "Checking device: $name"
        echo "=========================================="

        valid_name "$name" || die "Invalid hostname: $name"
        if [[ -n "$ip" ]]; then
            valid_ipv4 "$ip" || die "Invalid IPv4 address: $ip"
        fi
        [[ -z "${seen_names[$name]:-}" ]] || die "Duplicate hostname supplied: $name"
        seen_names[$name]=1

        if [[ -e "$name.pem" || -e "$name.key" || -e "$name.pfx" || -e "bundle-$name.tar.gz" ]]; then
            die "Existing credentials found for $name. Refusing to overwrite."
        fi

        host_work="$work/$name"
        mkdir -m 700 "$host_work"

        sans=(--san "$name")
        if [[ -n "$ip" ]]; then
            sans+=(--san "$ip")
        fi

        echo "Identity: $name"
        [[ -n "$ip" ]] && echo "IP SAN: $ip"
        echo
        echo "Generating RSA-3072 device certificate..."

        step certificate create "$name" \
            "$host_work/$name.pem" \
            "$host_work/$name.key" \
            --template "$LEAF_TEMPLATE" \
            --ca ca.pem \
            --ca-key ca.key \
            --ca-password-file "$CA_PWFILE" \
            "${sans[@]}" \
            --kty RSA \
            --size 3072 \
            --not-after 43800h \
            --no-password \
            --insecure

        chmod 600 "$host_work/$name.key"
        chmod 644 "$host_work/$name.pem"

        echo "Verifying certificate chain..."
        step certificate verify "$host_work/$name.pem" --roots ca.pem >/dev/null ||
            die "Certificate chain verification failed for $name."

        openssl x509 -in "$host_work/$name.pem" -noout -checkhost "$name" >/dev/null ||
            die "Certificate DNS identity mismatch for $name."

        san_output="$(openssl x509 -in "$host_work/$name.pem" -noout -ext subjectAltName)"
        grep -Fq "DNS:$name" <<< "$san_output" || die "DNS SAN is missing for $name."

        if [[ -n "$ip" ]]; then
            openssl x509 -in "$host_work/$name.pem" -noout -checkip "$ip" >/dev/null ||
                die "Certificate IP SAN mismatch for $ip."
        fi

        eku_output="$(openssl x509 -in "$host_work/$name.pem" -noout -ext extendedKeyUsage)"
        grep -Eqi 'TLS Web Server Authentication|1\.3\.6\.1\.5\.5\.7\.3\.1' <<< "$eku_output" ||
            die "Server Authentication EKU is missing."
        grep -Eqi 'TLS Web Client Authentication|1\.3\.6\.1\.5\.5\.7\.3\.2' <<< "$eku_output" ||
            die "Client Authentication EKU is missing."
        grep -Eqi 'IPSec IKE intermediate|1\.3\.6\.1\.5\.5\.8\.2\.2' <<< "$eku_output" ||
            die "IPsec IKE Intermediate EKU is missing."

        cert_pub="$(openssl x509 -in "$host_work/$name.pem" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256)"
        key_pub="$(openssl pkey -in "$host_work/$name.key" -pubout -outform DER | openssl dgst -sha256)"
        [[ -n "$cert_pub" && "$cert_pub" == "$key_pub" ]] || die "Private key does not match certificate for $name."
        echo "Certificate and private key verified."

        echo
        echo "Generating Windows-compatible PFX for $name."
        pfx_password_file="$host_work/pfx-password"
        read -r -s -p "PFX export password for $name: " pfx_password || die "Could not read PFX password."
        echo
        read -r -s -p "Repeat PFX password: " pfx_password2 || die "Could not read PFX confirmation."
        echo
        [[ ${#pfx_password} -ge 12 ]] || die "PFX password must contain at least 12 characters."
        [[ "$pfx_password" == "$pfx_password2" ]] || die "PFX passwords do not match."
        printf '%s\n' "$pfx_password" > "$pfx_password_file"
        unset pfx_password pfx_password2

        openssl pkcs12 -export \
            -out "$host_work/$name.pfx" \
            -inkey "$host_work/$name.key" \
            -in "$host_work/$name.pem" \
            -certfile ca.pem \
            -name "$name" \
            -caname "Network CA" \
            -macalg sha256 \
            -passout "file:$pfx_password_file"

        openssl pkcs12 -in "$host_work/$name.pfx" -info -noout -passin "file:$pfx_password_file" >/dev/null 2>&1 ||
            die "PFX verification failed for $name."

        pfx_fingerprint="$(openssl pkcs12 -in "$host_work/$name.pfx" -clcerts -nokeys -passin "file:$pfx_password_file" | openssl x509 -noout -fingerprint -sha256)"
        pem_fingerprint="$(openssl x509 -in "$host_work/$name.pem" -noout -fingerprint -sha256)"
        [[ -n "$pfx_fingerprint" && "$pfx_fingerprint" == "$pem_fingerprint" ]] || die "PFX certificate does not match original certificate."
        rm -f "$pfx_password_file"

        linux_bundle="$host_work/linux"
        mkdir -m 700 "$linux_bundle"
        cp ca.pem "$linux_bundle/ca.pem"
        cp "$host_work/$name.pem" "$linux_bundle/host.pem"
        cp "$host_work/$name.key" "$linux_bundle/host.key"
        printf '%s\n' "$name" > "$linux_bundle/NAME"

        tar -C "$linux_bundle" -czf "$DIR/bundle-$name.tar.gz" ca.pem host.pem host.key NAME

        install -m 644 "$host_work/$name.pem" "$DIR/$name.pem"
        install -m 600 "$host_work/$name.key" "$DIR/$name.key"
        install -m 600 "$host_work/$name.pfx" "$DIR/$name.pfx"
        chmod 600 "$DIR/bundle-$name.tar.gz"

        echo
        echo "------------------------------------------"
        echo "SUCCESS (LEGACY): $name"
        echo "------------------------------------------"
        echo "Linux certificate : $DIR/$name.pem"
        echo "Linux private key : $DIR/$name.key"
        echo "Linux bundle      : $DIR/bundle-$name.tar.gz"
        echo "Windows PFX       : $DIR/$name.pfx"
        echo "Shared CA         : $DIR/network-ca.cer"
        issued=$((issued + 1))
    done

    [[ "$issued" -gt 0 ]] || die "No certificates were generated."
    echo
    echo "=========================================="
    echo "  LEGACY CERTIFICATE GENERATION COMPLETED"
    echo "=========================================="
    echo "Devices generated: $issued | CA directory: $DIR"
    echo "Linux   : sudo ./cert-network-linux.sh bundle-HOSTNAME.tar.gz"
    echo "Windows : .\\ca-ipsec-purge1.ps1 (import HOSTNAME.pfx + network-ca.cer)"
}

[[ $# -ge 1 ]] || { usage; exit 1; }

case "$1" in
    --init-step-ca) shift; run_init_step_ca "$@" ;;
    --issue-token)  shift; run_issue_token "$@" ;;
    --status)       shift; run_status "$@" ;;
    --legacy)       shift; run_legacy "$@" ;;
    -h|--help)      usage; exit 0 ;;
    *)
        echo "ERROR: Unrecognized mode '$1'." >&2
        echo "Use --init-step-ca, --issue-token <host>, --status, or --legacy <host>." >&2
        exit 1
        ;;
esac
