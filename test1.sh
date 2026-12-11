#!/bin/bash
# cert-network-linux.sh: network-wide host-to-host IPsec (transport mode), IKEv2, with
# X.509 CERTIFICATES on Linux (strongSwan swanctl).
#
# Modes:
#   1. step-ca CSR enrollment (local private key generation — key never leaves this host):
#        sudo ./cert-network-linux.sh --enroll \
#            --ca-url https://10.24.10.240:9000 \
#            --fingerprint <ROOT_SHA256> \
#            --name <hostname> \
#            --token <OTT> \
#            [--kty RSA|EC] [--ip-san <IPv4>] [--cert-duration <dur>] [--enable-auto-renew]
#
#   2. Legacy offline bundle fallback:
#        sudo ./cert-network-linux.sh bundle-<thishost>.tar.gz
#
#   3. Rollback:
#        sudo ./cert-network-linux.sh --purge
#        sudo ./cert-network-linux.sh --purge-all
#
# Exit codes: 0 = clean, 1 = error, 2 = purge finished but something is still active.
set -u

[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo $0 [--enroll ... | bundle.tar.gz | --purge]" >&2; exit 1; }

FW_NFT="/etc/swanctl/cert-network-fw.nft"
FW_SCRIPT="/etc/swanctl/cert-network-fw.sh"
FW_SERVICE="/etc/systemd/system/cert-network-fw.service"
RENEW_SCRIPT="/etc/swanctl/cert-network-renew.sh"
RENEW_SERVICE="/etc/systemd/system/cert-network-renew.service"
RENEW_TIMER="/etc/systemd/system/cert-network-renew.timer"

require_val() {
    if [ "$2" -lt 2 ]; then
        echo "ERROR: Option '$1' requires a value." >&2
        exit 1
    fi
}

# Parse CLI flags safely (case-insensitive flags; original case preserved for values)
PURGE=0
PURGE_ALL=0
ENROLL_MODE=0
CA_URL=""
FINGERPRINT=""
OTT=""
CLI_NAME=""
CLI_IP_SAN=""
CLI_CERT_DUR=""
KEY_TYPE="RSA"
ENABLE_AUTO_RENEW=0
ARGS=()

while [ $# -gt 0 ]; do
    case "${1,,}" in
        --purge-all|-purge-all|--purgeall|-purgeall)
            PURGE_ALL=1; shift ;;
        --purge|-purge|--flush|-flush|--reset|-reset|--rollback|-rollback)
            PURGE=1; shift ;;
        --enroll)
            ENROLL_MODE=1; shift ;;
        --ca-url)
            require_val "$1" "$#"; ENROLL_MODE=1; CA_URL="$2"; shift 2 ;;
        --ca-url=*)
            ENROLL_MODE=1; CA_URL="${1#*=}"; shift ;;
        --fingerprint)
            require_val "$1" "$#"; ENROLL_MODE=1; FINGERPRINT="$2"; shift 2 ;;
        --fingerprint=*)
            ENROLL_MODE=1; FINGERPRINT="${1#*=}"; shift ;;
        --token)
            require_val "$1" "$#"; ENROLL_MODE=1; OTT="$2"; shift 2 ;;
        --token=*)
            ENROLL_MODE=1; OTT="${1#*=}"; shift ;;
        --name)
            require_val "$1" "$#"; CLI_NAME="$2"; shift 2 ;;
        --name=*)
            CLI_NAME="${1#*=}"; shift ;;
        --ip-san)
            require_val "$1" "$#"; CLI_IP_SAN="$2"; shift 2 ;;
        --ip-san=*)
            CLI_IP_SAN="${1#*=}"; shift ;;
        --cert-duration)
            require_val "$1" "$#"; CLI_CERT_DUR="$2"; shift 2 ;;
        --cert-duration=*)
            CLI_CERT_DUR="${1#*=}"; shift ;;
        --kty)
            require_val "$1" "$#"; KEY_TYPE="$2"; shift 2 ;;
        --kty=*)
            KEY_TYPE="${1#*=}"; shift ;;
        --enable-auto-renew)
            ENABLE_AUTO_RENEW=1; shift ;;
        -h|--help)
            cat <<'EOF'
Usage:
  step-ca CSR Enrollment (recommended — private key generated locally):
    sudo ./cert-network-linux.sh --enroll --ca-url <URL> --fingerprint <SHA256> \
         --name <hostname> --token <OTT> [--kty RSA|EC] [--ip-san <IPv4>] \
         [--cert-duration <dur>] [--enable-auto-renew]

  Legacy Offline Bundle:
    sudo ./cert-network-linux.sh bundle-<hostname>.tar.gz

  Rollback:
    sudo ./cert-network-linux.sh --purge
    sudo ./cert-network-linux.sh --purge-all
EOF
            exit 0 ;;
        *)
            ARGS+=("$1"); shift ;;
    esac
done
set -- ${ARGS[@]+"${ARGS[@]}"}
if [ "$PURGE_ALL" -eq 1 ]; then PURGE=1; fi

clear_firewall_rules() {
    if command -v nft >/dev/null 2>&1; then
        nft delete table ip cert_net_ipsec 2>/dev/null || true
    fi
    if command -v iptables >/dev/null 2>&1; then
        while iptables -D INPUT -j CERT_NET_IN 2>/dev/null; do :; done
        while iptables -D OUTPUT -j CERT_NET_OUT 2>/dev/null; do :; done
        iptables -F CERT_NET_IN 2>/dev/null || true
        iptables -X CERT_NET_IN 2>/dev/null || true
        iptables -F CERT_NET_OUT 2>/dev/null || true
        iptables -X CERT_NET_OUT 2>/dev/null || true
    fi
}

invoke_purge() {
    local all="$1" cdir="/etc/swanctl/conf.d" conf="/etc/swanctl/conf.d/cert-network.conf"
    local names=() children=() n ch f u backup="" daemon=0 conns=0 sas=0 fw_left=0 cpat spat
    if [ "$all" -eq 1 ]; then
        echo "=== FULL IPSEC PURGE (every strongSwan connection file in $cdir + firewall + renewal timer) ==="
        cpat='^[^ :]+: IKEv[12]'; spat='^[^ :]+: #[0-9]+'
    else
        echo "=== SCRIPT IPSEC PURGE (only what cert-network-linux.sh created) ==="
        cpat='^cert-net-[^ :]*: IKEv[12]'; spat='^cert-net-[^ :]*: #[0-9]+'
    fi

    local reload_systemd=0
    if [ -f "$RENEW_TIMER" ] || [ -f "$RENEW_SERVICE" ] || [ -f "$RENEW_SCRIPT" ]; then
        systemctl disable --now cert-network-renew.timer >/dev/null 2>&1 || true
        systemctl stop cert-network-renew.service >/dev/null 2>&1 || true
        rm -f "$RENEW_TIMER" "$RENEW_SERVICE" "$RENEW_SCRIPT"
        reload_systemd=1
        echo "  Removed certificate auto-renewal timer/service."
    fi

    if [ -f "$FW_SERVICE" ]; then
        systemctl disable --now cert-network-fw.service >/dev/null 2>&1 || true
        rm -f "$FW_SERVICE"
        reload_systemd=1
        echo "  Disabled and removed $FW_SERVICE"
    fi
    if [ "$reload_systemd" -eq 1 ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    clear_firewall_rules
    rm -f "$FW_SCRIPT" "$FW_NFT" && echo "  Cleared IPsec enforcement firewall rules."

    if command -v swanctl >/dev/null 2>&1 && swanctl --stats >/dev/null 2>&1; then
        daemon=1
    else
        echo "strongSwan is not running (or swanctl is not installed): only the config files are removed."
    fi

    if [ "$daemon" -eq 1 ]; then
        if [ "$all" -eq 1 ]; then
            mapfile -t names < <(swanctl --list-conns 2>/dev/null | sed -nE 's/^([^ :]+): IKEv[12].*/\1/p' | sort -u)
            mapfile -t children < <(swanctl --list-pols 2>/dev/null | sed -nE 's/^([^ :]+),.*/\1/p' | sort -u)
        elif [ -f "$conf" ]; then
            mapfile -t names < <(sed -nE 's/^    (cert-net-[A-Za-z0-9-]+) \{.*/\1/p' "$conf" | sort -u)
            mapfile -t children < <(sed -nE 's/^            (cert-net-[A-Za-z0-9-]+) \{.*/\1/p' "$conf" | sort -u)
        fi
        for ch in ${children[@]+"${children[@]}"}; do
            swanctl --uninstall --child "$ch" >/dev/null 2>&1 || true
        done
        for n in ${names[@]+"${names[@]}"}; do
            swanctl --terminate --ike "$n" --timeout 5 >/dev/null 2>&1 && echo "  Terminated active SAs of '$n'."
            swanctl --unload-conn --name "$n" >/dev/null 2>&1 || true
        done
    fi

    if [ "$all" -eq 1 ]; then
        for f in "$cdir"/*.conf; do
            [ -f "$f" ] || continue
            if [ -z "$backup" ]; then
                backup="/etc/swanctl/purge-backup-$(date +%Y%m%d_%H%M%S)"
                install -d -m 700 "$backup"
            fi
            mv "$f" "$backup/" && echo "  Moved $f -> $backup/"
        done
        [ -n "$backup" ] || echo "  No *.conf files found in $cdir."
    else
        if [ -f "$conf" ]; then rm -f "$conf" && echo "  Removed $conf"; else echo "  $conf not present (nothing to remove)."; fi
    fi

    if [ "$daemon" -eq 1 ]; then
        swanctl --load-all >/dev/null 2>&1 || echo "  Warning: swanctl --load-all reported an error." >&2
        sleep 1
        conns="$(swanctl --list-conns 2>/dev/null | grep -Ec "$cpat")"
        sas="$(swanctl --list-sas 2>/dev/null | grep -Ec "$spat")"
        if [ "$conns" -gt 0 ] || [ "$sas" -gt 0 ]; then
            echo "  Still present (connections=$conns, SAs=$sas). Restarting strongSwan to clear them (briefly drops other IPsec tunnels on this host)..."
            for u in strongswan strongswan-swanctl; do
                systemctl restart "$u" >/dev/null 2>&1 && break
            done
            sleep 2
            conns="$(swanctl --list-conns 2>/dev/null | grep -Ec "$cpat")"
            sas="$(swanctl --list-sas 2>/dev/null | grep -Ec "$spat")"
        fi
    fi

    if command -v nft >/dev/null 2>&1 && nft list table ip cert_net_ipsec >/dev/null 2>&1; then
        fw_left=1
    fi
    if command -v iptables >/dev/null 2>&1 && (iptables -L CERT_NET_IN -n >/dev/null 2>&1 || iptables -L CERT_NET_OUT -n >/dev/null 2>&1); then
        fw_left=1
    fi

    echo "Verification: remaining connections=$conns | active SAs=$sas | firewall active=$fw_left"
    echo "Certificates and keys in /etc/swanctl (x509ca, x509, private) were kept."
    if [ -n "$backup" ]; then
        echo "Backup of the removed files: $backup"
        echo "  Restore with: sudo mv $backup/*.conf $cdir/ && sudo swanctl --load-all"
    fi
    if [ "$conns" -eq 0 ] && [ "$sas" -eq 0 ] && [ "$fw_left" -eq 0 ]; then
        echo "Purge complete. This host is back to normal unencrypted networking and will not load this IPsec config at boot."
        echo "Note: peers that are still configured to encrypt to this host cannot reach it until you purge them too."
        exit 0
    else
        echo "WARNING: some connections, SAs, or firewall rules remain (a connection defined outside $cdir, for example directly in /etc/swanctl/swanctl.conf, or a peer still negotiating). Run the purge on the other hosts too." >&2
        exit 2
    fi
}

if [ "$PURGE" -eq 1 ]; then
    invoke_purge "$PURGE_ALL"
fi

# 0. Dependencies: check installed + up to date, install / update when needed
PM=""
if   command -v apt-get >/dev/null 2>&1; then PM="apt"
elif command -v dnf     >/dev/null 2>&1; then PM="dnf"
elif command -v yum     >/dev/null 2>&1; then PM="yum"
elif command -v zypper  >/dev/null 2>&1; then PM="zypper"
elif command -v pacman  >/dev/null 2>&1; then PM="pacman"
fi

case "$PM" in
    apt)     DEP_PKGS=(openssl tar coreutils curl ca-certificates iproute2 libc-bin grep) ;;
    dnf|yum) DEP_PKGS=(openssl tar coreutils curl ca-certificates iproute glibc-common grep) ;;
    zypper)  DEP_PKGS=(openssl tar coreutils curl ca-certificates iproute2 glibc grep) ;;
    pacman)  DEP_PKGS=(openssl tar coreutils curl ca-certificates iproute2 glibc grep) ;;
    *)       DEP_PKGS=() ;;
esac

pkg_installed() {
    case "$PM" in
        apt)     dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed" ;;
        dnf|yum|zypper) rpm -q "$1" >/dev/null 2>&1 ;;
        pacman)  pacman -Q "$1" >/dev/null 2>&1 ;;
        *)       return 1 ;;
    esac
}

pkg_has_update() {
    case "$PM" in
        apt)     apt-get -s install --only-upgrade "$1" 2>/dev/null | grep -q '^Inst' ;;
        dnf)     dnf -q check-update "$1" >/dev/null 2>&1; [ $? -eq 100 ] ;;
        yum)     yum -q check-update "$1" >/dev/null 2>&1; [ $? -eq 100 ] ;;
        zypper)  zypper -q -n list-updates 2>/dev/null | grep -Eq "\|[[:space:]]*$1[[:space:]]*\|" ;;
        pacman)  pacman -Qu "$1" >/dev/null 2>&1 ;;
        *)       return 1 ;;
    esac
}

pkg_install() {
    case "$PM" in
        apt)     DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
        dnf)     dnf install -y "$@" ;;
        yum)     yum install -y "$@" ;;
        zypper)  zypper -n install "$@" ;;
        pacman)  pacman -S --needed --noconfirm "$@" ;;
        *)       return 1 ;;
    esac
}

pkg_update() {
    case "$PM" in
        apt)     DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "$@" ;;
        dnf)     dnf upgrade -y "$@" ;;
        yum)     yum update -y "$@" ;;
        zypper)  zypper -n update "$@" ;;
        pacman)  pacman -S --noconfirm "$@" ;;
        *)       return 1 ;;
    esac
}

ensure_deps() {
    if [ -z "$PM" ]; then
        echo "No supported package manager found (apt, dnf, yum, zypper, pacman): skipping auto-install, checking commands only."
        return 0
    fi
    echo "Checking required tools (package manager: $PM) ..."
    if [ "$PM" = "apt" ]; then
        apt-get update -qq >/dev/null 2>&1 || echo "  Warning: apt-get update failed (offline?). Using cached package lists." >&2
    fi

    local missing=() outdated=() p
    for p in "${DEP_PKGS[@]}"; do
        if ! pkg_installed "$p"; then
            missing+=("$p")
        elif [ "${SKIP_DEPS_UPDATE:-0}" != "1" ] && pkg_has_update "$p"; then
            outdated+=("$p")
        fi
    done

    if [ "${#missing[@]}" -gt 0 ]; then
        echo "  Not installed, installing: ${missing[*]}"
        pkg_install "${missing[@]}" || echo "  Warning: could not install some packages (${missing[*]})." >&2
    fi
    if [ "${#outdated[@]}" -gt 0 ]; then
        echo "  Outdated, updating: ${outdated[*]}"
        pkg_update "${outdated[@]}" || echo "  Warning: could not update some packages (${outdated[*]}); continuing with the installed versions." >&2
    fi
    if [ "${#missing[@]}" -eq 0 ] && [ "${#outdated[@]}" -eq 0 ]; then
        echo "  All required tools are installed and up to date."
    fi
}

ensure_deps

if ! command -v awk >/dev/null 2>&1; then
    echo "awk not found, installing gawk ..."
    pkg_install gawk || echo "  Warning: could not install gawk." >&2
fi

if ! command -v nft >/dev/null 2>&1 && ! command -v iptables >/dev/null 2>&1; then
    if [ -n "$PM" ]; then
        echo "Neither nft nor iptables found, installing nftables ..."
        pkg_install nftables || echo "  Warning: could not install nftables." >&2
    fi
fi

MISSING_CMD=0
for c in openssl tar curl grep awk install mktemp shred tr ip getent sha256sum; do
    command -v "$c" >/dev/null 2>&1 || { echo "Required command still missing: $c" >&2; MISSING_CMD=1; }
done
if ! command -v nft >/dev/null 2>&1 && ! command -v iptables >/dev/null 2>&1; then
    echo "Required firewall tool missing: install nftables or iptables." >&2
    MISSING_CMD=1
fi
[ "$MISSING_CMD" -eq 0 ] || { echo "Install the missing tools above and run this script again." >&2; exit 1; }

if ! command -v swanctl >/dev/null 2>&1; then
    case "$PM" in
        apt)                     SW_PKGS=(charon-systemd strongswan-swanctl libstrongswan-standard-plugins) ;;
        dnf|yum|zypper|pacman)   SW_PKGS=(strongswan) ;;
        *)                       SW_PKGS=() ;;
    esac
    if [ "${#SW_PKGS[@]}" -gt 0 ]; then
        echo "swanctl (strongSwan) not found, installing: ${SW_PKGS[*]}"
        pkg_install "${SW_PKGS[@]}" || true
    fi
fi
command -v swanctl >/dev/null 2>&1 || { echo "Install strongSwan first: sudo apt install charon-systemd strongswan-swanctl" >&2; exit 1; }

ensure_step_cli() {
    if command -v step >/dev/null 2>&1; then
        return 0
    fi
    if [ "$PM" = "pacman" ]; then
        echo "step CLI not found, installing via pacman ..."
        pkg_install step-cli || true
        command -v step >/dev/null 2>&1 && return 0
    fi
    local arch m latest_url tag ver archive base_url dl_dir expected_line found_bin
    m="$(uname -m)"
    case "$m" in
        x86_64|amd64)  arch="amd64" ;;
        aarch64|arm64) arch="arm64" ;;
        armv7l)        arch="armv7" ;;
        *) echo "Unsupported architecture '$m'. Install Smallstep step CLI manually." >&2; return 1 ;;
    esac
    echo "step CLI not found. Downloading official Smallstep release (linux/$arch) with SHA-256 verification..."
    latest_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/smallstep/cli/releases/latest 2>/dev/null)" || {
        echo "Could not reach GitHub to install step CLI. Install step-cli manually and re-run." >&2
        return 1
    }
    tag="${latest_url##*/}"
    ver="${tag#v}"
    archive="step_linux_${ver}_${arch}.tar.gz"
    base_url="https://github.com/smallstep/cli/releases/download/${tag}"
    dl_dir="$(mktemp -d)"
    if ! curl -fsSL "${base_url}/${archive}" -o "${dl_dir}/${archive}" || \
       ! curl -fsSL "${base_url}/checksums.txt" -o "${dl_dir}/checksums.txt"; then
        rm -rf "$dl_dir"
        echo "Failed to download step CLI archive/checksums. Install step-cli manually and re-run." >&2
        return 1
    fi
    expected_line="$(awk -v f="$archive" '($2 == f || $2 == "*"f) {print $1 "  " f; exit}' "${dl_dir}/checksums.txt")"
    if [ -z "$expected_line" ] || ! (cd "$dl_dir" && printf '%s\n' "$expected_line" | sha256sum -c - >/dev/null 2>&1); then
        rm -rf "$dl_dir"
        echo "SHA-256 verification FAILED for ${archive}." >&2
        return 1
    fi
    mkdir -p "${dl_dir}/extract"
    tar -xzf "${dl_dir}/${archive}" -C "${dl_dir}/extract" || { rm -rf "$dl_dir"; return 1; }
    found_bin="$(find "${dl_dir}/extract" -type f -name step | head -n 1)"
    if [ -z "$found_bin" ]; then
        rm -rf "$dl_dir"
        echo "Could not locate step binary inside ${archive}." >&2
        return 1
    fi
    install -m 755 "$found_bin" /usr/local/bin/step
    rm -rf "$dl_dir"
    echo "Installed /usr/local/bin/step (${tag})."
    return 0
}

ANS=""
ask() {
    local v
    if [ -n "${2:-}" ]; then
        read -r -p "$1 [$2]: " v || { echo; exit 1; }
        ANS="${v:-$2}"
    else
        read -r -p "$1: " v || { echo; exit 1; }
        ANS="$v"
    fi
}
is_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local a b c d
    IFS=. read -r a b c d <<< "$1"
    (( 10#$a <= 255 && 10#$b <= 255 && 10#$c <= 255 && 10#$d <= 255 ))
}
is_ipv4_cidr() {
    [[ "$1" == */* ]] || return 1
    local ip="${1%/*}" pfx="${1#*/}"
    is_ipv4 "$ip" && [[ "$pfx" =~ ^[0-9]{1,2}$ ]] && (( 10#$pfx >= 0 && 10#$pfx <= 32 ))
}
is_ipv4_or_cidr() { is_ipv4 "$1" || is_ipv4_cidr "$1"; }
resolve()   { getent ahostsv4 "$1" 2>/dev/null | awk '{print $1; exit}'; }
src_ip()    { ip -4 route get "$1" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}'; }
detect_gw() { ip -4 route show default 2>/dev/null | awk '/^default/ {for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}'; }
ip2int()    { local a b c d; IFS=. read -r a b c d <<< "$1"; echo $(( (10#$a<<24) + (10#$b<<16) + (10#$c<<8) + 10#$d )); }
int2ip()    { echo "$(( ($1>>24)&255 )).$(( ($1>>16)&255 )).$(( ($1>>8)&255 )).$(( $1&255 ))"; }
ip_in_cidr() {
    local ip="$1" cidr="$2"
    if is_ipv4 "$cidr"; then
        [ "$ip" = "$cidr" ]
        return
    fi
    is_ipv4_cidr "$cidr" || return 1
    local net="${cidr%/*}" pfx="${cidr#*/}" mask=0
    if (( 10#$pfx > 0 )); then
        mask=$(( (0xFFFFFFFF << (32 - 10#$pfx)) & 0xFFFFFFFF ))
    fi
    (( ( $(ip2int "$ip") & mask ) == ( $(ip2int "$net") & mask ) ))
}

CA_HOST=""
CA_PORT=""
parse_ca_url() {
    local url="$1" stripped hostport
    stripped="${url#https://}"
    stripped="${stripped#http://}"
    hostport="${stripped%%/*}"
    if [[ "$hostport" == *:* ]]; then
        CA_HOST="${hostport%%:*}"
        CA_PORT="${hostport##*:}"
    else
        CA_HOST="$hostport"
        if [[ "$url" == http://* ]]; then CA_PORT="80"; else CA_PORT="443"; fi
    fi
}

TMP="$(mktemp -d)"
chmod 700 "$TMP"
cleanup_tmp() {
    local p
    if [ -n "${TMP:-}" ] && [ -d "$TMP" ]; then
        while IFS= read -r -d '' p; do
            shred -u -- "$p" 2>/dev/null || rm -f -- "$p"
        done < <(find "$TMP" -type f -print0 2>/dev/null)
        rm -rf -- "$TMP"
    fi
}
trap cleanup_tmp EXIT

BUNDLE="${1:-}"
if [ "$ENROLL_MODE" -eq 0 ] && [ -z "$BUNDLE" ]; then
    echo "Select credential mode:"
    echo "  1) step-ca CSR enrollment (local keygen — recommended)"
    echo "  2) Legacy offline bundle (bundle-<name>.tar.gz)"
    ask "Mode (1 or 2)" "1"
    if [ "$ANS" = "1" ]; then
        ENROLL_MODE=1
    else
        ask "Path to this host's bundle (bundle-<name>.tar.gz)" ""
        BUNDLE="$ANS"
    fi
fi

# 1. Obtain and validate credentials BEFORE touching /etc/swanctl
NAME=""
if [ "$ENROLL_MODE" -eq 1 ]; then
    ensure_step_cli || exit 1

    KEY_TYPE="${KEY_TYPE^^}"
    case "$KEY_TYPE" in
        RSA|EC) ;;
        *) echo "Invalid --kty '$KEY_TYPE'. Supported values: RSA (default, 3072-bit) or EC (P-256)." >&2; exit 1 ;;
    esac

    if [ -n "$CLI_CERT_DUR" ] && [[ ! "$CLI_CERT_DUR" =~ ^[0-9]+(s|m|h)$ ]]; then
        echo "Invalid --cert-duration '$CLI_CERT_DUR' (expected e.g. 2160h)." >&2; exit 1
    fi

    [ -n "$CA_URL" ] || { ask "step-ca URL (e.g. https://10.24.10.240:9000)" ""; CA_URL="$ANS"; }
    [ -n "$FINGERPRINT" ] || { ask "Root CA SHA-256 fingerprint" ""; FINGERPRINT="$ANS"; }
    if [ -z "$CLI_NAME" ]; then
        default_host="$(hostname -s 2>/dev/null | tr '[:upper:]' '[:lower:]')"
        ask "Certificate identity / hostname (must match token SAN)" "$default_host"
        CLI_NAME="$ANS"
    fi
    NAME="$(printf '%s' "$CLI_NAME" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
    [[ "$NAME" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || { echo "Invalid hostname: $NAME" >&2; exit 1; }
    if [ -n "$CLI_IP_SAN" ] && ! is_ipv4 "$CLI_IP_SAN"; then
        echo "Invalid --ip-san IPv4 address: $CLI_IP_SAN" >&2; exit 1
    fi
    if [ -z "$OTT" ]; then
        read -r -s -p "One-Time Enrollment Token (OTT): " OTT || { echo; exit 1; }
        echo
    fi
    [ -n "$OTT" ] || { echo "Enrollment token cannot be empty." >&2; exit 1; }

    echo "Bootstrapping trust against $CA_URL (pinned to fingerprint)..."
    mkdir -m 700 "$TMP/step"
    STEPPATH="$TMP/step" step ca bootstrap \
        --ca-url "$CA_URL" \
        --fingerprint "$FINGERPRINT" \
        --force >/dev/null || { echo "step ca bootstrap failed. Check --ca-url and --fingerprint." >&2; exit 1; }
    cp "$TMP/step/certs/root_ca.crt" "$TMP/ca.pem"

    csr_sans=(--san "$NAME")
    [ -n "$CLI_IP_SAN" ] && csr_sans+=(--san "$CLI_IP_SAN")

    echo "Generating local private key ($KEY_TYPE) and CSR for '$NAME' (private key never leaves this host)..."
    if [ "$KEY_TYPE" = "RSA" ]; then
        step certificate create "$NAME" \
            "$TMP/host.csr" "$TMP/host.key" \
            --csr --kty RSA --size 3072 \
            "${csr_sans[@]}" \
            --no-password --insecure >/dev/null || { echo "Local RSA-3072 key/CSR generation failed." >&2; exit 1; }
    else
        echo "Note: Using ECDSA P-256. Ensure Windows peers also enroll with ECDSA P-256 for Phase 1 parity."
        step certificate create "$NAME" \
            "$TMP/host.csr" "$TMP/host.key" \
            --csr --kty EC --curve P-256 \
            "${csr_sans[@]}" \
            --no-password --insecure >/dev/null || { echo "Local ECDSA P-256 key/CSR generation failed." >&2; exit 1; }
    fi
    chmod 600 "$TMP/host.key"

    sign_extra=()
    [ -n "$CLI_CERT_DUR" ] && sign_extra=(--not-after "$CLI_CERT_DUR")

    echo "Submitting CSR to $CA_URL with single-use OTT..."
    STEPPATH="$TMP/step" step ca sign \
        --ca-url "$CA_URL" \
        --root "$TMP/ca.pem" \
        --token "$OTT" \
        ${sign_extra[@]+"${sign_extra[@]}"} \
        "$TMP/host.csr" "$TMP/chain.pem" >/dev/null || {
        echo "step ca sign failed. Verify OTT is unexpired (5m TTL), unused, and matches SAN '$NAME'." >&2
        exit 1
    }
    unset OTT

    awk -v leaf="$TMP/host.pem" -v ia="$TMP/ia.pem" '
        /-----BEGIN CERTIFICATE-----/ { idx++ }
        idx == 1 { print > leaf }
        idx == 2 { print > ia }
    ' "$TMP/chain.pem"

    [ -s "$TMP/host.pem" ] || { echo "Failed to extract leaf certificate from signed chain." >&2; exit 1; }
    [ -s "$TMP/ia.pem" ]   || { echo "Failed to extract intermediate CA certificate from signed chain." >&2; exit 1; }
else
    [ -f "$BUNDLE" ] || { echo "File not found: $BUNDLE" >&2; exit 1; }
    tar -xzf "$BUNDLE" -C "$TMP" || { echo "Cannot read the bundle." >&2; exit 1; }
    for f in ca.pem host.pem host.key NAME; do
        [ -f "$TMP/$f" ] || { echo "Bundle is missing $f" >&2; exit 1; }
    done
    NAME="$(tr -d '[:space:]' < "$TMP/NAME")"
    [[ "$NAME" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || { echo "Bad name in bundle: $NAME" >&2; exit 1; }

    host_cert_count="$(grep -c 'BEGIN CERTIFICATE' "$TMP/host.pem" 2>/dev/null || echo 0)"
    if [ "$host_cert_count" -gt 1 ]; then
        mv "$TMP/host.pem" "$TMP/host-chain.pem"
        awk -v leaf="$TMP/host.pem" -v ia="$TMP/extracted-ia.pem" '
            /-----BEGIN CERTIFICATE-----/ { idx++ }
            idx == 1 { print > leaf }
            idx == 2 { print > ia }
        ' "$TMP/host-chain.pem"
        if [ ! -s "$TMP/ia.pem" ] && [ -s "$TMP/extracted-ia.pem" ]; then
            mv "$TMP/extracted-ia.pem" "$TMP/ia.pem"
        fi
    fi
fi

leaf_count="$(grep -c 'BEGIN CERTIFICATE' "$TMP/host.pem" 2>/dev/null || echo 0)"
[ "$leaf_count" -eq 1 ] || { echo "Expected exactly 1 leaf certificate in host.pem (found $leaf_count)." >&2; exit 1; }

UNTRUSTED=()
[ -s "$TMP/ia.pem" ] && UNTRUSTED=(-untrusted "$TMP/ia.pem")
if ! openssl verify -CAfile "$TMP/ca.pem" ${UNTRUSTED[@]+"${UNTRUSTED[@]}"} "$TMP/host.pem" >/dev/null 2>&1; then
    echo "Certificate check FAILED. Common causes: clock is wrong on this machine (run: timedatectl)," >&2
    echo "the certificate is not signed by the CA, or an intermediate CA is missing (ia.pem)." >&2
    openssl verify -CAfile "$TMP/ca.pem" ${UNTRUSTED[@]+"${UNTRUSTED[@]}"} "$TMP/host.pem" >&2
    exit 1
fi

a="$(openssl x509 -in "$TMP/host.pem" -noout -pubkey 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256)"
b="$(openssl pkey -in "$TMP/host.key" -pubout -outform DER 2>/dev/null | openssl dgst -sha256)"
[ -n "$a" ] && [ "$a" = "$b" ] || { echo "The private key does not belong to this certificate." >&2; exit 1; }

openssl x509 -in "$TMP/host.pem" -noout -checkhost "$NAME" >/dev/null 2>&1 || {
    echo "Certificate DNS identity mismatch: leaf cert does not match '$NAME'." >&2; exit 1
}

eku_text="$(openssl x509 -in "$TMP/host.pem" -noout -ext extendedKeyUsage 2>/dev/null)"
grep -Eqi 'TLS Web Server Authentication|1\.3\.6\.1\.5\.5\.7\.3\.1' <<< "$eku_text" || {
    echo "Certificate is missing Server Authentication EKU (1.3.6.1.5.5.7.3.1)." >&2; exit 1
}
grep -Eqi 'TLS Web Client Authentication|1\.3\.6\.1\.5\.5\.7\.3\.2' <<< "$eku_text" || {
    echo "Certificate is missing Client Authentication EKU (1.3.6.1.5.5.7.3.2)." >&2; exit 1
}
grep -Eqi 'IPSec IKE intermediate|1\.3\.6\.1\.5\.5\.8\.2\.2' <<< "$eku_text" || {
    echo "Certificate is missing IPsec IKE Intermediate EKU (1.3.6.1.5.5.8.2.2)." >&2; exit 1
}

echo "Credentials OK: chain verified, key matched, all 3 EKUs present (identity: $NAME)"
if openssl x509 -in "$TMP/host.pem" -noout -text 2>/dev/null | grep -Eq 'CRL Distribution Points|OCSP - URI'; then
    echo "Note: this certificate carries CRL/OCSP URLs. If that server is inside the protected subnet,"
    echo "      revocation checks will time out and slow down every new IKE negotiation."
fi

# 2. Install credentials where strongSwan actually scans them (/etc/swanctl/x509ca/ for BOTH Root & Intermediate)
install -d -m 755 /etc/swanctl/x509ca /etc/swanctl/x509
install -d -m 700 /etc/swanctl/private
install -m 644 "$TMP/ca.pem" /etc/swanctl/x509ca/network-ca.pem
if [ -s "$TMP/ia.pem" ]; then
    install -m 644 "$TMP/ia.pem" /etc/swanctl/x509ca/network-ia.pem
else
    rm -f /etc/swanctl/x509ca/network-ia.pem
fi
rm -f /etc/swanctl/x509ia/network-ia.pem 2>/dev/null || true

install -m 644 "$TMP/host.pem" "/etc/swanctl/x509/$NAME.pem"
install -m 600 "$TMP/host.key" "/etc/swanctl/private/$NAME.key"

# 3. This machine's IP, network, gateway, step-ca bypass, and internal IPs that ignore ESP
ask "IP address of THIS system (detected automatically; type another to override)" "$(src_ip 1.1.1.1)"; LOCAL_IP="$ANS"
is_ipv4 "$LOCAL_IP" || { echo "That is not a valid IPv4 address." >&2; exit 1; }

prefix="$(ip -4 -o addr show 2>/dev/null | awk -v ip="$LOCAL_IP" '$4 ~ "^"ip"/" {split($4,a,"/"); print a[2]; exit}')"
default_net=""
if [[ "$prefix" =~ ^[0-9]+$ ]] && [ "$prefix" -ge 8 ] && [ "$prefix" -le 30 ]; then
    mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    default_net="$(int2ip $(( $(ip2int "$LOCAL_IP") & mask )))/$prefix"
fi
ask "Network to protect (any host with a certificate from your CA may connect)" "$default_net"; SUBNET="$ANS"
is_ipv4_cidr "$SUBNET" || { echo "Use the form 10.24.10.0/24" >&2; exit 1; }
ip_in_cidr "$LOCAL_IP" "$SUBNET" || echo "Warning: $LOCAL_IP is not inside $SUBNET; on-demand encryption to that subnet may not trigger as expected." >&2

SUB_PFX="${SUBNET#*/}"
SUB_MASK=$(( (0xFFFFFFFF << (32 - 10#$SUB_PFX)) & 0xFFFFFFFF ))
SUB_BCAST=""
if (( 10#$SUB_PFX <= 30 )); then
    SUB_BCAST="$(int2ip $(( ( $(ip2int "${SUBNET%/*}") & SUB_MASK ) | ( ~SUB_MASK & 0xFFFFFFFF ) )))"
fi

default_gw="$(detect_gw)"
ask "Gateway IP to allow without ESP (auto-detected; type 'none' to disable)" "$default_gw"; GW_IP="$ANS"
if [ "${GW_IP,,}" = "none" ]; then GW_IP=""; fi
if [ -n "$GW_IP" ] && ! is_ipv4 "$GW_IP"; then
    echo "That is not a valid IPv4 address for Gateway IP." >&2; exit 1
fi

CA_BYPASS_IP=""
CA_BYPASS_PORT=""
if [ -n "$CA_URL" ]; then
    parse_ca_url "$CA_URL"
    resolved_ca_ip=""
    if is_ipv4 "$CA_HOST"; then
        resolved_ca_ip="$CA_HOST"
    else
        resolved_ca_ip="$(resolve "$CA_HOST")"
    fi
    if is_ipv4 "${resolved_ca_ip:-}" && [[ "$CA_PORT" =~ ^[0-9]+$ ]] && (( 10#$CA_PORT >= 1 && 10#$CA_PORT <= 65535 )); then
        if ip_in_cidr "$resolved_ca_ip" "$SUBNET" && [ "$resolved_ca_ip" != "$LOCAL_IP" ] && [ "$resolved_ca_ip" != "$GW_IP" ]; then
            CA_BYPASS_IP="$resolved_ca_ip"
            CA_BYPASS_PORT="$CA_PORT"
            echo "step-ca server $CA_BYPASS_IP:$CA_BYPASS_PORT is inside $SUBNET — adding targeted HTTPS bypass shunt & firewall rule so renewal never locks out."
        fi
    else
        echo "Warning: could not resolve step-ca host '$CA_HOST' to an IPv4 address; if it lies inside $SUBNET, add its IP to the ignore list below." >&2
    fi
fi

SSH_IP=""
if [ -n "${SSH_CONNECTION:-}" ]; then
    cand="${SSH_CONNECTION%% *}"
    if is_ipv4 "$cand" && [ "$cand" != "$GW_IP" ] && [ "$cand" != "$LOCAL_IP" ]; then
        SSH_IP="$cand"
    fi
fi

echo
echo "Which internal IP(s) should IGNORE ESP by default (allowed in plaintext, no certificate required)?"
echo "Enter IPv4 addresses or CIDRs separated by commas, e.g. 10.24.10.50,10.24.10.60 or 10.24.10.200/29."
echo "(Gateway IP, DHCP, DNS, step-ca HTTPS, and outbound internet are already allowed automatically.)"
if [ -n "$SSH_IP" ]; then
    echo "Note: Active SSH session detected from $SSH_IP — pre-filled below so your SSH session does not drop."
    echo "      If $SSH_IP will ALSO run IPsec, type 'none' (and keep a console open) or exempt this host"
    echo "      on $SSH_IP too: a one-sided exemption makes traffic between the two hosts one-way."
fi
ask "Internal IP(s) to ignore ESP (leave empty or type 'none' for none)" "$SSH_IP"; RAW_IGNORE="$ANS"
if [ "${RAW_IGNORE,,}" = "none" ]; then RAW_IGNORE=""; fi

IGNORE_LIST=()
declare -A seen_ign=()
IFS=',' read -ra raw_ign_items <<< "$RAW_IGNORE"
for item in "${raw_ign_items[@]:-}"; do
    item="${item// /}"
    [ -z "$item" ] && continue
    if ! is_ipv4_or_cidr "$item"; then
        echo "Skipping invalid ignore entry '$item' (use IPv4 like 10.24.10.50 or CIDR like 10.24.10.200/29)."
        continue
    fi
    [ -n "$GW_IP" ] && [ "$item" = "$GW_IP" ] && continue
    [ "$item" = "$LOCAL_IP" ] && continue
    [ -n "${seen_ign[$item]:-}" ] && continue
    seen_ign[$item]=1
    IGNORE_LIST+=("$item")
done

if [ "${#IGNORE_LIST[@]}" -gt 0 ]; then
    echo
    echo "IMPORTANT: an ESP exemption only works when it is mirrored. If any of ${IGNORE_LIST[*]}"
    echo "also runs IPsec (Linux or Windows script), it must exempt THIS host ($LOCAL_IP) as well."
    echo "Otherwise this host sends plaintext while that host requires ESP, and traffic is dropped."
    echo "Hosts that do not run IPsec at all (printers, cameras, the router) need nothing extra."
fi

# 4. Optional: systems whose certificate identity should be pinned
echo
echo "Every host in $SUBNET with a certificate from your CA is now encrypted on demand automatically."
echo "Optionally list hosts to PIN by certificate name (only their own certificate is then accepted"
echo "for their IP). Use lowercase certificate names separated by commas (leave empty for none)."
echo "Names are looked up in DNS or /etc/hosts. To give the address yourself: name=10.0.0.7"
ask "Hosts to pin" ""; LIST="$ANS"

is_ip_exempt() {
    local check_ip="$1" ign
    [ -n "$GW_IP" ] && [ "$check_ip" = "$GW_IP" ] && return 0
    for ign in ${IGNORE_LIST[@]+"${IGNORE_LIST[@]}"}; do
        ip_in_cidr "$check_ip" "$ign" && return 0
    done
    return 1
}

IKE_PROPOSALS="aes256-sha256-modp2048,aes256-sha256-ecp256"
ESP_PROPOSALS="aes256-sha256-modp2048,aes256-sha256-ecp256"

CONF="/etc/swanctl/conf.d/cert-network.conf"
mkdir -p /etc/swanctl/conf.d

{
    echo "# Written by cert-network-linux.sh. Identity: $NAME  Network: $SUBNET"
    echo "connections {"
    cat <<EOF
    cert-net-in {
        version = 2
        local_addrs  = $LOCAL_IP
        remote_addrs = $SUBNET
        proposals = $IKE_PROPOSALS
        dpd_delay = 30s
        local {
            auth = pubkey
            certs = $NAME.pem
            id = @$NAME
        }
        remote {
            auth = pubkey
            cacerts = network-ca.pem
        }
        children {
            cert-net-in {
                mode = transport
                local_ts  = $LOCAL_IP
                remote_ts = $SUBNET
                esp_proposals = $ESP_PROPOSALS
                start_action = trap
            }
        }
    }

    cert-net-bypass-dns {
        children {
            cert-net-bypass-dns {
                local_ts  = $LOCAL_IP/32
                remote_ts = $SUBNET[udp/53],$SUBNET[tcp/53]
                mode = pass
                start_action = trap
            }
        }
    }

    cert-net-bypass-dhcp {
        children {
            cert-net-bypass-dhcp {
                local_ts  = $LOCAL_IP/32[udp/68]
                remote_ts = $SUBNET[udp/67]
                mode = pass
                start_action = trap
            }
        }
    }
EOF

    if [ -n "$SUB_BCAST" ]; then
        cat <<EOF

    cert-net-bypass-bcast {
        children {
            cert-net-bypass-bcast {
                local_ts  = $LOCAL_IP/32
                remote_ts = $SUB_BCAST/32
                mode = pass
                start_action = trap
            }
        }
    }
EOF
    fi

    if [ -n "$GW_IP" ]; then
        cat <<EOF

    cert-net-bypass-gw {
        children {
            cert-net-bypass-gw {
                local_ts  = $LOCAL_IP/32
                remote_ts = $GW_IP/32
                mode = pass
                start_action = trap
            }
        }
    }
EOF
    fi

    if [ -n "$CA_BYPASS_IP" ] && [ -n "$CA_BYPASS_PORT" ]; then
        cat <<EOF

    cert-net-bypass-stepca {
        children {
            cert-net-bypass-stepca {
                local_ts  = $LOCAL_IP/32
                remote_ts = $CA_BYPASS_IP/32[tcp/$CA_BYPASS_PORT]
                mode = pass
                start_action = trap
            }
        }
    }
EOF
    fi

    ign_idx=0
    for ign in ${IGNORE_LIST[@]+"${IGNORE_LIST[@]}"}; do
        ign_idx=$((ign_idx + 1))
        ign_ts="$ign"
        is_ipv4 "$ign_ts" && ign_ts="$ign_ts/32"
        cat <<EOF

    cert-net-bypass-ign-$ign_idx {
        children {
            cert-net-bypass-ign-$ign_idx {
                local_ts  = $LOCAL_IP/32
                remote_ts = $ign_ts
                mode = pass
                start_action = trap
            }
        }
    }
EOF
    done
} > "$CONF"

declare -A seen=()
IFS=',' read -ra items <<< "$LIST"
count=0
for item in "${items[@]:-}"; do
    item="${item// /}"
    [ -z "$item" ] && continue
    peer="${item%%=*}"; ip=""
    [[ "$item" == *=* ]] && ip="${item#*=}"
    if [[ ! "$peer" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then echo "Skipping '$peer' (use the lowercase name from the certificate)."; continue; fi
    [ "$peer" = "$NAME" ] && continue
    [ -z "$ip" ] && ip="$(resolve "$peer")"
    if ! is_ipv4 "${ip:-}"; then echo "Skipping '$peer': could not look it up. Use name=IP, e.g. $peer=10.0.0.7"; continue; fi
    if is_ip_exempt "$ip"; then
        echo "Skipping '$peer' ($ip): address is in the gateway or ESP-ignore list."
        continue
    fi
    [ -n "${seen[$ip]:-}" ] && continue
    seen[$ip]=1
    cname="cert-net-${peer//[^A-Za-z0-9]/-}"
    echo "  $peer -> $ip (IKEv2, certificate, identity pinned to @$peer)"
    cat >> "$CONF" <<EOF

    $cname {
        version = 2
        local_addrs  = $LOCAL_IP
        remote_addrs = $ip
        proposals = $IKE_PROPOSALS
        dpd_delay = 30s
        local {
            auth = pubkey
            certs = $NAME.pem
            id = @$NAME
        }
        remote {
            auth = pubkey
            cacerts = network-ca.pem
            id = @$peer
        }
        children {
            $cname-transport {
                mode = transport
                local_ts  = $LOCAL_IP
                remote_ts = $ip
                esp_proposals = $ESP_PROPOSALS
                start_action = trap
            }
        }
    }
EOF
    count=$((count + 1))
done
echo "}" >> "$CONF"
chmod 600 "$CONF"
echo "Wrote $CONF (subnet-wide on-demand encryption, $count pinned host(s), ${#IGNORE_LIST[@]} ignored IP/CIDR bypass(es))"

if [ ! -f /etc/swanctl/swanctl.conf ] || ! grep -Eq '^[[:space:]]*include[[:space:]]+conf\.d/\*\.conf' /etc/swanctl/swanctl.conf; then
    echo 'include conf.d/*.conf' >> /etc/swanctl/swanctl.conf
fi

if [ -f /etc/swanctl/conf.d/psk-network.conf ]; then
    ask "Old PSK config found. Disable it so it cannot conflict? (y/n)" "y"
    if [ "$ANS" = "y" ]; then mv /etc/swanctl/conf.d/psk-network.conf /etc/swanctl/conf.d/psk-network.conf.disabled; echo "Disabled the old PSK config."; fi
fi

install_enforcement_firewall() {
    local backend="" ign

    if command -v nft >/dev/null 2>&1; then
        {
            cat <<EOF
table ip cert_net_ipsec {
    chain input {
        type filter hook input priority filter; policy drop;

        iifname "lo" accept
        meta secpath exists accept
        ip protocol esp accept
        udp dport { 500, 4500 } accept
        udp sport 67 udp dport 68 accept
        udp sport 53 ct state established,related accept
        tcp sport 53 ct state established,related accept
EOF
            if [ -n "$GW_IP" ]; then
                echo "        ip saddr $GW_IP accept"
            fi
            if [ -n "$CA_BYPASS_IP" ] && [ -n "$CA_BYPASS_PORT" ]; then
                echo "        ip saddr $CA_BYPASS_IP tcp sport $CA_BYPASS_PORT ct state established,related accept"
            fi
            for ign in ${IGNORE_LIST[@]+"${IGNORE_LIST[@]}"}; do
                echo "        ip saddr $ign accept"
            done
            cat <<EOF
        ip saddr != $SUBNET ct state established,related accept
    }

    chain output {
        type filter hook output priority filter; policy drop;

        oifname "lo" accept
        rt ipsec exists accept
        ip protocol esp accept
        udp dport { 500, 4500 } accept
        udp sport { 500, 4500 } ct state established,related accept
        udp sport 68 udp dport 67 accept
        udp dport 53 accept
        tcp dport 53 accept
EOF
            if [ -n "$GW_IP" ]; then
                echo "        ip daddr $GW_IP accept"
            fi
            if [ -n "$CA_BYPASS_IP" ] && [ -n "$CA_BYPASS_PORT" ]; then
                echo "        ip daddr $CA_BYPASS_IP tcp dport $CA_BYPASS_PORT accept"
            fi
            for ign in ${IGNORE_LIST[@]+"${IGNORE_LIST[@]}"}; do
                echo "        ip daddr $ign accept"
            done
            cat <<EOF
        ip daddr != $SUBNET accept
    }
}
EOF
        } > "$FW_NFT"
        chmod 600 "$FW_NFT"

        if nft -c -f "$FW_NFT" >/dev/null 2>&1; then
            backend="nft"
        else
            rm -f "$FW_NFT"
        fi
    fi

    if [ "$backend" = "nft" ]; then
        cat > "$FW_SCRIPT" <<EOF
#!/bin/bash
set -u
clear_all() {
    nft delete table ip cert_net_ipsec 2>/dev/null || true
    if command -v iptables >/dev/null 2>&1; then
        while iptables -D INPUT -j CERT_NET_IN 2>/dev/null; do :; done
        while iptables -D OUTPUT -j CERT_NET_OUT 2>/dev/null; do :; done
        iptables -F CERT_NET_IN 2>/dev/null || true
        iptables -X CERT_NET_IN 2>/dev/null || true
        iptables -F CERT_NET_OUT 2>/dev/null || true
        iptables -X CERT_NET_OUT 2>/dev/null || true
    fi
}
case "\${1:-apply}" in
    apply)
        clear_all
        nft -f "$FW_NFT"
        ;;
    clear)
        clear_all
        ;;
    *)
        echo "Usage: \$0 {apply|clear}" >&2; exit 1
        ;;
esac
EOF
    elif command -v iptables >/dev/null 2>&1; then
        backend="iptables"
        {
            cat <<'EOF'
#!/bin/bash
set -u
clear_all() {
    if command -v nft >/dev/null 2>&1; then
        nft delete table ip cert_net_ipsec 2>/dev/null || true
    fi
    while iptables -D INPUT -j CERT_NET_IN 2>/dev/null; do :; done
    while iptables -D OUTPUT -j CERT_NET_OUT 2>/dev/null; do :; done
    iptables -F CERT_NET_IN 2>/dev/null || true
    iptables -X CERT_NET_IN 2>/dev/null || true
    iptables -F CERT_NET_OUT 2>/dev/null || true
    iptables -X CERT_NET_OUT 2>/dev/null || true
}
apply_rules() {
    clear_all
    iptables -N CERT_NET_IN
    iptables -N CERT_NET_OUT

    iptables -A CERT_NET_IN -i lo -j RETURN
    iptables -A CERT_NET_IN -m policy --dir in --pol ipsec --proto esp -j RETURN
    iptables -A CERT_NET_IN -p esp -j RETURN
    iptables -A CERT_NET_IN -p udp --dport 500 -j RETURN
    iptables -A CERT_NET_IN -p udp --dport 4500 -j RETURN
    iptables -A CERT_NET_IN -p udp --sport 67 --dport 68 -j RETURN
    iptables -A CERT_NET_IN -p udp --sport 53 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A CERT_NET_IN -p tcp --sport 53 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
EOF
            if [ -n "$GW_IP" ]; then
                echo "    iptables -A CERT_NET_IN -s \"$GW_IP\" -j RETURN"
            fi
            if [ -n "$CA_BYPASS_IP" ] && [ -n "$CA_BYPASS_PORT" ]; then
                echo "    iptables -A CERT_NET_IN -s \"$CA_BYPASS_IP\" -p tcp --sport \"$CA_BYPASS_PORT\" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
            fi
            for ign in ${IGNORE_LIST[@]+"${IGNORE_LIST[@]}"}; do
                echo "    iptables -A CERT_NET_IN -s \"$ign\" -j RETURN"
            done
            cat <<EOF
    iptables -A CERT_NET_IN ! -s "$SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A CERT_NET_IN -j DROP

    iptables -A CERT_NET_OUT -o lo -j RETURN
    iptables -A CERT_NET_OUT -m policy --dir out --pol ipsec --proto esp -j RETURN
    iptables -A CERT_NET_OUT -p esp -j RETURN
    iptables -A CERT_NET_OUT -p udp --dport 500 -j RETURN
    iptables -A CERT_NET_OUT -p udp --dport 4500 -j RETURN
    iptables -A CERT_NET_OUT -p udp --sport 500 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A CERT_NET_OUT -p udp --sport 4500 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A CERT_NET_OUT -p udp --sport 68 --dport 67 -j RETURN
    iptables -A CERT_NET_OUT -p udp --dport 53 -j RETURN
    iptables -A CERT_NET_OUT -p tcp --dport 53 -j RETURN
EOF
            if [ -n "$GW_IP" ]; then
                echo "    iptables -A CERT_NET_OUT -d \"$GW_IP\" -j RETURN"
            fi
            if [ -n "$CA_BYPASS_IP" ] && [ -n "$CA_BYPASS_PORT" ]; then
                echo "    iptables -A CERT_NET_OUT -d \"$CA_BYPASS_IP\" -p tcp --dport \"$CA_BYPASS_PORT\" -j RETURN"
            fi
            for ign in ${IGNORE_LIST[@]+"${IGNORE_LIST[@]}"}; do
                echo "    iptables -A CERT_NET_OUT -d \"$ign\" -j RETURN"
            done
            cat <<EOF
    iptables -A CERT_NET_OUT ! -d "$SUBNET" -j RETURN
    iptables -A CERT_NET_OUT -j DROP

    iptables -I INPUT 1 -j CERT_NET_IN
    iptables -I OUTPUT 1 -j CERT_NET_OUT
}
case "\${1:-apply}" in
    apply) apply_rules ;;
    clear) clear_all ;;
    *)     echo "Usage: \$0 {apply|clear}" >&2; exit 1 ;;
esac
EOF
        } > "$FW_SCRIPT"
    else
        echo "ERROR: Neither a compatible nftables nor iptables backend was found. Firewall enforcement not applied." >&2
        return 1
    fi

    chmod 700 "$FW_SCRIPT"
    "$FW_SCRIPT" apply || { echo "ERROR: Failed to apply IPsec enforcement firewall ($backend)." >&2; return 1; }

    cat > "$FW_SERVICE" <<EOF
[Unit]
Description=IPsec cert-only enforcement firewall (cert-network-linux.sh)
After=network-pre.target
Before=network.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$FW_SCRIPT apply
ExecStop=$FW_SCRIPT clear

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$FW_SERVICE"
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable cert-network-fw.service >/dev/null 2>&1 || true
    echo "Applied strict cert-authorized ESP-only firewall ($backend) and enabled cert-network-fw.service at boot."
    return 0
}

install_auto_renew() {
    local step_bin swanctl_bin
    step_bin="$(command -v step)"
    swanctl_bin="$(command -v swanctl)"

    cat > "$RENEW_SCRIPT" <<EOF
#!/bin/bash
set -u
CA_URL="$CA_URL"
NAME="$NAME"
ROOT_CA="/etc/swanctl/x509ca/network-ca.pem"
IA_CA="/etc/swanctl/x509ca/network-ia.pem"
LEAF="/etc/swanctl/x509/\$NAME.pem"
KEY="/etc/swanctl/private/\$NAME.key"
STEP_BIN="$step_bin"
SWANCTL_BIN="$swanctl_bin"

FORCE_NOW=0
[ "\${1:-}" = "--force" ] && FORCE_NOW=1

if [ "\$FORCE_NOW" -eq 0 ]; then
    if ! "\$STEP_BIN" certificate needs-renewal "\$LEAF" >/dev/null 2>&1; then
        echo "Certificate \$LEAF does not need renewal yet."
        exit 0
    fi
fi

RTMP="\$(mktemp -d)"
chmod 700 "\$RTMP"
cleanup_rtmp() {
    local p
    while IFS= read -r -d '' p; do
        shred -u -- "\$p" 2>/dev/null || rm -f -- "\$p"
    done < <(find "\$RTMP" -type f -print0 2>/dev/null)
    rm -rf -- "\$RTMP"
}
trap cleanup_rtmp EXIT

# Present full [leaf + intermediate] chain for mTLS renewal
if [ -s "\$IA_CA" ]; then
    cat "\$LEAF" "\$IA_CA" > "\$RTMP/mtls-chain.pem"
else
    cp "\$LEAF" "\$RTMP/mtls-chain.pem"
fi

"\$STEP_BIN" ca renew \\
    --ca-url "\$CA_URL" \\
    --root "\$ROOT_CA" \\
    --force \\
    --out "\$RTMP/chain.pem" \\
    "\$RTMP/mtls-chain.pem" "\$KEY" || { echo "ERROR: step ca renew failed." >&2; exit 1; }

awk -v leaf="\$RTMP/host.pem" -v ia="\$RTMP/ia.pem" '
    /-----BEGIN CERTIFICATE-----/ { idx++ }
    idx == 1 { print > leaf }
    idx == 2 { print > ia }
' "\$RTMP/chain.pem"

[ -s "\$RTMP/host.pem" ] && [ -s "\$RTMP/ia.pem" ] || { echo "ERROR: Renewed chain split failed." >&2; exit 1; }

openssl verify -CAfile "\$ROOT_CA" -untrusted "\$RTMP/ia.pem" "\$RTMP/host.pem" >/dev/null 2>&1 || {
    echo "ERROR: Renewed certificate failed chain verification." >&2; exit 1
}
pub_c="\$(openssl x509 -in "\$RTMP/host.pem" -noout -pubkey 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256)"
pub_k="\$(openssl pkey -in "\$KEY" -pubout -outform DER 2>/dev/null | openssl dgst -sha256)"
[ -n "\$pub_c" ] && [ "\$pub_c" = "\$pub_k" ] || { echo "ERROR: Renewed certificate public key mismatch." >&2; exit 1; }

eku_new="\$(openssl x509 -in "\$RTMP/host.pem" -noout -ext extendedKeyUsage 2>/dev/null)"
grep -Eqi 'TLS Web Server Authentication|1\.3\.6\.1\.5\.5\.7\.3\.1' <<< "\$eku_new" &&
grep -Eqi 'TLS Web Client Authentication|1\.3\.6\.1\.5\.5\.7\.3\.2' <<< "\$eku_new" &&
grep -Eqi 'IPSec IKE intermediate|1\.3\.6\.1\.5\.5\.8\.2\.2' <<< "\$eku_new" || {
    echo "ERROR: Renewed certificate is missing required IPsec EKUs." >&2; exit 1
}

install -m 644 "\$RTMP/host.pem" "\$LEAF"
install -m 644 "\$RTMP/ia.pem" "\$IA_CA"
"\$SWANCTL_BIN" --load-creds || { echo "ERROR: swanctl --load-creds failed after renewal." >&2; exit 1; }
echo "Renewed \$LEAF and reloaded strongSwan credentials cleanly."
EOF
    chmod 700 "$RENEW_SCRIPT"

    cat > "$RENEW_SERVICE" <<EOF
[Unit]
Description=Renew IPsec host certificate via step-ca mTLS (cert-network-linux.sh)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$RENEW_SCRIPT
EOF
    chmod 644 "$RENEW_SERVICE"

    cat > "$RENEW_TIMER" <<EOF
[Unit]
Description=Daily IPsec certificate renewal check (cert-network-linux.sh)

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
    chmod 644 "$RENEW_TIMER"

    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now cert-network-renew.timer >/dev/null 2>&1 || true
    echo "Enabled daily mTLS certificate auto-renewal timer (cert-network-renew.timer)."
}

# 5. Make sure strongSwan is running AND starts at boot, then load everything
SVC=""
for u in strongswan strongswan-swanctl; do
    if systemctl enable --now "$u" >/dev/null 2>&1; then SVC="$u"; break; fi
done
if [ -n "$SVC" ] && ! systemctl cat "$SVC" 2>/dev/null | grep -q 'swanctl --load-all'; then
    install -d -m 755 "/etc/systemd/system/$SVC.service.d"
    printf '[Service]\nExecStartPost=%s --load-all --noprompt\n' "$(command -v swanctl)" > "/etc/systemd/system/$SVC.service.d/cert-network-load.conf"
    systemctl daemon-reload >/dev/null 2>&1
    echo "Added a systemd drop-in so $SVC loads the IPsec config at boot."
fi

if swanctl --load-all; then
    install_enforcement_firewall || exit 1

    if [ "$ENABLE_AUTO_RENEW" -eq 1 ]; then
        if [ "$ENROLL_MODE" -eq 1 ] && [ -n "$CA_URL" ]; then
            install_auto_renew
        else
            echo "Note: --enable-auto-renew applies to step-ca enrollment mode (--enroll); skipped in legacy bundle mode."
        fi
    fi

    echo
    echo "Loaded. Policy summary:"
    echo "  Identity           : $NAME (leaf: /etc/swanctl/x509/$NAME.pem)"
    echo "  CA chain           : /etc/swanctl/x509ca/network-ca.pem$( [ -f /etc/swanctl/x509ca/network-ia.pem ] && echo ' + /etc/swanctl/x509ca/network-ia.pem' )"
    echo "  Protected subnet   : $SUBNET (inbound & outbound require CA-authorized ESP)"
    echo "  On-demand IKE      : to ANY host in $SUBNET (first packet starts the negotiation)"
    echo "  Gateway allowed    : ${GW_IP:-none}"
    if [ -n "$CA_BYPASS_IP" ]; then
        echo "  step-ca bypass     : $CA_BYPASS_IP:$CA_BYPASS_PORT (TCP pass shunt + firewall allow)"
    fi
    echo "  DHCP & DNS allowed : yes (UDP 67/68, UDP/TCP 53, also to servers inside the subnet)"
    echo "  Outbound internet  : allowed (outside $SUBNET + established replies)"
    if [ "${#IGNORE_LIST[@]}" -gt 0 ]; then
        echo "  ESP-ignored IPs    : ${IGNORE_LIST[*]}  (must be mirrored on those hosts if they run IPsec)"
    else
        echo "  ESP-ignored IPs    : none"
    fi
    echo
    echo "Check:"
    echo "  sudo swanctl --list-certs        (leaf, Intermediate CA, and Root CA must appear)"
    echo "  sudo swanctl --list-pols         (cert-net-in TRAP plus the PASS shunts)"
    echo "  ping ANY other IPsec host in $SUBNET, then: sudo swanctl --list-sas"
    echo "  sudo nft list table ip cert_net_ipsec   (or: sudo iptables -L CERT_NET_IN -L CERT_NET_OUT -n -v)"
    echo "  sudo systemctl is-enabled strongswan    (must say enabled, so IPsec comes back after a reboot)"
    if [ -n "$SVC" ] && systemctl is-enabled --quiet "$SVC" 2>/dev/null; then
        echo "Boot: '$SVC' and 'cert-network-fw.service' are enabled, so IPsec and ESP-only rules load automatically after every reboot."
    else
        echo "WARNING: strongSwan is NOT enabled at boot. Run: sudo systemctl enable --now strongswan" >&2
    fi
    echo "To roll back later: sudo $0 --purge   (or --purge-all)"
    if [ "$ENROLL_MODE" -eq 0 ] && [ -n "$BUNDLE" ]; then
        echo "Delete the bundle now: shred -u $BUNDLE"
    fi
else
    echo "swanctl --load-all failed. Firewall was NOT activated. Check: sudo journalctl -u strongswan -n 50" >&2
    exit 1
fi
