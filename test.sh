#!/bin/bash
# cert-network-linux.sh: network-wide host-to-host IPsec (transport mode), IKEv2, with
# CERTIFICATES (public/private key) instead of a pre-shared key. Linux (strongSwan).
#
# Run on each host:  sudo ./cert-network-linux.sh bundle-<thishost>.tar.gz
# (bundle made by cert-ca.sh)
#
# What it sets up:
#   - ONE subnet-wide connection (cert-net-in) that ACCEPTS encrypted connections from ANY host
#     whose certificate was signed by your CA, AND (start_action = trap) starts IKE on demand to
#     ANY host in the protected subnet. This matches the Windows script, whose Require rule covers
#     the whole subnet. Needs strongSwan >= 5.6 (trap with a non-fixed remote address).
#   - OPTIONAL: one connection per system you list, pinning that peer's certificate identity.
#   - Pass shunts so DNS (53), DHCP (67/68) and the subnet broadcast never trigger IKE.
#   - Strict ESP-only enforcement (nftables with iptables fallback) so inbound and outbound
#     traffic is accepted ONLY when authorized by CA-signed IPsec/ESP, while explicitly
#     allowing:
#       * Loopback, IKEv2/NAT-T (UDP 500/4500), and ESP (proto 50)
#       * Gateway IP (auto-detected, overridable)
#       * DHCP (UDP 67/68)
#       * DNS (UDP/TCP 53 outbound + established replies)
#       * Outbound internet (destinations outside the protected subnet + established replies)
#       * User-specified internal IPs/CIDRs that ignore ESP by default
#   - IKE/ESP proposals with PFS (modp2048 / ecp256) so CHILD_SA rekeys with Windows succeed.
#
# Before anything else the script checks that the tools it needs are installed and up to
# date (openssl, tar, coreutils, curl, ca-certificates, iproute2, getent). Missing ones are
# installed, outdated ones are updated. Works on apt (Debian/Ubuntu/Kali), dnf/yum
# (Fedora/RHEL/Rocky/Alma), zypper (openSUSE) and pacman (Arch).
# Set SKIP_DEPS_UPDATE=1 to install missing tools but not upgrade existing ones.
#
# Rollback (same idea as the Windows script's -Purge / -PurgeAll):
#   sudo ./cert-network-linux.sh --purge       remove what this script created
#                                              (cert-network.conf + firewall rules) and drop its live SAs
#   sudo ./cert-network-linux.sh --purge-all   move EVERY strongSwan connection file in
#                                              /etc/swanctl/conf.d to a backup folder, drop all SAs,
#                                              and remove the firewall rules
#   Certificates and keys in /etc/swanctl are kept. Purge never installs or updates packages.
#   Exit codes: 0 = clean, 1 = error, 2 = purge finished but something is still active.
set -u

[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo $0 bundle.tar.gz" >&2; exit 1; }

FW_NFT="/etc/swanctl/cert-network-fw.nft"
FW_SCRIPT="/etc/swanctl/cert-network-fw.sh"
FW_SERVICE="/etc/systemd/system/cert-network-fw.service"

# Rollback options: --purge / --purge-all (also -purge, --flush, --reset, --rollback, -purge-all)
PURGE=0; PURGE_ALL=0; ARGS=()
for a in "$@"; do
    case "${a,,}" in
        --purge-all|-purge-all|--purgeall|-purgeall) PURGE_ALL=1 ;;
        --purge|-purge|--flush|-flush|--reset|-reset|--rollback|-rollback) PURGE=1 ;;
        *) ARGS+=("$a") ;;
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
        echo "=== FULL IPSEC PURGE (every strongSwan connection file in $cdir + firewall) ==="
        cpat='^[^ :]+: IKEv[12]'; spat='^[^ :]+: #[0-9]+'
    else
        echo "=== SCRIPT IPSEC PURGE (only what cert-network-linux.sh created) ==="
        cpat='^cert-net-[^ :]*: IKEv[12]'; spat='^cert-net-[^ :]*: #[0-9]+'
    fi

    # Remove the ESP-only firewall first so networking is immediately unblocked
    if [ -f "$FW_SERVICE" ]; then
        systemctl disable --now cert-network-fw.service >/dev/null 2>&1 || true
        rm -f "$FW_SERVICE"
        systemctl daemon-reload >/dev/null 2>&1 || true
        echo "  Disabled and removed $FW_SERVICE"
    fi
    clear_firewall_rules
    rm -f "$FW_SCRIPT" "$FW_NFT" && echo "  Cleared IPsec enforcement firewall rules."

    if command -v swanctl >/dev/null 2>&1 && swanctl --stats >/dev/null 2>&1; then
        daemon=1
    else
        echo "strongSwan is not running (or swanctl is not installed): only the config files are removed."
    fi

    # Drop the live security associations and uninstall trap/pass child policies first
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

    # Remove the config so nothing is loaded again (also not after a reboot)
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

    # Unload from the running daemon and verify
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

# awk: Debian/Ubuntu ship mawk, other distros ship gawk or nothing at all (minimal images).
# Install gawk only when no awk exists, so Ubuntu's mawk is left alone.
if ! command -v awk >/dev/null 2>&1; then
    echo "awk not found, installing gawk ..."
    pkg_install gawk || echo "  Warning: could not install gawk." >&2
fi

# Firewall tool for strict ESP-only enforcement: install nftables only if neither nft nor iptables exists
if ! command -v nft >/dev/null 2>&1 && ! command -v iptables >/dev/null 2>&1; then
    if [ -n "$PM" ]; then
        echo "Neither nft nor iptables found, installing nftables ..."
        pkg_install nftables || echo "  Warning: could not install nftables." >&2
    fi
fi

# Whatever happened above, make sure the commands this script uses really exist now
MISSING_CMD=0
for c in openssl tar curl grep awk install mktemp shred tr ip getent; do
    command -v "$c" >/dev/null 2>&1 || { echo "Required command still missing: $c" >&2; MISSING_CMD=1; }
done
if ! command -v nft >/dev/null 2>&1 && ! command -v iptables >/dev/null 2>&1; then
    echo "Required firewall tool missing: install nftables or iptables." >&2
    MISSING_CMD=1
fi
[ "$MISSING_CMD" -eq 0 ] || { echo "Install the missing tools above and run this script again." >&2; exit 1; }

# strongSwan itself (swanctl): try to install it if it is not there yet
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
command -v swanctl >/dev/null 2>&1 || { echo "Install it first: sudo apt install charon-systemd strongswan-swanctl" >&2; exit 1; }

BUNDLE="${1:-}"
if [ -z "$BUNDLE" ]; then read -r -p "Path to this host's bundle (bundle-<name>.tar.gz): " BUNDLE; fi
[ -f "$BUNDLE" ] || { echo "File not found: $BUNDLE" >&2; exit 1; }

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

# 1. Unpack and check the bundle BEFORE touching the system
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
tar -xzf "$BUNDLE" -C "$TMP" || { echo "Cannot read the bundle." >&2; exit 1; }
for f in ca.pem host.pem host.key NAME; do [ -f "$TMP/$f" ] || { echo "Bundle is missing $f" >&2; exit 1; }; done
NAME="$(tr -d '[:space:]' < "$TMP/NAME")"
[[ "$NAME" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || { echo "Bad name in bundle: $NAME" >&2; exit 1; }

if command -v openssl >/dev/null 2>&1; then
    # ia.pem (optional) = intermediate CA, used when your CA is root + intermediate (e.g. step-ca server)
    UNTRUSTED=(); [ -f "$TMP/ia.pem" ] && UNTRUSTED=(-untrusted "$TMP/ia.pem")
    if ! openssl verify -CAfile "$TMP/ca.pem" ${UNTRUSTED[@]+"${UNTRUSTED[@]}"} "$TMP/host.pem" >/dev/null 2>&1; then
        echo "Certificate check FAILED. Common causes: clock is wrong on this machine (run: timedatectl)," >&2
        echo "the certificate is not signed by the CA in the bundle, or an intermediate CA is missing (ia.pem)." >&2
        openssl verify -CAfile "$TMP/ca.pem" ${UNTRUSTED[@]+"${UNTRUSTED[@]}"} "$TMP/host.pem" >&2
        exit 1
    fi
    a="$(openssl x509 -in "$TMP/host.pem" -noout -pubkey 2>/dev/null | openssl sha256)"
    b="$(openssl pkey -in "$TMP/host.key" -pubout 2>/dev/null | openssl sha256)"
    [ "$a" = "$b" ] || { echo "The private key does not belong to this certificate." >&2; exit 1; }
    echo "Bundle OK: certificate is valid and matches its key (identity: $NAME)"
    # Revocation URLs inside the protected subnet are fetched in plaintext, which the ESP-only
    # firewall and the peers' Require policies block: every IKE negotiation then waits for a timeout.
    if openssl x509 -in "$TMP/host.pem" -noout -text 2>/dev/null | grep -Eq 'CRL Distribution Points|OCSP - URI'; then
        echo "Note: this certificate carries CRL/OCSP URLs. If that server is inside the protected subnet,"
        echo "      revocation checks will time out and slow down every new IKE negotiation."
    fi
else
    echo "openssl not found: skipping certificate pre-check."
fi

# 2. Install the credentials where strongSwan looks for them
install -d -m 755 /etc/swanctl/x509ca /etc/swanctl/x509
install -d -m 700 /etc/swanctl/private
install -m 644 "$TMP/ca.pem"   /etc/swanctl/x509ca/network-ca.pem
if [ -f "$TMP/ia.pem" ]; then
    install -d -m 755 /etc/swanctl/x509ia
    install -m 644 "$TMP/ia.pem" /etc/swanctl/x509ia/network-ia.pem
fi
install -m 644 "$TMP/host.pem" "/etc/swanctl/x509/$NAME.pem"
install -m 600 "$TMP/host.key" "/etc/swanctl/private/$NAME.key"

# 3. This machine's IP, network, gateway, and internal IPs that ignore ESP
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

# Broadcast address of the protected subnet: gets a pass shunt so the subnet-wide trap never fires for it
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
echo "(Gateway IP, DHCP, DNS, and outbound internet are already allowed automatically.)"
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
echo "for their IP). Use the host NAMES you gave cert-ca.sh, separated by commas (leave empty for none)."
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

# IKE and ESP proposals shared with the Windows script:
#   Windows Main Mode = AES256/SHA256/DH14 (+DH19), Quick Mode PFS = SameAsMainMode.
#   Without a DH group in esp_proposals every CHILD_SA rekey with Windows fails and traffic stalls.
IKE_PROPOSALS="aes256-sha256-modp2048,aes256-sha256-ecp256"
ESP_PROPOSALS="aes256-sha256-modp2048,aes256-sha256-ecp256"

CONF="/etc/swanctl/conf.d/cert-network.conf"
mkdir -p /etc/swanctl/conf.d

{
    echo "# Written by cert-network-linux.sh. Identity: $NAME  Network: $SUBNET"
    echo "connections {"
    cat <<EOF
    # Accept encrypted connections from, AND start IKE on demand to, any host in $SUBNET
    # holding a certificate from our CA (start_action = trap; the peer address is taken from the
    # destination of the first packet). Same scope as the Windows script's subnet Require rule.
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

    # DNS to servers inside the subnet stays plaintext (matches the Windows DNS exemption)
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

    # DHCP unicast renewals to a server inside the subnet (matches the Windows DHCP exemption)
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

    # Subnet broadcast must never trigger IKE
    if [ -n "$SUB_BCAST" ]; then
        cat <<EOF

    # Bypass ESP for the subnet broadcast address ($SUB_BCAST)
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

    # Explicit XFRM bypass (mode = pass) for gateway IP
    if [ -n "$GW_IP" ]; then
        cat <<EOF

    # Bypass ESP for gateway ($GW_IP)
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

    # Explicit XFRM bypass (mode = pass) for user-specified internal IPs ignoring ESP
    ign_idx=0
    for ign in ${IGNORE_LIST[@]+"${IGNORE_LIST[@]}"}; do
        ign_idx=$((ign_idx + 1))
        ign_ts="$ign"
        is_ipv4 "$ign_ts" && ign_ts="$ign_ts/32"
        cat <<EOF

    # Bypass ESP for ignored internal IP/CIDR ($ign)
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

    # Encrypt traffic to $peer ($ip), accepting only the certificate for @$peer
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

# swanctl only reads conf.d if swanctl.conf includes it
if [ ! -f /etc/swanctl/swanctl.conf ] || ! grep -Eq '^[[:space:]]*include[[:space:]]+conf\.d/\*\.conf' /etc/swanctl/swanctl.conf; then
    echo 'include conf.d/*.conf' >> /etc/swanctl/swanctl.conf
fi

# The old PSK config would conflict (same addresses, different auth)
if [ -f /etc/swanctl/conf.d/psk-network.conf ]; then
    ask "Old PSK config found. Disable it so it cannot conflict? (y/n)" "y"
    if [ "$ANS" = "y" ]; then mv /etc/swanctl/conf.d/psk-network.conf /etc/swanctl/conf.d/psk-network.conf.disabled; echo "Disabled the old PSK config."; fi
fi

# Helper: build and apply strict ESP-only enforcement firewall (nftables preferred, iptables fallback)
install_enforcement_firewall() {
    local backend="" ign

    # Try nftables first (isolated table ip cert_net_ipsec)
    if command -v nft >/dev/null 2>&1; then
        {
            cat <<EOF
table ip cert_net_ipsec {
    chain input {
        type filter hook input priority filter; policy drop;

        # Loopback
        iifname "lo" accept

        # Cert-authorized IPsec traffic (decrypted by XFRM/strongSwan)
        meta secpath exists accept

        # IKEv2 / NAT-T / ESP transport
        ip protocol esp accept
        udp dport { 500, 4500 } accept

        # DHCP client (server:67 -> client:68)
        udp sport 67 udp dport 68 accept

        # DNS replies for outbound queries
        udp sport 53 ct state established,related accept
        tcp sport 53 ct state established,related accept
EOF
            if [ -n "$GW_IP" ]; then
                echo "        # Gateway IP (bypass ESP)"
                echo "        ip saddr $GW_IP accept"
            fi
            for ign in ${IGNORE_LIST[@]+"${IGNORE_LIST[@]}"}; do
                echo "        # Ignored internal IP/CIDR (bypass ESP)"
                echo "        ip saddr $ign accept"
            done
            cat <<EOF
        # Return traffic for outbound internet connections
        ip saddr != $SUBNET ct state established,related accept
    }

    chain output {
        type filter hook output priority filter; policy drop;

        # Loopback
        oifname "lo" accept

        # Cert-authorized IPsec traffic (matched by XFRM outbound SA/policy)
        rt ipsec exists accept

        # IKEv2 / NAT-T / ESP transport
        ip protocol esp accept
        udp dport { 500, 4500 } accept
        udp sport { 500, 4500 } ct state established,related accept

        # DHCP client (client:68 -> server:67)
        udp sport 68 udp dport 67 accept

        # DNS queries (internal or external)
        udp dport 53 accept
        tcp dport 53 accept
EOF
            if [ -n "$GW_IP" ]; then
                echo "        # Gateway IP (bypass ESP)"
                echo "        ip daddr $GW_IP accept"
            fi
            for ign in ${IGNORE_LIST[@]+"${IGNORE_LIST[@]}"}; do
                echo "        # Ignored internal IP/CIDR (bypass ESP)"
                echo "        ip daddr $ign accept"
            done
            cat <<EOF
        # Outbound internet (destinations outside protected subnet)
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

    # --- INBOUND (CERT_NET_IN) ---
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
            for ign in ${IGNORE_LIST[@]+"${IGNORE_LIST[@]}"}; do
                echo "    iptables -A CERT_NET_IN -s \"$ign\" -j RETURN"
            done
            cat <<EOF
    iptables -A CERT_NET_IN ! -s "$SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A CERT_NET_IN -j DROP

    # --- OUTBOUND (CERT_NET_OUT) ---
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

# 5. Make sure strongSwan is running AND starts at boot, then load everything
SVC=""
for u in strongswan strongswan-swanctl; do
    if systemctl enable --now "$u" >/dev/null 2>&1; then SVC="$u"; break; fi
done
# The config in /etc/swanctl survives a reboot only if the service loads it when it starts.
# Debian/Ubuntu/Kali units already do (ExecStartPost=swanctl --load-all). If this distro's unit
# does not, add a small systemd drop-in so it does.
if [ -n "$SVC" ] && ! systemctl cat "$SVC" 2>/dev/null | grep -q 'swanctl --load-all'; then
    install -d -m 755 "/etc/systemd/system/$SVC.service.d"
    printf '[Service]\nExecStartPost=%s --load-all --noprompt\n' "$(command -v swanctl)" > "/etc/systemd/system/$SVC.service.d/cert-network-load.conf"
    systemctl daemon-reload >/dev/null 2>&1
    echo "Added a systemd drop-in so $SVC loads the IPsec config at boot."
fi

if swanctl --load-all; then
    # Only enforce the ESP-only firewall AFTER strongSwan loaded cleanly
    install_enforcement_firewall || exit 1

    echo
    echo "Loaded. Policy summary:"
    echo "  Protected subnet   : $SUBNET (inbound & outbound require CA-authorized ESP)"
    echo "  On-demand IKE      : to ANY host in $SUBNET (first packet starts the negotiation)"
    echo "  Gateway allowed    : ${GW_IP:-none}"
    echo "  DHCP & DNS allowed : yes (UDP 67/68, UDP/TCP 53, also to servers inside the subnet)"
    echo "  Outbound internet  : allowed (outside $SUBNET + established replies)"
    if [ "${#IGNORE_LIST[@]}" -gt 0 ]; then
        echo "  ESP-ignored IPs    : ${IGNORE_LIST[*]}  (must be mirrored on those hosts if they run IPsec)"
    else
        echo "  ESP-ignored IPs    : none"
    fi
    echo
    echo "Check:"
    echo "  sudo swanctl --list-certs        (your certificate and the CA must appear)"
    echo "  sudo swanctl --list-pols         (cert-net-in TRAP plus the PASS shunts)"
    echo "  ping ANY other IPsec host in $SUBNET, then: sudo swanctl --list-sas"
    echo "  sudo nft list table ip cert_net_ipsec   (or: sudo iptables -L CERT_NET_IN -L CERT_NET_OUT -n -v)"
    echo "  sudo systemctl is-enabled strongswan    (must say enabled, so IPsec comes back after a reboot)"
    if [ -n "$SVC" ] && systemctl is-enabled --quiet "$SVC" 2>/dev/null; then
        echo "Boot: '$SVC' and 'cert-network-fw.service' are enabled, so IPsec and ESP-only rules load automatically after every reboot."
    else
        echo "WARNING: strongSwan is NOT enabled at boot. After a reboot IPsec will not come up until you run: sudo systemctl enable --now strongswan   (or: strongswan-swanctl)" >&2
    fi
    echo "To roll back later: sudo $0 --purge   (or --purge-all)"
    echo "Delete the bundle now: shred -u $BUNDLE"
else
    echo "swanctl --load-all failed. Firewall was NOT activated. Read the message above, and: sudo journalctl -u strongswan -n 50" >&2
    exit 1
fi
