#!/bin/bash
# cert-network-linux.sh: network-wide host-to-host IPsec (transport mode), IKEv2, with
# CERTIFICATES (public/private key) instead of a pre-shared key. Linux (strongSwan).
#
# Run on each host:  sudo ./cert-network-linux.sh bundle-<thishost>.tar.gz
# (bundle made by cert-ca.sh)
#
# What it sets up (same policy as the PSK version):
#   - ONE connection that ACCEPTS encrypted connections from ANY host whose certificate
#     was signed by your CA.
#   - ONE connection per system you list, so THIS machine encrypts its own traffic to them.
#   Devices you do not list (router, printers, IoT) are left alone, plain as before.
set -u

[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo $0 bundle.tar.gz" >&2; exit 1; }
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
is_ipv4()  { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }
resolve()  { getent ahostsv4 "$1" 2>/dev/null | awk '{print $1; exit}'; }
src_ip()   { ip -4 route get "$1" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}'; }
ip2int()   { local a b c d; IFS=. read -r a b c d <<< "$1"; echo $(( (a<<24) + (b<<16) + (c<<8) + d )); }
int2ip()   { echo "$(( ($1>>24)&255 )).$(( ($1>>16)&255 )).$(( ($1>>8)&255 )).$(( $1&255 ))"; }

# 1. Unpack and check the bundle BEFORE touching the system
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
tar -xzf "$BUNDLE" -C "$TMP" || { echo "Cannot read the bundle." >&2; exit 1; }
for f in ca.pem host.pem host.key NAME; do [ -f "$TMP/$f" ] || { echo "Bundle is missing $f" >&2; exit 1; }; done
NAME="$(tr -d '[:space:]' < "$TMP/NAME")"
[[ "$NAME" =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || { echo "Bad name in bundle: $NAME" >&2; exit 1; }

if command -v openssl >/dev/null 2>&1; then
    # ia.pem (optional) = intermediate CA, used when your CA is root + intermediate (e.g. step-ca server)
    UNTRUSTED=(); [ -f "$TMP/ia.pem" ] && UNTRUSTED=(-untrusted "$TMP/ia.pem")
    if ! openssl verify -CAfile "$TMP/ca.pem" "${UNTRUSTED[@]}" "$TMP/host.pem" >/dev/null 2>&1; then
        echo "Certificate check FAILED. Common causes: clock is wrong on this machine (run: timedatectl)," >&2
        echo "the certificate is not signed by the CA in the bundle, or an intermediate CA is missing (ia.pem)." >&2
        openssl verify -CAfile "$TMP/ca.pem" "${UNTRUSTED[@]}" "$TMP/host.pem" >&2
        exit 1
    fi
    a="$(openssl x509 -in "$TMP/host.pem" -noout -pubkey 2>/dev/null | openssl sha256)"
    b="$(openssl pkey -in "$TMP/host.key" -pubout 2>/dev/null | openssl sha256)"
    [ "$a" = "$b" ] || { echo "The private key does not belong to this certificate." >&2; exit 1; }
    echo "Bundle OK: certificate is valid and matches its key (identity: $NAME)"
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

# 3. This machine's IP and the network
ask "IP address of THIS system (detected automatically; type another to override)" "$(src_ip 1.1.1.1)"; LOCAL_IP="$ANS"
is_ipv4 "$LOCAL_IP" || { echo "That is not a valid IPv4 address." >&2; exit 1; }

prefix="$(ip -4 -o addr show 2>/dev/null | awk -v ip="$LOCAL_IP" '$4 ~ "^"ip"/" {split($4,a,"/"); print a[2]; exit}')"
default_net=""
if [[ "$prefix" =~ ^[0-9]+$ ]] && [ "$prefix" -ge 8 ] && [ "$prefix" -le 30 ]; then
    mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    default_net="$(int2ip $(( $(ip2int "$LOCAL_IP") & mask )))/$prefix"
fi
ask "Network to protect (any host with a certificate from your CA may connect)" "$default_net"; SUBNET="$ANS"
[[ "$SUBNET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]] || { echo "Use the form 10.24.10.0/24" >&2; exit 1; }

# 4. The other systems this machine should encrypt to
echo
echo "Which systems should THIS machine encrypt its traffic to?"
echo "Use the host NAMES you gave cert-ca.sh, separated by commas (leave empty for none)."
echo "Names are looked up in DNS or /etc/hosts. To give the address yourself: name=10.0.0.7"
ask "Other systems" ""; LIST="$ANS"

CONF="/etc/swanctl/conf.d/cert-network.conf"
mkdir -p /etc/swanctl/conf.d

{
    echo "# Written by cert-network-linux.sh. Identity: $NAME  Network: $SUBNET"
    echo "connections {"
    cat <<EOF
    # Accept encrypted connections from any host holding a certificate from our CA
    cert-net-in {
        version = 2
        local_addrs  = $LOCAL_IP
        remote_addrs = $SUBNET
        proposals = aes256-sha256-modp2048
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
                esp_proposals = aes256-sha256
                start_action = none
            }
        }
    }
EOF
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
    [ -n "${seen[$ip]:-}" ] && continue
    seen[$ip]=1
    cname="cert-net-${peer//[^A-Za-z0-9]/-}"
    echo "  $peer -> $ip (IKEv2, certificate)"
    cat >> "$CONF" <<EOF

    # Encrypt traffic to $peer ($ip)
    $cname {
        version = 2
        local_addrs  = $LOCAL_IP
        remote_addrs = $ip
        proposals = aes256-sha256-modp2048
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
                esp_proposals = aes256-sha256
                start_action = trap
            }
        }
    }
EOF
    count=$((count + 1))
done
echo "}" >> "$CONF"
chmod 600 "$CONF"
echo "Wrote $CONF ($count system(s) listed, plus the network-wide listener)"

# swanctl only reads conf.d if swanctl.conf includes it
if [ ! -f /etc/swanctl/swanctl.conf ] || ! grep -Eq '^[[:space:]]*include[[:space:]]+conf\.d/\*\.conf' /etc/swanctl/swanctl.conf; then
    echo 'include conf.d/*.conf' >> /etc/swanctl/swanctl.conf
fi

# The old PSK config would conflict (same addresses, different auth)
if [ -f /etc/swanctl/conf.d/psk-network.conf ]; then
    ask "Old PSK config found. Disable it so it cannot conflict? (y/n)" "y"
    if [ "$ANS" = "y" ]; then mv /etc/swanctl/conf.d/psk-network.conf /etc/swanctl/conf.d/psk-network.conf.disabled; echo "Disabled the old PSK config."; fi
fi

# 5. Make sure strongSwan is running, then load everything
systemctl enable --now strongswan >/dev/null 2>&1 || systemctl enable --now strongswan-swanctl >/dev/null 2>&1 || true
if swanctl --load-all; then
    echo
    echo "Loaded. Check:"
    echo "  sudo swanctl --list-certs        (your certificate and the CA must appear)"
    echo "  sudo swanctl --list-conns        (cert-net-in and one per listed system)"
    echo "  ping a listed system, then: sudo swanctl --list-sas"
    echo "Delete the bundle now: shred -u $BUNDLE"
else
    echo "swanctl --load-all failed. Read the message above, and: sudo journalctl -u strongswan -n 50" >&2
    exit 1
fi
