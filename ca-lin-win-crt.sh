
#!/usr/bin/env bash
#
# ca-lin-win-crt.sh
#
# Multi-platform certificate generator using Smallstep.
#
# Generates:
#   Linux:
#     hostname.pem
#     hostname.key
#     bundle-hostname.tar.gz
#
#   Windows:
#     hostname.pfx
#
#   Shared:
#     ca.pem
#     network-ca.cer
#
# Usage:
#   ./ca-lin-win-crt.sh windows1 kali
#   ./ca-lin-win-crt.sh windows1=10.24.10.231 kali=10.24.10.233
#
# Names are certificate identities.
# Optional IP addresses are added as IP SANs.
#
# Requirements:
#   - Bash
#   - Smallstep step-cli
#   - OpenSSL
#   - tar
#   - GNU coreutils
#

# --------------------------------------------------
# 0. ENSURE THAT THE SCRIPT RUNS UNDER BASH
# --------------------------------------------------

if [ -z "${BASH_VERSION:-}" ]; then
    if command -v bash >/dev/null 2>&1; then
        exec bash "$0" "$@"
    fi

    echo "ERROR: Bash is required. Install Bash first." >&2
    exit 127
fi

set -Eeuo pipefail
umask 077

# --------------------------------------------------
# FUNCTIONS
# --------------------------------------------------

die() {
    echo "ERROR: $*" >&2
    exit 1
}

valid_name() {
    local name="$1"
    local pattern='^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'

    [[ ${#name} -le 253 ]] &&
    [[ "$name" =~ $pattern ]]
}

valid_ipv4() {
    local value="$1"
    local -a octets
    local octet
    local number

    IFS='.' read -r -a octets <<< "$value"

    [[ ${#octets[@]} -eq 4 ]] || return 1

    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^[0-9]{1,3}$ ]] || return 1

        number=$((10#$octet))

        (( number <= 255 )) || return 1
    done

    return 0
}

secure_cleanup() {
    local path

    if [[ -n "${WORK:-}" && -d "$WORK" ]]; then
        if command -v shred >/dev/null 2>&1; then
            while IFS= read -r -d '' path; do
                shred -u -- "$path" 2>/dev/null || true
            done < <(find "$WORK" -type f -print0)
        fi

        rm -rf -- "$WORK"
    fi
}

# --------------------------------------------------
# 1. CHECK DEPENDENCIES
# --------------------------------------------------

command -v step >/dev/null 2>&1 ||
    die "Smallstep step-cli is not installed."

command -v openssl >/dev/null 2>&1 ||
    die "OpenSSL is not installed."

command -v tar >/dev/null 2>&1 ||
    die "tar is not installed."

command -v install >/dev/null 2>&1 ||
    die "install command is not available."

[[ $# -ge 1 ]] ||
    die "Usage: $0 hostname [hostname=IPv4 ...]"

# --------------------------------------------------
# 2. CREATE WORKING DIRECTORY
# --------------------------------------------------

DIR="${CA_DIR:-$HOME/network-ca}"

mkdir -p -- "$DIR"
DIR="$(cd -- "$DIR" && pwd -P)"

chmod 700 "$DIR"

cd "$DIR"

WORK="$(mktemp -d "$DIR/.ca-work.XXXXXX")"

CA_PWFILE="$WORK/ca-password"
LEAF_TEMPLATE="$WORK/leaf-template.json"

trap secure_cleanup EXIT

# --------------------------------------------------
# 3. CREATE OR LOAD THE ORGANIZATIONAL CA
# --------------------------------------------------

echo
echo "=========================================="
echo "          NETWORK CERTIFICATE CA"
echo "=========================================="
echo

if [[ -f ca.pem && -f ca.key ]]; then

    echo "Existing Network CA found."

    read -r -s -p "CA private-key password: " ca_password ||
        die "Could not read CA password."

    echo

else

    [[ ! -e ca.pem && ! -e ca.key ]] ||
        die "Incomplete CA detected. Both ca.pem and ca.key must exist."

    echo "Creating a new Network CA."

    read -r -s -p "Choose CA password: " ca_password ||
        die "Could not read CA password."

    echo

    read -r -s -p "Repeat CA password: " ca_password2 ||
        die "Could not read confirmation password."

    echo

    [[ -n "$ca_password" &&
       "$ca_password" == "$ca_password2" ]] ||
        die "CA passwords are empty or do not match."

    unset ca_password2

fi

[[ -n "$ca_password" ]] ||
    die "CA password cannot be empty."

printf '%s\n' "$ca_password" > "$CA_PWFILE"

unset ca_password

# --------------------------------------------------
# 4. GENERATE ROOT CA IF REQUIRED
# --------------------------------------------------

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

# --------------------------------------------------
# 5. VERIFY CA CERTIFICATE AND PRIVATE KEY
# --------------------------------------------------

echo
echo "Verifying CA..."

openssl x509 -in ca.pem -noout >/dev/null ||
    die "Invalid CA certificate."

if ! cert_pub="$(
    openssl x509 -in ca.pem -pubkey -noout |
    openssl pkey -pubin -outform DER |
    openssl dgst -sha256
)"; then
    die "Cannot read CA public key."
fi

if ! key_pub="$(
    openssl pkey -in ca.key \
        -passin "file:$CA_PWFILE" \
        -pubout -outform DER |
    openssl dgst -sha256
)"; then
    die "Cannot unlock or read CA private key. Check its password."
fi

[[ "$cert_pub" == "$key_pub" ]] ||
    die "CA certificate and private key do not match."

ca_constraints="$(
    openssl x509 -in ca.pem -noout -ext basicConstraints
)"

grep -q 'CA:TRUE' <<< "$ca_constraints" ||
    die "The supplied CA certificate is not marked as a CA."

# --------------------------------------------------
# 6. CREATE WINDOWS-IMPORTABLE CA CERTIFICATE
# --------------------------------------------------

openssl x509 \
    -in ca.pem \
    -outform DER \
    -out network-ca.cer

chmod 644 network-ca.cer

echo "CA successfully verified."
echo "Windows CA file: $DIR/network-ca.cer"

# --------------------------------------------------
# 7. CREATE CUSTOM CROSS-PLATFORM LEAF TEMPLATE
# --------------------------------------------------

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

# Standard TLS client/server purposes are retained.
# The additional OID is IPsec IKE Intermediate.

# --------------------------------------------------
# 8. ISSUE INDIVIDUAL DEVICE CERTIFICATES
# --------------------------------------------------

declare -A seen_names=()

issued=0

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

    # Validate certificate identity.
    valid_name "$name" ||
        die "Invalid hostname: $name"

    # Validate optional IP address.
    if [[ -n "$ip" ]]; then
        valid_ipv4 "$ip" ||
            die "Invalid IPv4 address: $ip"
    fi

    # Prevent duplicate input identities.
    [[ -z "${seen_names[$name]:-}" ]] ||
        die "Duplicate hostname supplied: $name"

    seen_names[$name]=1

    # Never overwrite existing device credentials.
    if [[ -e "$name.pem" ||
          -e "$name.key" ||
          -e "$name.pfx" ||
          -e "bundle-$name.tar.gz" ]]; then

        die "Existing credentials found for $name. Refusing to overwrite."

    fi

    host_work="$WORK/$name"

    mkdir -m 700 "$host_work"

    # --------------------------------------------------
    # 9. CREATE SUBJECT ALTERNATIVE NAMES
    # --------------------------------------------------

    sans=(--san "$name")

    if [[ -n "$ip" ]]; then
        sans+=(--san "$ip")
    fi

    echo "Identity: $name"

    if [[ -n "$ip" ]]; then
        echo "IP SAN: $ip"
    fi

    # --------------------------------------------------
    # 10. GENERATE DEVICE CERTIFICATE AND PRIVATE KEY
    # --------------------------------------------------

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

    # --------------------------------------------------
    # 11. VERIFY CERTIFICATE CHAIN
    # --------------------------------------------------

    echo "Verifying certificate chain..."

    step certificate verify "$host_work/$name.pem" \
        --roots ca.pem >/dev/null ||
        die "Certificate chain verification failed for $name."

    # --------------------------------------------------
    # 12. VERIFY CERTIFICATE HOSTNAME SAN
    # --------------------------------------------------

    openssl x509 \
        -in "$host_work/$name.pem" \
        -noout -checkhost "$name" >/dev/null ||
        die "Certificate DNS identity mismatch for $name."

    san_output="$(
        openssl x509 \
            -in "$host_work/$name.pem" \
            -noout -ext subjectAltName
    )"

    grep -Fq "DNS:$name" <<< "$san_output" ||
        die "DNS SAN is missing for $name."

    if [[ -n "$ip" ]]; then

        openssl x509 \
            -in "$host_work/$name.pem" \
            -noout -checkip "$ip" >/dev/null ||
            die "Certificate IP SAN mismatch for $ip."

    fi

    # --------------------------------------------------
    # 13. VERIFY EXTENDED KEY USAGE
    # --------------------------------------------------

    eku_output="$(
        openssl x509 \
            -in "$host_work/$name.pem" \
            -noout -ext extendedKeyUsage
    )"

    grep -Eqi 'TLS Web Server Authentication|1\.3\.6\.1\.5\.5\.7\.3\.1' \
        <<< "$eku_output" ||
        die "Server Authentication EKU is missing."

    grep -Eqi 'TLS Web Client Authentication|1\.3\.6\.1\.5\.5\.7\.3\.2' \
        <<< "$eku_output" ||
        die "Client Authentication EKU is missing."

    grep -Eqi 'IPSec IKE intermediate|1\.3\.6\.1\.5\.5\.8\.2\.2' \
        <<< "$eku_output" ||
        die "IPsec IKE Intermediate EKU is missing."

    # --------------------------------------------------
    # 14. VERIFY PRIVATE KEY MATCHES CERTIFICATE
    # --------------------------------------------------

    cert_pub="$(
        openssl x509 \
            -in "$host_work/$name.pem" \
            -pubkey -noout |
        openssl pkey -pubin -outform DER |
        openssl dgst -sha256
    )"

    key_pub="$(
        openssl pkey \
            -in "$host_work/$name.key" \
            -pubout -outform DER |
        openssl dgst -sha256
    )"

    [[ "$cert_pub" == "$key_pub" ]] ||
        die "Private key does not match certificate for $name."

    echo "Certificate and private key verified."

    # --------------------------------------------------
    # 15. GENERATE PASSWORD-PROTECTED WINDOWS PFX
    # --------------------------------------------------

    echo
    echo "Generating Windows-compatible PFX for $name."

    pfx_password_file="$host_work/pfx-password"

    read -r -s -p "PFX export password for $name: " pfx_password ||
        die "Could not read PFX password."

    echo

    read -r -s -p "Repeat PFX password: " pfx_password2 ||
        die "Could not read PFX confirmation."

    echo

    [[ ${#pfx_password} -ge 12 ]] ||
        die "PFX password must contain at least 12 characters."

    [[ "$pfx_password" == "$pfx_password2" ]] ||
        die "PFX passwords do not match."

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

    # Verify PFX can be opened using its password.
    openssl pkcs12 \
        -in "$host_work/$name.pfx" \
        -info -noout \
        -passin "file:$pfx_password_file" \
        >/dev/null 2>&1 ||
        die "PFX verification failed for $name."

    # Compare the certificate inside PFX with the original.
    pfx_fingerprint="$(
        openssl pkcs12 \
            -in "$host_work/$name.pfx" \
            -clcerts -nokeys \
            -passin "file:$pfx_password_file" |
        openssl x509 -noout -fingerprint -sha256
    )"

    pem_fingerprint="$(
        openssl x509 \
            -in "$host_work/$name.pem" \
            -noout -fingerprint -sha256
    )"

    [[ "$pfx_fingerprint" == "$pem_fingerprint" ]] ||
        die "PFX certificate does not match original certificate."

    # Password file is no longer required.
    rm -f "$pfx_password_file"

    # --------------------------------------------------
    # 16. CREATE ORIGINAL LINUX BUNDLE
    # --------------------------------------------------

    linux_bundle="$host_work/linux"

    mkdir -m 700 "$linux_bundle"

    cp ca.pem "$linux_bundle/ca.pem"

    cp "$host_work/$name.pem" \
        "$linux_bundle/host.pem"

    cp "$host_work/$name.key" \
        "$linux_bundle/host.key"

    printf '%s\n' "$name" > "$linux_bundle/NAME"

    tar -C "$linux_bundle" \
        -czf "$DIR/bundle-$name.tar.gz" \
        ca.pem \
        host.pem \
        host.key \
        NAME

    # --------------------------------------------------
    # 17. EXPORT FINAL DEVICE FILES
    # --------------------------------------------------

    install -m 644 \
        "$host_work/$name.pem" \
        "$DIR/$name.pem"

    install -m 600 \
        "$host_work/$name.key" \
        "$DIR/$name.key"

    install -m 600 \
        "$host_work/$name.pfx" \
        "$DIR/$name.pfx"

    chmod 600 "$DIR/bundle-$name.tar.gz"

    echo
    echo "------------------------------------------"
    echo "SUCCESS: $name"
    echo "------------------------------------------"
    echo "Linux certificate : $DIR/$name.pem"
    echo "Linux private key : $DIR/$name.key"
    echo "Linux bundle      : $DIR/bundle-$name.tar.gz"
    echo "Windows PFX       : $DIR/$name.pfx"
    echo "Shared CA         : $DIR/network-ca.cer"

    issued=$((issued + 1))

done

# --------------------------------------------------
# 18. FINAL SUMMARY
# --------------------------------------------------

[[ "$issued" -gt 0 ]] ||
    die "No certificates were generated."

echo
echo "=========================================="
echo "     CERTIFICATE GENERATION COMPLETED"
echo "=========================================="

echo "Devices generated: $issued"
echo "CA directory: $DIR"

echo
echo "LINUX INSTALLATION:"
echo "  sudo ./ca-certNet.sh bundle-HOSTNAME.tar.gz"

echo
echo "WINDOWS INSTALLATION:"
echo "  Import HOSTNAME.pfx into Local Computer / Personal."
echo "  Import network-ca.cer into Local Computer / Trusted Root."

echo
echo "IMPORTANT SECURITY NOTES:"
echo "  Keep ca.key exclusively on the CA machine."
echo "  Each device must receive only its own private credentials."
echo "  Protect every PFX and Linux bundle."
echo "  Communicate PFX passwords separately."
echo "  Do not distribute the CA private key."

echo
echo "All generated certificates passed the configured checks."
