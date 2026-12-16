Auto-IPsec: Cross-Platform Host-to-Host Subnet Encryption (Smallstep CA + IKEv2/ESP)
> **Status: Prototype / Proof-of-Concept** — Automated, Active Directory–free, certificate-authenticated **IKEv2 + ESP Transport Mode** encryption across mixed **Windows** and **Linux** subnets.
---
Overview
Auto-IPsec transitions an unencrypted internal LAN subnet (e.g., `10.24.10.0/24`) into a strictly encrypted, mutually authenticated network using native OS IPsec stacks—Windows Filtering Platform (WFP / IKEEXT) on Windows and strongSwan (`swanctl`) + `nftables` on Linux—backed by a self-hosted Smallstep `step-ca` PKI server.
Instead of relying on Active Directory, pre-shared keys (PSKs), or third-party overlay VPN adapters, every host generates its own local private key (non-exportable CNG on Windows), enrolls via a single-use 5-minute token, and transparently wraps all peer-to-peer subnet traffic (HTTP, RDP, SMB, SSH, ICMP, etc.) in AES-256 / SHA-256 ESP while preserving internet access, DNS, DHCP, and gateway connectivity.
Architecture
```text
                        ┌───────────────────────────────────────┐
                        │     Ubuntu CA Server (step-ca :9000)  │
                        │         ca-lin-win-crt.sh             │
                        │  • 2-Tier PKI (Root + Intermediate)   │
                        │  • Mints 5m Single-Use JWK Tokens     │
                        │  • Zero Endpoint Private Keys Stored  │
                        └──────────┬────────────────┬───────────┘
                     HTTPS CSR/OTT │                │ HTTPS CSR/OTT
                    (Auto-Exempted)│                │ (Auto-Exempted)
                                   ▼                ▼
            ┌────────────────────────────┐    ┌────────────────────────────┐
            │    Windows 11 Endpoint     │    │     Linux Endpoint         │
            │  WindowsIpsec.ps1 (+fix)   │◄──►│   cert-network-linux.sh    │
            │ • Non-exportable CNG Key   │ESP │ • Local RSA-3072 Key       │
            │ • WFP IKEv2 Transport Mode │    │ • strongSwan Trap Policies │
            │ • Boot & Wi-Fi Refresh Task│    │ • Default-Drop nftables    │
            └────────────────────────────┘    └────────────────────────────┘
                         All internal subnet traffic encrypted
                  (Unauthenticated peers dropped | Internet unaffected)
```
---
Repository Structure
File	Target Host	Role
`ca-lin-win-crt.sh`	Dedicated Linux CA Server (e.g., Ubuntu)	Installs & bootstraps `step-ca`, creates IPsec X.509 templates, mints 5-minute One-Time Tokens (OTTs), checks CA health, and provides `--legacy` offline bundle fallback.
`WindowsIpsec.ps1`	Windows 10 / 11 / Server	Generates local non-exportable CNG RSA-3072/ECDSA keys, enrolls via `step-ca` (with built-in C# TLS-pinned fallback), applies persistent WFP IKEv2/ESP rules, exempts infra, and installs boot/renewal tasks.
`fix.ps1`	Windows 10 / 11 / Server	Patches `WindowsIpsec.ps1` so `step.exe` stderr output does not halt PowerShell and ensures `certreq.exe -accept -machine` binds cleanly to the LocalMachine store.
`cert-network-linux.sh`	Linux (Debian/Kali/Ubuntu/RHEL/Arch)	Installs strongSwan + `step` CLI, generates local keys, verifies 2-tier chains & EKUs, writes `swanctl` trap policies + shunts, deploys strict ESP-only `nftables`/`iptables` rules, and optionally enables daily mTLS renewal.
---
Cryptographic Specifications
Key Exchange: IKEv2 with Mutual X.509 Certificate Authentication (2-tier Root → Intermediate → Leaf)
Phase 1 (Main Mode): `AES-256` / `SHA-256` / `DH Group 14 (modp2048)` & `DH Group 19 (ecp256)`
Phase 2 (Quick Mode): `ESP` Transport Mode, `AES-256` / `SHA-256`, Perfect Forward Secrecy (`PFS = SameAsMainMode`)
Endpoint Identity Keys: RSA-3072 (default) or ECDSA P-256 — generated locally; never transmitted over the network
Required X.509 EKUs: `serverAuth` (`1.3.6.1.5.5.7.3.1`), `clientAuth` (`1.3.6.1.5.5.7.3.2`), and `IPsec IKE Intermediate` (`1.3.6.1.5.5.8.2.2`)
Enrollment Token (OTT): Single-use JWK, strictly 5-minute TTL
Leaf Certificate Lifetime: 90 days (`2160h`) default; 365 days (`8760h`) max
---
Prerequisites
Before deploying, verify all of the following across every host (CA, Windows, Linux):
Synchronized Date & Time (Mandatory): Every machine must agree on UTC time within seconds (see Edge Case #1).
Same Subnet / Layer-2 Connectivity: All participating hosts must reside in or route directly across the same target subnet CIDR (e.g., `10.24.10.0/24`). If using VMs (VirtualBox/VMware), set network adapters to Bridged Adapter, not NAT.
Privileges: Root (`sudo`) on Linux/CA server; Elevated Administrator PowerShell on Windows.
Firewall / Ports Allowed Between Peers:
`TCP 9000` (or custom CA port) to the CA server for enrollment & mTLS renewal
`UDP 500` (IKEv2), `UDP 4500` (NAT-T), and `IP Protocol 50` (ESP) between subnet peers
Internet Access (Initial Install Only): Required on first run to download `strongSwan` packages and SHA-256-verified Smallstep binaries (`step` / `step-ca`).
---
Installation & Step-by-Step Deployment
0. Clone the Repository
On your CA server and Linux endpoints:
```bash
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>
chmod +x ca-lin-win-crt.sh cert-network-linux.sh
```
On Windows endpoints, clone or copy `WindowsIpsec.ps1` and `fix.ps1` into a local folder (e.g., `C:\Ca-Ipsec\`).
---
Step 1: Sync Clocks on All Hosts
Run this first on the Ubuntu CA server and every Linux endpoint:
```bash
sudo timedatectl set-ntp true
sudo timedatectl set-timezone Asia/Kolkata   # Set your local timezone
date
```
On Windows (Admin PowerShell):
```powershell
w32tm /resync
Get-Date
```
---
Step 2: Bootstrap the Certificate Authority (`ca-lin-win-crt.sh`)
Run on your dedicated Ubuntu/Linux CA server (e.g., `10.24.10.188`):
```bash
sudo ./ca-lin-win-crt.sh --init-step-ca
```
> If re-initializing an existing CA, append `--force` (the previous `/etc/step-ca` directory is automatically backed up).
Verify the CA is healthy and active:
```bash
sudo ./ca-lin-win-crt.sh --status
```
---
Step 3: Mint Single-Use Enrollment Tokens (On CA Server)
Mint a dedicated 5-minute token for each host (use lowercase hostnames):
```bash
# Example for a Windows host
sudo ./ca-lin-win-crt.sh --issue-token windows11

# Example for a Linux host
sudo ./ca-lin-win-crt.sh --issue-token kali1
```
The script outputs the Root CA SHA-256 Fingerprint, the JWT Token, and copy-paste enrollment commands for both Windows and Linux.
> **Important:** You have **5 minutes** to complete enrollment before the token expires.
---
Step 4: Enroll Windows Hosts (`WindowsIpsec.ps1`)
Open PowerShell as Administrator and navigate to the script directory.
Apply the patch script (only needed once if `step.exe` is installed on Windows):
```powershell
   powershell -ExecutionPolicy Bypass -File .\fix.ps1
   ```
Run the enrollment command using the URL, fingerprint, hostname, and OTT minted in Step 3:
```powershell
   powershell -ExecutionPolicy Bypass -File .\WindowsIpsec.ps1 `
     -CaUrl 'https://<CA_IP>:9000' `
     -RootFingerprint '<ROOT_SHA256_FINGERPRINT>' `
     -HostName 'windows11' `
     -Token '<ONE_TIME_TOKEN>' `
     -EnableAutoRenew
   ```
Follow the interactive prompts:
Confirm the auto-detected primary LAN/Wi-Fi IPv4 address (ignore VMware/Hyper-V virtual adapters).
Confirm the internal subnet CIDR (e.g., `10.24.10.0/24`).
Verify that the Gateway and `step-ca` IP are auto-exempted; optionally enter additional non-IPsec device IPs (printers, routers).
---
Step 5: Enroll Linux Hosts (`cert-network-linux.sh`)
Run as `root` on each Linux endpoint using the token minted for that host:
```bash
sudo ./cert-network-linux.sh --enroll \
  --ca-url 'https://<CA_IP>:9000' \
  --fingerprint '<ROOT_SHA256_FINGERPRINT>' \
  --name 'kali1' \
  --token '<ONE_TIME_TOKEN>' \
  --enable-auto-renew
```
Follow the interactive prompts:
Confirm the host's primary IPv4 address and protected subnet CIDR (must match Windows, e.g., `10.24.10.0/24`).
Confirm the Gateway IP (auto-detected).
Review the ESP-ignore list (see Edge Case #4 if running over SSH).
Optionally pin specific peer certificate identities (`hostname=IP`).
---
Verification & Proof of Encryption
Once both hosts are enrolled:
1. Trigger Negotiation & Check Active Security Associations (SAs)
On Linux:
```bash
  ping -c 6 <WINDOWS_IP>
  sudo swanctl --list-certs
  sudo swanctl --list-pols
  sudo swanctl --list-sas
  sudo nft list table ip cert_net_ipsec
  ```
On Windows (Admin PowerShell):
```powershell
  ping <LINUX_IP>
  Get-NetIPsecMainModeSA
  Get-NetIPsecQuickModeSA
  ```
2. Inspect Live Traffic in Wireshark
Start a capture on the LAN/Wi-Fi interface (`wlan0` on Linux, `Wi-Fi` on Windows) filtered by `ip.addr == <PEER_IP>`.
Browse a plaintext HTTP service between peers (e.g., `python3 -m http.server 80` on Linux, accessed from Windows browser).
Expected Result: The webpage loads normally, while Wireshark captures 100% opaque `ESP` packets (`SPI=0x...`, IP Protocol 50 or UDP Port 4500)—zero readable HTTP headers, HTML, or ICMP payloads.
3. Port Scan Verification (Nmap)
Run `nmap <PEER_IP>` from either host or an unauthenticated device on the subnet.
Expected Result: Previously open ports (`22, 80, 135, 139, 445, 3389`) report as filtered (no-response) (except explicitly bypassed infrastructure ports like DNS `53` if queried).
---
Maintenance: Certificate Renewal & Rollback
Manual / Automated mTLS Renewal
Certificates renew automatically via daily scheduled tasks/timers when `<= 33.3%` lifetime remains (if `--enable-auto-renew` / `-EnableAutoRenew` was used). To force renewal manually:
```powershell
# Windows (Admin PowerShell)
powershell -ExecutionPolicy Bypass -File .\WindowsIpsec.ps1 -Renew -ForceRenew
```
```bash
# Linux
sudo /etc/swanctl/cert-network-renew.sh --force
```
Clean Rollback (Restore Unencrypted Networking)
To disable IPsec and restore standard networking (normal firewall rules and certificates are preserved):
```powershell
# Windows: Remove only this tool's rules & tasks
powershell -ExecutionPolicy Bypass -File .\WindowsIpsec.ps1 --purge

# Windows: Remove ALL Windows IPsec policies
powershell -ExecutionPolicy Bypass -File .\WindowsIpsec.ps1 --purge-all
```
```bash
# Linux: Remove only this tool's strongSwan config, nftables firewall, and timers
sudo ./cert-network-linux.sh --purge

# Linux: Purge all strongSwan configs in /etc/swanctl/conf.d/ (backs them up first)
sudo ./cert-network-linux.sh --purge-all
```
> **Note:** Run `--purge` on **both** peers; if only one peer is purged, the remaining IPsec-enforced host will drop its plaintext packets.
---
Edge Cases & Troubleshooting Guide
Because network-layer IPsec sits beneath all applications, subtle environmental mismatches can cause silent drops or enrollment failures. Review every edge case below before deploying:
1. System Date, Time & Timezone Mismatch (Clock Skew)
Symptom: Enrollment fails immediately with `x509: certificate has expired or is not yet valid`, or IKEv2 peer authentication fails silently.
Cause: Common when running the CA or Linux peers in VirtualBox/VMware snapshots whose VM clock lags behind the Windows host.
Fix: Enable NTP (`sudo timedatectl set-ntp true` on Linux, `w32tm /resync` on Windows) and verify `date -u` matches across all nodes before running `--init-step-ca` or `--issue-token`.
2. Expired or Reused One-Time Token (OTT)
Symptom: `step ca sign failed (exit 1)` during enrollment.
Cause: Tokens have a hard 5-minute TTL and are strictly single-use. Even a failed attempt may consume or outlast the token.
Fix: Mint a fresh token on the CA server (`sudo ./ca-lin-win-crt.sh --issue-token <hostname>`) and re-run enrollment immediately.
3. Same Subnet / Same Network Requirement & VM Adapter Mode
Symptom: Peers cannot reach each other or IKEv2 never completes.
Cause: Hosts have mismatched target CIDRs (e.g., `/24` on one host and `/16` on another), or a VM is configured in VirtualBox NAT mode instead of Bridged Adapter.
Fix: Ensure all hosts are on the same routable subnet (Bridged Adapter for VMs) and enter the exact same CIDR (e.g., `10.24.10.0/24`) on every host.
4. Asymmetric / One-Sided Exemptions and SSH Lockout
Symptom: Traffic works one-way or hangs completely; SSH session freezes immediately after applying Linux IPsec.
Cause:
If Host A has IPsec enabled and Host B does not yet, Host A drops all plaintext traffic to/from Host B by design.
If Host A exempts Host B (`IGNORE_LIST` / `-ExtraExemptIPs`) while Host B still enforces IPsec toward Host A, Host A sends plaintext while Host B demands ESP—packets are dropped.
Fix:
Always enroll all communicating peers (or mirror exemptions on both sides).
When configuring Linux over SSH from another host inside the protected subnet, keep a local VM console/keyboard open, or accept the auto-detected `SSH_CONNECTION` exemption temporarily and remove it once both hosts are enrolled.
5. Multi-Homed Hosts & Virtual Network Adapters
Symptom: IPsec rules bind to `192.168.56.1`, `192.168.230.1`, `172.x.x.x`, or ZeroTier instead of the real LAN/Wi-Fi interface.
Cause: Hyper-V (`vEthernet`), VMware (`VMnet10`), VirtualBox, Docker, or VPN interfaces exist alongside Wi-Fi/Ethernet.
Fix: Carefully verify the prompted IPv4 address during script execution and select your physical LAN/Wi-Fi IP inside the target subnet.
6. Key Algorithm Mismatch (RSA vs. ECDSA)
Symptom: Certificates enroll cleanly, but Windows ↔ Linux IKEv2 Phase 1 fails to establish.
Cause: One host enrolled with default `RSA` (`3072-bit`) and another with `EC` (`P-256`). Windows WFP Phase 1 Auth explicitly enforces the signing algorithm (`RSA` vs. `ECDSA256`).
Fix: Use the default RSA-3072 across the entire fleet, or pass `-KeyType EC` (Windows) and `--kty EC` (Linux) consistently on every host.
7. Missing Intermediate CA (2-Tier PKI Chain Failure)
Symptom: Certificate chain validation fails or IKEv2 rejects a valid peer certificate.
Cause: `step-ca` uses a 2-tier hierarchy (Root CA → Intermediate CA → Leaf). If only the Root CA is imported, peers cannot chain to the leaf.
Fix: Ensure both Root and Intermediate CAs exist in:
Windows: `Cert:\LocalMachine\Root` (Root) AND `Cert:\LocalMachine\CA` (Intermediate)
Linux: `/etc/swanctl/x509ca/network-ca.pem` AND `/etc/swanctl/x509ca/network-ia.pem`
8. Windows Defender Firewall Disabled or Third-Party Firewall Interference
Symptom: Rules apply, but traffic remains unencrypted or breaks after reboot.
Cause: Windows IPsec relies on WFP (`BFE`, `MpsSvc`, `PolicyAgent`, `IKEEXT`). Disabling Windows Defender Firewall disables IPsec enforcement.
Fix: Keep Windows Defender Firewall Enabled on Domain, Private, and Public profiles (the script prompts to enable any disabled profiles).
9. Windows Fast Startup Breaking IPsec After Shutdown
Symptom: IPsec works before shutdown, then fails after power-on until manually restarted.
Cause: Windows Fast Startup hibernates the kernel session, leaving stale WFP interface bindings.
Fix: `WindowsIpsec.ps1` automatically sets `HiberbootEnabled = 0` and installs the `IPsec-IKEv2-BootStart` Scheduled Task (triggered at boot and on Wi-Fi reconnect EventID `10000`). Do not re-enable Fast Startup.
10. PowerShell `step.exe` Error Handling & `certreq` Store Binding
Symptom: `WindowsIpsec.ps1` aborts during `step ca bootstrap` / `step ca sign` or fails to bind the signed leaf certificate to the LocalMachine store.
Cause: PowerShell with `$ErrorActionPreference = "Stop"` treats `step.exe` stderr informational messages as fatal errors, and `certreq -accept` without `-machine` can target the wrong store.
Fix: Run `.\fix.ps1` once before running `WindowsIpsec.ps1` (or ensure the patched lines are present).
11. DHCP IP Address Changes (Linux Static Lease Requirement)
Symptom: Linux host loses IPsec connectivity after a reboot or DHCP lease renewal gives it a new IP.
Cause: `/etc/swanctl/conf.d/cert-network.conf` binds `local_addrs` and `local_ts` to the specific IPv4 address detected at setup time.
Fix: Assign DHCP reservations or static IPs to Linux hosts in the protected subnet, or re-run `cert-network-linux.sh` if the host IP changes.
12. Initial Packet Drops During On-Demand Negotiation (`start_action = trap`)
Symptom: The first 1–5 ICMP pings or initial TCP connection attempt times out before succeeding.
Cause: Linux uses on-demand kernel trap policies (`start_action = trap`), meaning the first packet triggers IKEv2 SA negotiation asynchronously.
Fix: Normal behavior—subsequent packets flow immediately once the ESP SA establishes (usually < 1–3 seconds).
13. Hostname / DNS SAN Formatting Rules
Symptom: Enrollment rejected with SAN mismatch or invalid hostname error.
Cause: Hostnames are case-sensitive in SAN checks and must match `^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`.
Fix: Always pass identical lowercase names to `--issue-token`, `--name` (Linux), and `-HostName` (Windows).
14. Legacy Offline CRL / Revocation Behavior
Symptom: Revoking a compromised certificate on `step-ca` does not immediately block an already-issued peer cert before expiration.
Cause: To prevent plaintext revocation deadlocks inside an ESP-only subnet, `ipsec.tpl` omits CRL/OCSP URIs and Windows sets `CertValidationLevel = None`.
Fix: For compromised endpoints in this prototype, use shorter certificate lifetimes (`--cert-duration 24h`) with auto-renewal enabled, or rotate the CA.
15. Network-Based SIEM / IDS / NDR Visibility Blindness
Symptom: Passive network sensors (Zeek, Suricata, Snort, SPAN-port SIEM collectors) stop seeing HTTP, SMB, RDP, or lateral movement alerts inside the subnet.
Cause: By design, all L3/L4 traffic is wrapped in opaque ESP ciphertext on the wire.
Fix: Treat this as an architectural trade-off—pair host-to-host IPsec with endpoint-based telemetry (Windows Sysmon, Wazuh, Auditd, or EDR agents) so security monitoring inspects activity before encryption and after decryption.
---
Advantages vs. Limitations
Advantages	Limitations (Prototype Boundaries)
Unseeable Wire Traffic: Zero readable internal payloads on Wireshark or passive taps.	SIEM / Sensor Blindness: Network IDS/NDR cannot inspect encrypted ESP flows.
No Active Directory Needed: Works across mixed Windows + Linux workgroups natively.	No Real-Time CRL/OCSP: Offline-safe design trades away instant central revocation.
Zero-Knowledge Key Hygiene: Private keys never leave endpoints (non-exportable CNG on Windows).	Clock & Exemption Sensitivity: Time drift or asymmetric exemptions silently drop traffic.
No Overlay Network Overhead: Keeps existing LAN IPs and transparently secures legacy apps.	Manual Token Distribution: OTTs are minted via CLI rather than a web UI or MDM.
---
Future Roadmap (Beyond Prototype)
Lightweight web/API control plane for automated host onboarding and inventory tracking.
Native integration guide for host-based SIEM agents (Wazuh / Sysmon / Auditd) to restore SOC visibility without breaking ESP encryption.
Short-lived certificate profiles (`24h` TTL) with mandatory mTLS auto-renewal to minimize revocation exposure.
Dynamic IP monitoring daemon on Linux to reload `swanctl` automatically upon DHCP lease changes.
Automated CI integration tests across Windows and Linux VMs.
---
License
This project is released as an educational/prototype security tool. Test in an isolated lab environment before deploying to production networks.
