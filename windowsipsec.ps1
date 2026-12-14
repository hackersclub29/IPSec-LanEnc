<#
.SYNOPSIS
    Enrolls host certificates from step-ca via local non-exportable CNG CSR (or imports legacy
    network-ca.cer + HOSTNAME.pfx), configures boot-persistent Windows-to-Windows / Windows-to-Linux
    host-to-host IKEv2 + ESP Transport Mode across an internal subnet, keeps internet/DNS/DHCP/
    Gateway/Proxy/step-ca working, and installs automatic boot/Wi-Fi refresh + optional mTLS renewal
    with built-in purge rollback.

.DESCRIPTION
    Run ONCE as Administrator on each Windows host.

    step-ca CSR Enrollment (Recommended - private key generated locally in Windows CNG, non-exportable):
      powershell -ExecutionPolicy Bypass -File .\ipsec.ps1 `
          -CaUrl 'https://10.24.10.240:9000' `
          -RootFingerprint '<ROOT_SHA256>' `
          -HostName 'win1' `
          -Token '<OTT_JWT>' `
          -EnableAutoRenew

    Manual Certificate Renewal (mTLS against step-ca using existing non-exportable CNG key):
      powershell -ExecutionPolicy Bypass -File .\ipsec.ps1 -Renew [-ForceRenew]

    Legacy Offline Setup (network-ca.cer + HOSTNAME.pfx or already-installed cert):
      powershell -ExecutionPolicy Bypass -File .\ipsec.ps1
      powershell -ExecutionPolicy Bypass -File .\ipsec.ps1 -ExtraExemptIPs @("10.24.10.50")

    Purge only this script's IPsec rules, helper firewall rules, boot/renewal tasks, and active SAs:
      powershell -ExecutionPolicy Bypass -File .\ipsec.ps1 -Purge
      powershell -ExecutionPolicy Bypass -File .\ipsec.ps1 --purge

    Purge ALL Windows IPsec policies back to default (keeps normal firewall rules & certs):
      powershell -ExecutionPolicy Bypass -File .\ipsec.ps1 -PurgeAll
      powershell -ExecutionPolicy Bypass -File .\ipsec.ps1 --purge-all
#>

[CmdletBinding(PositionalBinding = $false)]
param (
    [Parameter(Mandatory = $false)]
    [Alias("Flush", "Reset", "Rollback")]
    [switch]$Purge,

    [Parameter(Mandatory = $false)]
    [switch]$PurgeAll,

    [Parameter(Mandatory = $false)]
    [string]$CaUrl,

    [Parameter(Mandatory = $false)]
    [string]$RootFingerprint,

    [Parameter(Mandatory = $false)]
    [string]$Token,

    [Parameter(Mandatory = $false)]
    [string]$HostName,

    [Parameter(Mandatory = $false)]
    [ValidateSet("RSA", "EC")]
    [string]$KeyType = "RSA",

    [Parameter(Mandatory = $false)]
    [string]$IpSan,

    [Parameter(Mandatory = $false)]
    [switch]$EnableAutoRenew,

    [Parameter(Mandatory = $false)]
    [switch]$Renew,

    [Parameter(Mandatory = $false)]
    [switch]$ForceRenew,

    [Parameter(Mandatory = $false)]
    [string]$RootCertPath,

    [Parameter(Mandatory = $false)]
    [string]$MachinePfxPath,

    [Parameter(Mandatory = $false)]
    [string]$CertThumbprint,

    [Parameter(Mandatory = $false)]
    [string]$RemoteSubnet,

    [Parameter(Mandatory = $false)]
    [string]$TestRemoteIP,

    [Parameter(Mandatory = $false)]
    [string[]]$ExtraExemptIPs = @(),

    [Parameter(Mandatory = $false)]
    [string]$RulePrefix = "Internal-Subnet-IKEv2",

    [Parameter(Mandatory = $false)]
    [switch]$BindLocalIP,

    [Parameter(Mandatory = $false)]
    [string]$LogPath,

    [Parameter(Position = 0, ValueFromRemainingArguments = $true)]
    [string[]]$CliArgs = @()
)

$ErrorActionPreference = "Stop"

# Support both PowerShell-style (-Purge / -PurgeAll) and POSIX-style (--purge / --purge-all)
$isPurgeAll = $PurgeAll.IsPresent -or (@($CliArgs) | Where-Object { $_ -match '^(--?|/)purge-?all$' }).Count -gt 0
$isPurge    = $isPurgeAll -or $Purge.IsPresent -or (@($CliArgs) | Where-Object { $_ -match '^(--?|/)(purge|flush|reset|rollback)$' }).Count -gt 0

$BootTaskName     = "IPsec-IKEv2-BootStart"
$BootScriptPath   = "C:\ProgramData\IPsec-BootStart.ps1"
$BootLogPath      = "C:\ProgramData\IPsec-BootStart.log"
$RenewTaskName    = "IPsec-IKEv2-CertRenew"
$RenewScriptPath  = "C:\ProgramData\IPsec-CertRenew.ps1"
$RenewLogPath     = "C:\ProgramData\IPsec-CertRenew.log"
$StepCaConfigPath = "C:\ProgramData\IPsec-StepCaConfig.json"

$scriptDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { (Get-Location).Path }
if ([string]::IsNullOrWhiteSpace($LogPath)) {
    $logPrefix = if ($isPurge) { "IPsec_IKEv2_Purge" } elseif ($Renew) { "IPsec_IKEv2_Renew" } else { "IPsec_IKEv2" }
    $LogPath = Join-Path -Path $scriptDir -ChildPath "${logPrefix}_$(Get-Date -Format 'yyyyMMdd_HHmmss').log"
}

#region Helpers and Diagnostics

function Write-Log {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [Parameter(Mandatory = $false)]
        [ValidateSet("INFO", "WARN", "ERROR", "SUCCESS", "DIAG")]
        [string]$Level = "INFO"
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"
    $entry = "[$timestamp] [$Level] $Message"

    try {
        Add-Content -Path $LogPath -Value $entry -Encoding UTF8 -ErrorAction SilentlyContinue
    }
    catch {
        Write-Warning "Failed to write to log file '$LogPath': $_"
    }

    switch ($Level) {
        "INFO"    { Write-Host $entry -ForegroundColor Cyan }
        "WARN"    { Write-Host $entry -ForegroundColor Yellow }
        "ERROR"   { Write-Host $entry -ForegroundColor Red }
        "SUCCESS" { Write-Host $entry -ForegroundColor Green }
        "DIAG"    { Write-Host $entry -ForegroundColor Magenta }
    }
}

function Write-ExceptionDetails {
    param (
        [Parameter(Mandatory = $true)]
        [System.Management.Automation.ErrorRecord]$ErrorRecord,

        [Parameter(Mandatory = $true)]
        [string]$Context
    )

    Write-Log -Level "ERROR" -Message "Failure during: $Context"
    Write-Log -Level "ERROR" -Message "Exception Type: $($ErrorRecord.Exception.GetType().FullName)"
    Write-Log -Level "ERROR" -Message "Error Message : $($ErrorRecord.Exception.Message)"
    if ($ErrorRecord.InvocationInfo) {
        Write-Log -Level "ERROR" -Message "Location      : Line $($ErrorRecord.InvocationInfo.ScriptLineNumber), Command: $($ErrorRecord.InvocationInfo.Line.Trim())"
    }
    if ($ErrorRecord.Exception.InnerException) {
        Write-Log -Level "ERROR" -Message "Inner Error   : $($ErrorRecord.Exception.InnerException.Message)"
    }
}

function Write-Utf8NoBom {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Content
    )

    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Remove-SecureTempDirectory {
    param (
        [Parameter(Mandatory = $false)]
        [string]$Path
    )

    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) { return }

    try {
        $files = Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue
        foreach ($f in $files) {
            try {
                if ($f.Length -gt 0) {
                    $zeros = New-Object byte[] ([int][Math]::Min($f.Length, 65536))
                    $fs = [System.IO.File]::Open($f.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write)
                    try {
                        $remaining = $f.Length
                        while ($remaining -gt 0) {
                            $chunk = [int][Math]::Min($remaining, $zeros.Length)
                            $fs.Write($zeros, 0, $chunk)
                            $remaining -= $chunk
                        }
                        $fs.Flush()
                    }
                    finally {
                        $fs.Dispose()
                    }
                }
            }
            catch {}
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
        }
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
    }
    catch {}
}

function Ensure-StepCaTlsClientType {
    if ("StepCaTlsClient" -as [type]) { return }

    $csharp = @'
using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

public static class StepCaTlsClient
{
    private static string NormalizeHex(string value)
    {
        return value.Replace(":", "").Replace("-", "").Replace(" ", "").Trim().ToLowerInvariant();
    }

    private static string ComputeSha256Hex(byte[] data)
    {
        using (var sha = SHA256.Create())
        {
            byte[] hash = sha.ComputeHash(data);
            var sb = new StringBuilder(hash.Length * 2);
            foreach (byte b in hash) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }
    }

    public static X509Certificate2 LoadCertFromPem(string pem)
    {
        const string header = "-----BEGIN CERTIFICATE-----";
        const string footer = "-----END CERTIFICATE-----";
        int start = pem.IndexOf(header, StringComparison.Ordinal);
        int end = pem.IndexOf(footer, StringComparison.Ordinal);
        if (start < 0 || end < 0 || end <= start)
            throw new CryptographicException("Invalid PEM certificate block.");
        string b64 = pem.Substring(start + header.Length, end - (start + header.Length))
                        .Replace("\r", "").Replace("\n", "").Replace(" ", "").Trim();
        return new X509Certificate2(Convert.FromBase64String(b64));
    }

    private static bool VerifyAgainstPinnedRoot(X509Certificate serverCert, X509Chain incomingChain, X509Certificate2 pinnedRoot)
    {
        if (serverCert == null || pinnedRoot == null) return false;
        string expectedRootHash = ComputeSha256Hex(pinnedRoot.RawData);
        using (var serverCert2 = new X509Certificate2(serverCert))
        using (var chain = new X509Chain())
        {
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            chain.ChainPolicy.ExtraStore.Add(pinnedRoot);
            if (incomingChain != null)
            {
                foreach (X509ChainElement el in incomingChain.ChainElements)
                {
                    chain.ChainPolicy.ExtraStore.Add(el.Certificate);
                }
            }
            if (!chain.Build(serverCert2)) return false;
            if (chain.ChainElements.Count == 0) return false;
            var top = chain.ChainElements[chain.ChainElements.Count - 1].Certificate;
            string topHash = ComputeSha256Hex(top.RawData);
            return string.Equals(topHash, expectedRootHash, StringComparison.OrdinalIgnoreCase);
        }
    }

    public static string GetRootJson(string caUrl, string expectedFingerprint)
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        string fp = NormalizeHex(expectedFingerprint);
        string url = caUrl.TrimEnd('/') + "/root/" + fp;
        var req = (HttpWebRequest)WebRequest.Create(url);
        req.Method = "GET";
        req.Timeout = 20000;
        req.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true;
        try
        {
            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
            {
                return reader.ReadToEnd();
            }
        }
        catch (WebException ex)
        {
            string body = "";
            if (ex.Response != null)
            {
                using (var reader = new StreamReader(ex.Response.GetResponseStream(), Encoding.UTF8))
                {
                    body = reader.ReadToEnd();
                }
            }
            throw new InvalidOperationException("step-ca GET /root failed: " + ex.Message + " " + body, ex);
        }
    }

    public static void AssertCertMatchesFingerprint(string pem, string expectedFingerprint)
    {
        using (var cert = LoadCertFromPem(pem))
        {
            string actual = ComputeSha256Hex(cert.RawData);
            string expected = NormalizeHex(expectedFingerprint);
            if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
            {
                throw new CryptographicException("Root CA SHA-256 fingerprint mismatch! Expected " + expected + ", got " + actual);
            }
        }
    }

    public static string PostPinnedJson(string url, string rootPem, string jsonBody, X509Certificate2 clientCert)
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        using (var pinnedRoot = LoadCertFromPem(rootPem))
        {
            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST";
            req.ContentType = "application/json";
            req.Timeout = 30000;
            req.ServerCertificateValidationCallback = (sender, cert, chain, errors) =>
                VerifyAgainstPinnedRoot(cert, chain, pinnedRoot);

            if (clientCert != null)
            {
                req.ClientCertificates.Add(clientCert);
            }

            byte[] payload = Encoding.UTF8.GetBytes(jsonBody);
            req.ContentLength = payload.Length;
            using (var stream = req.GetRequestStream())
            {
                stream.Write(payload, 0, payload.Length);
            }

            try
            {
                using (var resp = (HttpWebResponse)req.GetResponse())
                using (var reader = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    return reader.ReadToEnd();
                }
            }
            catch (WebException ex)
            {
                string body = "";
                if (ex.Response != null)
                {
                    using (var reader = new StreamReader(ex.Response.GetResponseStream(), Encoding.UTF8))
                    {
                        body = reader.ReadToEnd();
                    }
                }
                throw new InvalidOperationException("step-ca POST " + url + " failed: " + ex.Message + " " + body, ex);
            }
        }
    }
}
'@
    Add-Type -TypeDefinition $csharp -Language CSharp -ReferencedAssemblies @("System.dll", "System.Core.dll")
}

function Find-StepCliExe {
    $cmd = Get-Command -Name "step.exe" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $candidates = @(
        (Join-Path -Path $scriptDir -ChildPath "step.exe"),
        "C:\Program Files\Smallstep\step.exe",
        "C:\ProgramData\chocolatey\bin\step.exe",
        (Join-Path -Path $env:LOCALAPPDATA -ChildPath "Programs\Smallstep\step.exe")
    )
    foreach ($p in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($p) -and (Test-Path -LiteralPath $p)) {
            return $p
        }
    }
    return $null
}

function Split-PemChain {
    param (
        [Parameter(Mandatory = $true)]
        [string]$PemText
    )

    $matches = [regex]::Matches($PemText, '-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----')
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($m in $matches) {
        $list.Add($m.Value.Trim())
    }
    return @($list)
}

function Resolve-CaUrlIPv4 {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Url
    )

    try {
        $uri = [System.Uri]$Url
        $caHost = $uri.Host
        if ([string]::IsNullOrWhiteSpace($caHost)) { return $null }

        $parsed = $null
        if ([System.Net.IPAddress]::TryParse($caHost, [ref]$parsed)) {
            if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                return $parsed.IPAddressToString
            }
            return $null
        }

        $dnsRec = Resolve-DnsName -Name $caHost -Type A -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress } |
            Select-Object -First 1
        if ($dnsRec) { return $dnsRec.IPAddress }
    }
    catch {}
    return $null
}

function Get-CertExportPolicyText {
    param (
        [Parameter(Mandatory = $true)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    try {
        if ($Certificate.PublicKey.Oid.Value -eq "1.2.840.113549.1.1.1") {
            $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
            if ($rsa -and ($rsa -is [System.Security.Cryptography.RSACng])) {
                return "$($rsa.Key.ExportPolicy)"
            }
        }
        elseif ($Certificate.PublicKey.Oid.Value -eq "1.2.840.10045.2.1") {
            $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
            if ($ecdsa -and ($ecdsa -is [System.Security.Cryptography.ECDsaCng])) {
                return "$($ecdsa.Key.ExportPolicy)"
            }
        }
    }
    catch {}
    return "Unknown"
}

function Invoke-StepCaCsrEnrollment {
    param (
        [Parameter(Mandatory = $true)]
        [string]$TargetCaUrl,

        [Parameter(Mandatory = $true)]
        [string]$TargetFingerprint,

        [Parameter(Mandatory = $true)]
        [string]$TargetToken,

        [Parameter(Mandatory = $true)]
        [string]$TargetHostName,

        [Parameter(Mandatory = $true)]
        [ValidateSet("RSA", "EC")]
        [string]$TargetKeyType,

        [Parameter(Mandatory = $false)]
        [string]$TargetIpSan
    )

    $cleanName = $TargetHostName.Trim().ToLowerInvariant()
    if ($cleanName -notmatch '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$' -or $cleanName -like '*..*') {
        throw "Invalid HostName '$cleanName'. Must be lowercase letters, digits, hyphens, or dots (matching step-ca token SAN)."
    }

    if (-not [string]::IsNullOrWhiteSpace($TargetIpSan)) {
        $ipObj = $null
        if (-not [System.Net.IPAddress]::TryParse($TargetIpSan.Trim(), [ref]$ipObj) -or
            $ipObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
            throw "Invalid IpSan '$TargetIpSan'. Expected an IPv4 address."
        }
        $TargetIpSan = $ipObj.IPAddressToString
    }

    $cleanFp = ($TargetFingerprint -replace '[:\-\s]', '').Trim().ToLowerInvariant()
    if ($cleanFp -notmatch '^[a-f0-9]{64}$') {
        throw "Invalid RootFingerprint '$TargetFingerprint'. Expected a 64-character SHA-256 hex digest."
    }

    $tempDir = Join-Path -Path $env:TEMP -ChildPath ("ipsec-stepca-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    try {
        $infPath   = Join-Path -Path $tempDir -ChildPath "host.inf"
        $csrPath   = Join-Path -Path $tempDir -ChildPath "host.csr"
        $chainPath = Join-Path -Path $tempDir -ChildPath "chain.pem"
        $rootPath  = Join-Path -Path $tempDir -ChildPath "root_ca.crt"
        $iaPath    = Join-Path -Path $tempDir -ChildPath "ia.crt"
        $leafPath  = Join-Path -Path $tempDir -ChildPath "leaf.crt"

        if ($TargetKeyType -eq "RSA") {
            $keyAlgoLine   = "KeyAlgorithm = RSA"
            $keyLenLine    = "KeyLength = 3072"
            $keyUsageLine  = "KeyUsage = 0xa0"
            Write-Log -Level "INFO" -Message "Generating local non-exportable RSA-3072 CNG private key + CSR for '$cleanName'..."
        }
        else {
            $keyAlgoLine   = "KeyAlgorithm = ECDSA_P256"
            $keyLenLine    = "KeyLength = 256"
            $keyUsageLine  = "KeyUsage = 0x80"
            Write-Log -Level "INFO" -Message "Generating local non-exportable ECDSA P-256 CNG private key + CSR for '$cleanName' (ensure Linux peers use --kty EC)..."
        }

        $sanLines = @('_continue_ = "dns=' + $cleanName + '&"')
        if (-not [string]::IsNullOrWhiteSpace($TargetIpSan)) {
            $sanLines += ('_continue_ = "ipaddress=' + $TargetIpSan + '&"')
        }

        $infContent = @"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject = "CN=$cleanName"
$keyAlgoLine
$keyLenLine
Exportable = FALSE
MachineKeySet = TRUE
SMIME = FALSE
PrivateKeyArchive = FALSE
UserProtected = FALSE
UseExistingKeySet = FALSE
ProviderName = "Microsoft Software Key Storage Provider"
ProviderType = 0
RequestType = PKCS10
$keyUsageLine
HashAlgorithm = sha256

[Extensions]
2.5.29.17 = "{text}"
$($sanLines -join "`r`n")
"@
        # CRITICAL: certreq.exe rejects UTF-8 BOM - write UTF-8 without BOM
        Write-Utf8NoBom -Path $infPath -Content $infContent

        $certreqOut = & certreq.exe -new -q -f $infPath $csrPath 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $csrPath)) {
            throw "certreq -new failed (exit $LASTEXITCODE): $($certreqOut -join ' ')"
        }
        Write-Log -Level "SUCCESS" -Message "Local non-exportable CNG key created and CSR written (private key never leaves Windows CNG storage)."

        $rootPem = $null
        $leafPem = $null
        $iaPem   = $null

        $stepExe = Find-StepCliExe
        if ($stepExe) {
            Write-Log -Level "INFO" -Message "Found step.exe at '$stepExe'. Bootstrapping trust and signing CSR via step CLI..."
            $stepTmpPath = Join-Path -Path $tempDir -ChildPath "steppath"
            New-Item -ItemType Directory -Path $stepTmpPath -Force | Out-Null

            $prevStepPath = $env:STEPPATH
            $env:STEPPATH = $stepTmpPath
            try {
                $prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"; try { $bootOut = & $stepExe ca bootstrap --ca-url $TargetCaUrl --fingerprint $cleanFp --force 2>&1 } finally { $ErrorActionPreference = $prevEap }
                if ($LASTEXITCODE -ne 0) {
                    throw "step ca bootstrap failed (exit $LASTEXITCODE): $($bootOut -join ' ')"
                }

                $bootRoot = Join-Path -Path $stepTmpPath -ChildPath "certs\root_ca.crt"
                if (-not (Test-Path -LiteralPath $bootRoot)) {
                    throw "step ca bootstrap did not create root_ca.crt."
                }
                $rootPem = Get-Content -LiteralPath $bootRoot -Raw -Encoding UTF8

                $prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"; try { $signOut = & $stepExe ca sign --ca-url $TargetCaUrl --root $bootRoot --token $TargetToken $csrPath $chainPath 2>&1 } finally { $ErrorActionPreference = $prevEap }
                if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $chainPath)) {
                    throw "step ca sign failed (exit $LASTEXITCODE): $($signOut -join ' '). Verify OTT is unexpired (5m TTL), unused, and matches SAN '$cleanName'."
                }
                $chainPem = Get-Content -LiteralPath $chainPath -Raw -Encoding UTF8
                $certs = Split-PemChain -PemText $chainPem
                if ($certs.Count -lt 2) {
                    throw "Expected at least 2 certificates (leaf + intermediate) in step-ca chain, found $($certs.Count)."
                }
                $leafPem = $certs[0]
                $iaPem   = $certs[1]
            }
            finally {
                if ($null -eq $prevStepPath) {
                    Remove-Item Env:STEPPATH -ErrorAction SilentlyContinue
                }
                else {
                    $env:STEPPATH = $prevStepPath
                }
            }
        }
        else {
            Write-Log -Level "INFO" -Message "step.exe not installed; using built-in TLS-pinned PowerShell HTTPS client against $TargetCaUrl."
            Ensure-StepCaTlsClientType

            $rootJsonRaw = [StepCaTlsClient]::GetRootJson($TargetCaUrl, $cleanFp)
            $rootObj = $rootJsonRaw | ConvertFrom-Json
            if (-not $rootObj -or [string]::IsNullOrWhiteSpace($rootObj.ca)) {
                throw "step-ca /root/$cleanFp did not return a 'ca' PEM certificate."
            }
            [StepCaTlsClient]::AssertCertMatchesFingerprint($rootObj.ca, $cleanFp)
            $rootPem = $rootObj.ca.Trim()
            Write-Log -Level "SUCCESS" -Message "Fetched and SHA-256 fingerprint-verified Root CA from $TargetCaUrl."

            $csrPem = (Get-Content -LiteralPath $csrPath -Raw -Encoding UTF8).Trim()
            $signBody = (@{ csr = $csrPem; ott = $TargetToken } | ConvertTo-Json -Compress)
            $signUrl = $TargetCaUrl.TrimEnd('/') + "/1.0/sign"
            $signJsonRaw = [StepCaTlsClient]::PostPinnedJson($signUrl, $rootPem, $signBody, $null)
            $signObj = $signJsonRaw | ConvertFrom-Json

            if ($signObj.certChain -and @($signObj.certChain).Count -ge 2) {
                $leafPem = ([string]$signObj.certChain[0]).Trim()
                $iaPem   = ([string]$signObj.certChain[1]).Trim()
            }
            elseif (-not [string]::IsNullOrWhiteSpace($signObj.crt) -and -not [string]::IsNullOrWhiteSpace($signObj.ca)) {
                $leafPem = ([string]$signObj.crt).Trim()
                $iaPem   = ([string]$signObj.ca).Trim()
            }
            else {
                throw "step-ca /1.0/sign response did not include both leaf and intermediate certificates."
            }
        }

        Write-Utf8NoBom -Path $rootPath -Content ($rootPem + "`n")
        Write-Utf8NoBom -Path $iaPath   -Content ($iaPem + "`n")
        Write-Utf8NoBom -Path $leafPath -Content ($leafPem + "`n")

        # 1) Install Root CA into LocalMachine\Root
        $importedRoot = Import-Certificate -FilePath $rootPath -CertStoreLocation "Cert:\LocalMachine\Root"
        Write-Log -Level "SUCCESS" -Message "Imported Root CA into LocalMachine\Root: '$($importedRoot.Subject)' [$($importedRoot.Thumbprint)]"

        # 2) CRITICAL for 2-tier step-ca: Install Intermediate CA into LocalMachine\CA
        $importedIa = Import-Certificate -FilePath $iaPath -CertStoreLocation "Cert:\LocalMachine\CA"
        Write-Log -Level "SUCCESS" -Message "Imported Intermediate CA into LocalMachine\CA: '$($importedIa.Subject)' [$($importedIa.Thumbprint)]"

        # 3) Bind signed leaf certificate to pending non-exportable CNG private key in LocalMachine\My
        $acceptOut = & certreq.exe -accept -machine $leafPath 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "certreq -accept failed (exit $LASTEXITCODE): $($acceptOut -join ' ')"
        }

        $leafCertInfo = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($leafPath)
        $enrolledThumb = $leafCertInfo.Thumbprint
        $leafCertInfo.Dispose()

        $installedLeaf = Get-ChildItem -Path "Cert:\LocalMachine\My" | Where-Object { $_.Thumbprint -eq $enrolledThumb } | Select-Object -First 1
        if (-not $installedLeaf -or -not $installedLeaf.HasPrivateKey) {
            throw "Enrolled certificate [$enrolledThumb] was not bound to its CNG private key in Cert:\LocalMachine\My."
        }

        $exportPol = Get-CertExportPolicyText -Certificate $installedLeaf
        Write-Log -Level "SUCCESS" -Message "Enrolled and bound leaf certificate '$($installedLeaf.Subject)' [$enrolledThumb] (HasPrivateKey=True, ExportPolicy=$exportPol)."

        # Persist non-secret CA metadata for future mTLS renewal (-Renew / scheduled task)
        $meta = [ordered]@{
            CaUrl           = $TargetCaUrl
            RootFingerprint = $cleanFp
            HostName        = $cleanName
            KeyType         = $TargetKeyType
            RootThumbprint  = $importedRoot.Thumbprint
            RulePrefix      = $RulePrefix
        }
        Write-Utf8NoBom -Path $StepCaConfigPath -Content ($meta | ConvertTo-Json -Depth 4)

        return $enrolledThumb
    }
    finally {
        Remove-SecureTempDirectory -Path $tempDir
    }
}

function Invoke-StepCaMtlsRenewal {
    param (
        [Parameter(Mandatory = $false)]
        [switch]$ForceNow
    )

    Write-Log -Level "INFO" -Message "=== Starting Windows step-ca mTLS Certificate Renewal ==="
    if (-not (Test-Path -LiteralPath $StepCaConfigPath)) {
        throw "No step-ca enrollment metadata found at '$StepCaConfigPath'. Enroll this host first with -CaUrl, -RootFingerprint, and -Token."
    }

    $cfg = Get-Content -LiteralPath $StepCaConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $targetSubject = "CN=$($cfg.HostName)"
    $now = Get-Date

    $currentCert = Get-ChildItem -Path "Cert:\LocalMachine\My" |
        Where-Object { $_.HasPrivateKey -and $_.Subject -eq $targetSubject -and $_.NotAfter -gt $now } |
        Sort-Object -Property NotAfter -Descending |
        Select-Object -First 1

    if (-not $currentCert) {
        throw "No valid private-key certificate matching '$targetSubject' found in Cert:\LocalMachine\My."
    }

    $totalSpan = ($currentCert.NotAfter - $currentCert.NotBefore).TotalSeconds
    $remainingSpan = ($currentCert.NotAfter - $now).TotalSeconds
    $pctRemaining = if ($totalSpan -gt 0) { [Math]::Round(($remainingSpan / $totalSpan) * 100, 1) } else { 0 }

    Write-Log -Level "INFO" -Message "Current cert [$($currentCert.Thumbprint)] expires $($currentCert.NotAfter) ($pctRemaining% lifetime remaining)."
    if (-not $ForceNow -and $pctRemaining -gt 33.3) {
        Write-Log -Level "SUCCESS" -Message "Certificate does not need renewal yet (threshold: <= 33.3% remaining). Use -ForceRenew to renew immediately."
        return
    }

    $rootCert = Get-ChildItem -Path "Cert:\LocalMachine\Root" |
        Where-Object { $_.Thumbprint -eq $cfg.RootThumbprint } |
        Select-Object -First 1
    if (-not $rootCert) {
        throw "Root CA [$($cfg.RootThumbprint)] not found in Cert:\LocalMachine\Root."
    }

    $rootB64 = [Convert]::ToBase64String($rootCert.RawData, [System.Base64FormattingOptions]::InsertLineBreaks)
    $rootPem = "-----BEGIN CERTIFICATE-----`n$rootB64`n-----END CERTIFICATE-----"

    Ensure-StepCaTlsClientType
    $renewUrl = $cfg.CaUrl.TrimEnd('/') + "/1.0/renew"
    Write-Log -Level "INFO" -Message "Calling $renewUrl with mTLS using non-exportable CNG key..."
    $renewJsonRaw = [StepCaTlsClient]::PostPinnedJson($renewUrl, $rootPem, "{}", $currentCert)
    $renewObj = $renewJsonRaw | ConvertFrom-Json

    if ($renewObj.certChain -and @($renewObj.certChain).Count -ge 2) {
        $newLeafPem = ([string]$renewObj.certChain[0]).Trim()
        $newIaPem   = ([string]$renewObj.certChain[1]).Trim()
    }
    elseif (-not [string]::IsNullOrWhiteSpace($renewObj.crt) -and -not [string]::IsNullOrWhiteSpace($renewObj.ca)) {
        $newLeafPem = ([string]$renewObj.crt).Trim()
        $newIaPem   = ([string]$renewObj.ca).Trim()
    }
    else {
        throw "step-ca /1.0/renew response did not return both leaf and intermediate certificates."
    }

    $tempDir = Join-Path -Path $env:TEMP -ChildPath ("ipsec-renew-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    try {
        $newIaPath   = Join-Path -Path $tempDir -ChildPath "ia.crt"
        $newLeafPath = Join-Path -Path $tempDir -ChildPath "leaf.crt"
        Write-Utf8NoBom -Path $newIaPath   -Content ($newIaPem + "`n")
        Write-Utf8NoBom -Path $newLeafPath -Content ($newLeafPem + "`n")

        # Validate EKUs on renewed leaf before installing
        $probeCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($newLeafPath)
        $ekus = @($probeCert.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId })
        $newThumb = $probeCert.Thumbprint
        $newExpiry = $probeCert.NotAfter
        $probeCert.Dispose()

        if (-not (($ekus -contains "1.3.6.1.5.5.7.3.1") -and ($ekus -contains "1.3.6.1.5.5.7.3.2") -and ($ekus -contains "1.3.6.1.5.5.8.2.2"))) {
            throw "Renewed certificate [$newThumb] is missing required IPsec EKUs ($($ekus -join ', '))."
        }

        [void](Import-Certificate -FilePath $newIaPath -CertStoreLocation "Cert:\LocalMachine\CA")
        [void](Import-Certificate -FilePath $newLeafPath -CertStoreLocation "Cert:\LocalMachine\My")

        # Attach existing non-exportable CNG private key to renewed certificate (same public key)
        $repairOut = & certutil.exe -repairstore my $newThumb 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "certutil -repairstore failed for [$newThumb]: $($repairOut -join ' ')"
        }

        $boundCert = Get-ChildItem -Path "Cert:\LocalMachine\My" | Where-Object { $_.Thumbprint -eq $newThumb } | Select-Object -First 1
        if (-not $boundCert -or -not $boundCert.HasPrivateKey) {
            throw "Renewed certificate [$newThumb] failed to bind to existing CNG private key."
        }

        # Remove superseded leaf certificate so IKEEXT cleanly selects the renewed cert
        if ($currentCert.Thumbprint -ne $newThumb) {
            Remove-Item -Path "Cert:\LocalMachine\My\$($currentCert.Thumbprint)" -Force -ErrorAction SilentlyContinue
            Write-Log -Level "INFO" -Message "Removed superseded leaf certificate [$($currentCert.Thumbprint)]."
        }

        Restart-Service -Name "IKEEXT" -Force -ErrorAction Stop
        Write-Log -Level "SUCCESS" -Message "Renewed '$targetSubject' -> [$newThumb] (expires $newExpiry) and refreshed IKEEXT."
    }
    finally {
        Remove-SecureTempDirectory -Path $tempDir
    }
}

function Install-IPsecRenewTask {
    $scriptPathEscaped = $PSCommandPath
    if ([string]::IsNullOrWhiteSpace($scriptPathEscaped)) {
        $scriptPathEscaped = Join-Path -Path $scriptDir -ChildPath "ca-ipsec-purge1.ps1"
    }

    $renewWrapper = @"
`$logFile = "$RenewLogPath"
try {
    & "$scriptPathEscaped" -Renew -LogPath `$logFile
}
catch {
    Add-Content -Path `$logFile -Value "[`$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] ERROR: `$(`$_.Exception.Message)" -ErrorAction SilentlyContinue
}
"@
    Set-Content -Path $RenewScriptPath -Value $renewWrapper -Encoding UTF8 -Force

    $taskXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2026-01-01T03:30:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
      <RandomDelay>PT1H</RandomDelay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$RenewScriptPath"</Arguments>
    </Exec>
  </Actions>
</Task>
"@
    [void](Register-ScheduledTask -TaskName $RenewTaskName -Xml $taskXml -Force)
    Write-Log -Level "SUCCESS" -Message "Installed daily SYSTEM mTLS renewal task '$RenewTaskName' -> '$RenewScriptPath'."
}

function Get-PrimaryLocalIPv4 {
    $defaultRoute = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Sort-Object -Property RouteMetric, InterfaceMetric |
        Select-Object -First 1

    if ($defaultRoute) {
        $primaryIP = Get-NetIPAddress -InterfaceIndex $defaultRoute.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike "169.254.*" -and $_.IPAddress -ne "127.0.0.1" } |
            Select-Object -First 1

        if ($primaryIP) { return $primaryIP }
    }

    $upAdapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" }
    foreach ($adapter in $upAdapters) {
        $candidate = Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike "169.254.*" -and $_.IPAddress -ne "127.0.0.1" } |
            Select-Object -First 1

        if ($candidate) { return $candidate }
    }

    return $null
}

function Get-IPv4NetworkCIDR {
    param (
        [Parameter(Mandatory = $true)]
        [string]$IPAddress,

        [Parameter(Mandatory = $true)]
        [int]$PrefixLength
    )

    $ipBytes = ([System.Net.IPAddress]::Parse($IPAddress)).GetAddressBytes()
    $netBytes = New-Object byte[] 4
    for ($i = 0; $i -lt 4; $i++) {
        $bits = [Math]::Max(0, [Math]::Min(8, $PrefixLength - ($i * 8)))
        $maskByte = if ($bits -eq 0) { 0 } else { (0xFF -shl (8 - $bits)) -band 0xFF }
        $netBytes[$i] = $ipBytes[$i] -band $maskByte
    }
    $netIP = (New-Object System.Net.IPAddress (,$netBytes)).IPAddressToString
    return "$netIP/$PrefixLength"
}

function Test-IPv4InCIDR {
    param (
        [Parameter(Mandatory = $true)]
        [string]$IPAddress,

        [Parameter(Mandatory = $true)]
        [string]$Cidr
    )

    if ($Cidr -notmatch '^([^/]+)/(\d+)$') { return $false }
    $netPart = $Matches[1]
    $prefix = [int]$Matches[2]

    $ipObj = [System.Net.IPAddress]::Parse($IPAddress)
    $netObj = [System.Net.IPAddress]::Parse($netPart)
    if ($ipObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
        $netObj.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return $false
    }

    return (Get-IPv4NetworkCIDR -IPAddress $IPAddress -PrefixLength $prefix) -eq (Get-IPv4NetworkCIDR -IPAddress $netPart -PrefixLength $prefix)
}

function Get-InfrastructureExemptIPs {
    param (
        [Parameter(Mandatory = $true)]
        [string]$LocalIPAddress
    )

    $exemptList = New-Object System.Collections.Generic.List[string]

    $ipObj = Get-NetIPAddress -IPAddress $LocalIPAddress -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($ipObj) {
        $ifIndex = $ipObj.InterfaceIndex

        $netConfig = Get-NetIPConfiguration -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue
        if ($netConfig -and $netConfig.IPv4DefaultGateway) {
            foreach ($gw in $netConfig.IPv4DefaultGateway) {
                if (-not [string]::IsNullOrWhiteSpace($gw.NextHop)) {
                    $exemptList.Add($gw.NextHop)
                }
            }
        }

        $dnsObj = Get-DnsClientServerAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        if ($dnsObj -and $dnsObj.ServerAddresses) {
            foreach ($dns in $dnsObj.ServerAddresses) {
                if (-not [string]::IsNullOrWhiteSpace($dns)) {
                    $exemptList.Add($dns)
                }
            }
        }
    }

    try {
        $wmiAdapter = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -contains $LocalIPAddress } |
            Select-Object -First 1

        if ($wmiAdapter -and -not [string]::IsNullOrWhiteSpace($wmiAdapter.DHCPServer)) {
            $exemptList.Add($wmiAdapter.DHCPServer)
        }
    }
    catch {
        Write-Log -Level "WARN" -Message "Could not query DHCP server via CIM: $($_.Exception.Message)"
    }

    # Auto-exempt configured Windows HTTP/HTTPS proxy so browser access stays intact on proxied networks
    try {
        $inetSettings = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
        if ($inetSettings -and $inetSettings.ProxyEnable -eq 1 -and -not [string]::IsNullOrWhiteSpace($inetSettings.ProxyServer)) {
            foreach ($entry in ($inetSettings.ProxyServer -split ';')) {
                $hostPart = (($entry -replace '^[^=]+=', '') -replace '^\w+://', '' -split ':')[0].Trim()
                if (-not [string]::IsNullOrWhiteSpace($hostPart)) {
                    $parsedProxy = $null
                    if ([System.Net.IPAddress]::TryParse($hostPart, [ref]$parsedProxy)) {
                        $exemptList.Add($parsedProxy.IPAddressToString)
                    }
                    else {
                        $resolved = Resolve-DnsName -Name $hostPart -Type A -ErrorAction SilentlyContinue
                        foreach ($rec in $resolved) {
                            if ($rec.IPAddress) { $exemptList.Add($rec.IPAddress) }
                        }
                    }
                }
            }
        }
    }
    catch {
        Write-Log -Level "WARN" -Message "Could not query Windows proxy settings: $($_.Exception.Message)"
    }

    foreach ($extra in $ExtraExemptIPs) {
        if (-not [string]::IsNullOrWhiteSpace($extra)) {
            $exemptList.Add($extra.Trim())
        }
    }

    $uniqueValid = $exemptList |
        Where-Object { $_ -ne $LocalIPAddress -and $_ -ne "0.0.0.0" -and $_ -ne "127.0.0.1" } |
        Select-Object -Unique

    return @($uniqueValid)
}

function Test-ValidCIDR {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Cidr
    )

    if ($Cidr -notmatch '^([^/]+)/(\d+)$') { return $false }

    $ipPart = $Matches[1]
    $prefixPart = [int]$Matches[2]

    $parsedIP = $null
    if (-not [System.Net.IPAddress]::TryParse($ipPart, [ref]$parsedIP)) { return $false }

    if ($parsedIP.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return ($prefixPart -ge 0 -and $prefixPart -le 32)
    }
    elseif ($parsedIP.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        return ($prefixPart -ge 0 -and $prefixPart -le 128)
    }

    return $false
}

function Get-CertIPsecSigningAlgorithm {
    param (
        [Parameter(Mandatory = $true)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $keyOid = $Certificate.PublicKey.Oid.Value

    # RSA (default for fleet RSA-3072 certs)
    if ($keyOid -eq "1.2.840.113549.1.1.1") {
        return "RSA"
    }

    # ECDSA fallback
    if ($keyOid -eq "1.2.840.10045.2.1") {
        try {
            $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate)
            if ($ecdsa) {
                switch ($ecdsa.KeySize) {
                    256 { return "ECDSA256" }
                    384 { return "ECDSA384" }
                    default { throw "Unsupported ECDSA key size ($($ecdsa.KeySize)-bit)." }
                }
            }
        }
        catch {
            $paramText = $Certificate.PublicKey.EncodedParameters.Format($false)
            if ($paramText -match "1\.2\.840\.10045\.3\.1\.7|nistP256|P256|secp256r1") { return "ECDSA256" }
            if ($paramText -match "1\.3\.132\.0\.34|nistP384|P384|secp384r1") { return "ECDSA384" }
        }
    }

    throw "Unsupported certificate key type (OID: $keyOid). Windows IKEv2 requires RSA, ECDSA256, or ECDSA384."
}

function Get-WindowsIPsecAuthorityString {
    param (
        [Parameter(Mandatory = $true)]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$RootCertificate
    )

    $flags = [System.Security.Cryptography.X509Certificates.X500DistinguishedNameFlags]::UseCommas
    $dn = $RootCertificate.SubjectName.Decode($flags)
    if ([string]::IsNullOrWhiteSpace($dn)) { return $RootCertificate.Subject }
    return $dn
}

function Install-IPsecBootTask {
    param (
        [Parameter(Mandatory = $true)]
        [string]$Prefix,

        [Parameter(Mandatory = $true)]
        [string]$TargetSubnet
    )

    $bootScriptTemplate = @'
$logFile      = "__BOOT_LOG_PATH__"
$rulePrefix   = "__RULE_PREFIX__"
$targetSubnet = "__TARGET_SUBNET__"

function Write-BootLog($msg) {
    Add-Content -Path $logFile -Value "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $msg" -ErrorAction SilentlyContinue
}

function Test-HostInSubnet([string]$cidr) {
    if ($cidr -notmatch '^([^/]+)/(\d+)$') { return $true }
    $netPart = $Matches[1]
    $prefix  = [int]$Matches[2]
    try {
        $netBytes = ([System.Net.IPAddress]::Parse($netPart)).GetAddressBytes()
        $ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" }
        foreach ($ip in $ips) {
            $ipBytes = ([System.Net.IPAddress]::Parse($ip.IPAddress)).GetAddressBytes()
            $match = $true
            for ($i = 0; $i -lt 4; $i++) {
                $bits = [Math]::Max(0, [Math]::Min(8, $prefix - ($i * 8)))
                $mask = if ($bits -eq 0) { 0 } else { (0xFF -shl (8 - $bits)) -band 0xFF }
                if (($ipBytes[$i] -band $mask) -ne ($netBytes[$i] -band $mask)) {
                    $match = $false
                    break
                }
            }
            if ($match) { return $true }
        }
    }
    catch {}
    return $false
}

try {
    Import-Module NetSecurity -ErrorAction Stop

    # Exit immediately if policies were purged
    $transport = Get-NetIPsecRule -PolicyStore PersistentStore -DisplayName "$rulePrefix-TransportRule" -ErrorAction SilentlyContinue
    if (-not $transport) {
        Write-BootLog "SKIP: No $rulePrefix-TransportRule in PersistentStore (purged)."
        exit 0
    }

    # Exit if an ESP tunnel is already established
    $activeQM = @(Get-NetIPsecQuickModeSA -ErrorAction SilentlyContinue)
    if ($activeQM.Count -gt 0) {
        Write-BootLog "SKIP: $($activeQM.Count) Quick Mode SA(s) already active."
        exit 0
    }

    # Wait up to 20s for Wi-Fi / DHCP to bind an IPv4 address inside the target subnet
    $waited = 0
    while (-not (Test-HostInSubnet -cidr $targetSubnet) -and $waited -lt 20) {
        Start-Sleep -Seconds 2
        $waited += 2
    }

    foreach ($svcName in @("BFE", "MpsSvc", "PolicyAgent", "IKEEXT")) {
        $s = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($s -and $s.Status -ne "Running") { Start-Service -Name $svcName -ErrorAction Stop }
    }

    # Re-push persisted Main Mode + Transport rules into WFP so IKEEXT binds the live interface IP
    Disable-NetIPsecRule -PolicyStore PersistentStore -DisplayName "$rulePrefix-TransportRule" -ErrorAction SilentlyContinue
    Disable-NetIPsecMainModeRule -PolicyStore PersistentStore -DisplayName "$rulePrefix-MainModeRule" -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    Enable-NetIPsecMainModeRule -PolicyStore PersistentStore -DisplayName "$rulePrefix-MainModeRule" -ErrorAction Stop
    Enable-NetIPsecRule -PolicyStore PersistentStore -DisplayName "$rulePrefix-TransportRule" -ErrorAction Stop

    Remove-NetIPsecQuickModeSA -All -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetIPsecMainModeSA -All -Confirm:$false -ErrorAction SilentlyContinue
    Restart-Service -Name IKEEXT -Force -ErrorAction Stop

    Write-BootLog "OK: Re-pushed $rulePrefix rules into WFP and restarted IKEEXT (waited ${waited}s for $targetSubnet)."
}
catch {
    Write-BootLog "ERROR: $($_.Exception.Message)"
}
'@

    $renderedScript = $bootScriptTemplate.
        Replace("__BOOT_LOG_PATH__", $BootLogPath).
        Replace("__RULE_PREFIX__", $Prefix).
        Replace("__TARGET_SUBNET__", $TargetSubnet)

    Set-Content -Path $BootScriptPath -Value $renderedScript -Encoding UTF8 -Force

    $taskXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"&gt;&lt;Select Path="Microsoft-Windows-NetworkProfile/Operational"&gt;*[System[Provider[@Name='Microsoft-Windows-NetworkProfile'] and EventID=10000]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
      <Delay>PT5S</Delay>
    </EventTrigger>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT20S</Delay>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT1M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$BootScriptPath"</Arguments>
    </Exec>
  </Actions>
</Task>
"@

    [void](Register-ScheduledTask -TaskName $BootTaskName -Xml $taskXml -Force)
    Write-Log -Level "SUCCESS" -Message "Installed SYSTEM boot/Wi-Fi refresh task '$BootTaskName' -> '$BootScriptPath'."
}

function Remove-IPsecBootTask {
    foreach ($tName in @($BootTaskName, "IPsec-Refresh-IKEEXT-OnConnect", $RenewTaskName)) {
        $existingTask = Get-ScheduledTask -TaskName $tName -ErrorAction SilentlyContinue
        if ($existingTask) {
            Unregister-ScheduledTask -TaskName $tName -Confirm:$false -ErrorAction SilentlyContinue
            Write-Log -Level "INFO" -Message "Removed Scheduled Task '$tName'."
        }
    }

    foreach ($helperFile in @($BootScriptPath, $RenewScriptPath)) {
        if (Test-Path -Path $helperFile) {
            Remove-Item -Path $helperFile -Force -ErrorAction SilentlyContinue
            Write-Log -Level "INFO" -Message "Removed helper script '$helperFile'."
        }
    }
}

function Invoke-IPsecPurge {
    param (
        [Parameter(Mandatory = $false)]
        [switch]$AllPolicies
    )

    $modeLabel = if ($AllPolicies) { "FULL DEFAULT IPSEC PURGE (All IPsec Rules & Sets)" } else { "SCRIPT IPSEC PURGE" }
    Write-Log -Level "INFO" -Message "=== Starting $modeLabel (Resetting to Normal Unencrypted Networking) ==="
    Write-Log -Level "INFO" -Message "Log file: $LogPath"

    try {
        Import-Module NetSecurity -ErrorAction Stop

        $prefixesToPurge = @($RulePrefix, "Internal-Subnet-IKEv2", "Internal-Subnet-IPsec", "Internal-HostToHost-IPsec") | Select-Object -Unique

        # Remove boot refresh and certificate renewal tasks first so they cannot re-trigger during purge
        Remove-IPsecBootTask

        if ($AllPolicies) {
            Write-Log -Level "INFO" -Message "Removing ALL Windows IPsec Connection Security rules, Main Mode rules, crypto sets, and auth sets..."

            $rules = @(Get-NetIPsecRule -ErrorAction SilentlyContinue)
            if ($rules.Count -gt 0) {
                $rules | Remove-NetIPsecRule -Confirm:$false -ErrorAction Stop
                Write-Log -Level "INFO" -Message "Removed $($rules.Count) Connection Security / Exemption rule(s)."
            }

            $mmRules = @(Get-NetIPsecMainModeRule -ErrorAction SilentlyContinue)
            if ($mmRules.Count -gt 0) {
                $mmRules | Remove-NetIPsecMainModeRule -Confirm:$false -ErrorAction Stop
                Write-Log -Level "INFO" -Message "Removed $($mmRules.Count) Main Mode rule(s)."
            }

            $qmSets = @(Get-NetIPsecQuickModeCryptoSet -ErrorAction SilentlyContinue)
            if ($qmSets.Count -gt 0) {
                $qmSets | Remove-NetIPsecQuickModeCryptoSet -Confirm:$false -ErrorAction Stop
                Write-Log -Level "INFO" -Message "Removed $($qmSets.Count) Quick Mode crypto set(s)."
            }

            $mmSets = @(Get-NetIPsecMainModeCryptoSet -ErrorAction SilentlyContinue)
            if ($mmSets.Count -gt 0) {
                $mmSets | Remove-NetIPsecMainModeCryptoSet -Confirm:$false -ErrorAction Stop
                Write-Log -Level "INFO" -Message "Removed $($mmSets.Count) Main Mode crypto set(s)."
            }

            $p1Sets = @(Get-NetIPsecPhase1AuthSet -ErrorAction SilentlyContinue)
            if ($p1Sets.Count -gt 0) {
                $p1Sets | Remove-NetIPsecPhase1AuthSet -Confirm:$false -ErrorAction Stop
                Write-Log -Level "INFO" -Message "Removed $($p1Sets.Count) Phase 1 auth set(s)."
            }

            $p2Sets = @(Get-NetIPsecPhase2AuthSet -ErrorAction SilentlyContinue)
            if ($p2Sets.Count -gt 0) {
                $p2Sets | Remove-NetIPsecPhase2AuthSet -Confirm:$false -ErrorAction Stop
                Write-Log -Level "INFO" -Message "Removed $($p2Sets.Count) Phase 2 auth set(s)."
            }
        }
        else {
            Write-Log -Level "INFO" -Message "Removing IPsec policies and exemptions matching prefixes: $($prefixesToPurge -join ', ')..."

            foreach ($pfx in $prefixesToPurge) {
                $pattern = "$pfx*"

                $rules = @(Get-NetIPsecRule -DisplayName $pattern -ErrorAction SilentlyContinue)
                if ($rules.Count -gt 0) {
                    $rules | Remove-NetIPsecRule -Confirm:$false -ErrorAction Stop
                    Write-Log -Level "INFO" -Message "Removed $($rules.Count) Connection Security / Exemption rule(s) matching '$pattern'."
                }

                $mmRules = @(Get-NetIPsecMainModeRule -DisplayName $pattern -ErrorAction SilentlyContinue)
                if ($mmRules.Count -gt 0) {
                    $mmRules | Remove-NetIPsecMainModeRule -Confirm:$false -ErrorAction Stop
                    Write-Log -Level "INFO" -Message "Removed $($mmRules.Count) Main Mode rule(s) matching '$pattern'."
                }

                $qmSets = @(Get-NetIPsecQuickModeCryptoSet -DisplayName $pattern -ErrorAction SilentlyContinue)
                if ($qmSets.Count -gt 0) {
                    $qmSets | Remove-NetIPsecQuickModeCryptoSet -Confirm:$false -ErrorAction Stop
                    Write-Log -Level "INFO" -Message "Removed $($qmSets.Count) Quick Mode crypto set(s) matching '$pattern'."
                }

                $mmSets = @(Get-NetIPsecMainModeCryptoSet -DisplayName $pattern -ErrorAction SilentlyContinue)
                if ($mmSets.Count -gt 0) {
                    $mmSets | Remove-NetIPsecMainModeCryptoSet -Confirm:$false -ErrorAction Stop
                    Write-Log -Level "INFO" -Message "Removed $($mmSets.Count) Main Mode crypto set(s) matching '$pattern'."
                }

                $p1Sets = @(Get-NetIPsecPhase1AuthSet -DisplayName $pattern -ErrorAction SilentlyContinue)
                if ($p1Sets.Count -gt 0) {
                    $p1Sets | Remove-NetIPsecPhase1AuthSet -Confirm:$false -ErrorAction Stop
                    Write-Log -Level "INFO" -Message "Removed $($p1Sets.Count) Phase 1 auth set(s) matching '$pattern'."
                }

                $p2Sets = @(Get-NetIPsecPhase2AuthSet -DisplayName $pattern -ErrorAction SilentlyContinue)
                if ($p2Sets.Count -gt 0) {
                    $p2Sets | Remove-NetIPsecPhase2AuthSet -Confirm:$false -ErrorAction Stop
                    Write-Log -Level "INFO" -Message "Removed $($p2Sets.Count) Phase 2 auth set(s) matching '$pattern'."
                }
            }
        }

        foreach ($pfx in $prefixesToPurge) {
            $fwRules = @(Get-NetFirewallRule -DisplayName "$pfx*" -ErrorAction SilentlyContinue)
            if ($fwRules.Count -gt 0) {
                $fwRules | Remove-NetFirewallRule -Confirm:$false -ErrorAction Stop
                Write-Log -Level "INFO" -Message "Removed $($fwRules.Count) helper IKEv2/ESP firewall rule(s) matching '$pfx*'."
            }
        }

        $qmBefore = @(Get-NetIPsecQuickModeSA -ErrorAction SilentlyContinue)
        $mmBefore = @(Get-NetIPsecMainModeSA -ErrorAction SilentlyContinue)
        Write-Log -Level "INFO" -Message "Active SAs before flush: Quick Mode=$($qmBefore.Count), Main Mode=$($mmBefore.Count)"

        if ($qmBefore.Count -gt 0) {
            Remove-NetIPsecQuickModeSA -All -Confirm:$false -ErrorAction SilentlyContinue
        }
        if ($mmBefore.Count -gt 0) {
            Remove-NetIPsecMainModeSA -All -Confirm:$false -ErrorAction SilentlyContinue
        }

        Start-Sleep -Seconds 1

        $qmAfter = @(Get-NetIPsecQuickModeSA -ErrorAction SilentlyContinue)
        $mmAfter = @(Get-NetIPsecMainModeSA -ErrorAction SilentlyContinue)

        if ($qmAfter.Count -gt 0 -or $mmAfter.Count -gt 0) {
            Write-Log -Level "WARN" -Message "Stuck SAs detected (Quick=$($qmAfter.Count), Main=$($mmAfter.Count)). Restarting IKEEXT..."
            Restart-Service -Name "IKEEXT" -Force -ErrorAction Stop
            Start-Sleep -Seconds 2
            $qmAfter = @(Get-NetIPsecQuickModeSA -ErrorAction SilentlyContinue)
            $mmAfter = @(Get-NetIPsecMainModeSA -ErrorAction SilentlyContinue)
        }

        $remainingRules = 0
        if ($AllPolicies) {
            $remainingRules += @(Get-NetIPsecRule -ErrorAction SilentlyContinue).Count
            $remainingRules += @(Get-NetIPsecMainModeRule -ErrorAction SilentlyContinue).Count
        }
        else {
            foreach ($pfx in $prefixesToPurge) {
                $remainingRules += @(Get-NetIPsecRule -DisplayName "$pfx*" -ErrorAction SilentlyContinue).Count
                $remainingRules += @(Get-NetIPsecMainModeRule -DisplayName "$pfx*" -ErrorAction SilentlyContinue).Count
            }
        }

        $gw = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Sort-Object -Property RouteMetric, InterfaceMetric | Select-Object -First 1).NextHop
        if ($gw) {
            if (Test-Connection -ComputerName $gw -Count 1 -Quiet -ErrorAction SilentlyContinue) {
                Write-Log -Level "SUCCESS" -Message "Gateway check passed ($gw reachable normally without IPsec)."
            }
            else {
                Write-Log -Level "WARN" -Message "Gateway ($gw) did not respond to ICMP (may drop pings)."
            }
        }

        Write-Log -Level "INFO" -Message "Verification: Remaining Rules=$remainingRules | Active Quick Mode SAs=$($qmAfter.Count) | Active Main Mode SAs=$($mmAfter.Count)"
        Write-Log -Level "INFO" -Message "Normal Windows Firewall rules and certificates in LocalMachine\My, LocalMachine\CA, and LocalMachine\Root were preserved."

        if ($remainingRules -eq 0 -and $qmAfter.Count -eq 0 -and $mmAfter.Count -eq 0) {
            Write-Log -Level "SUCCESS" -Message "Purge complete. Host has been restored to normal unencrypted networking."
            exit 0
        }
        else {
            Write-Log -Level "WARN" -Message "Purge finished, but some active SAs or rules remain (a remote peer may still be initiating IPsec - run purge on remote hosts too, or check GPO)."
            exit 2
        }
    }
    catch {
        Write-ExceptionDetails -ErrorRecord $_ -Context "IPsec Purge"
        exit 1
    }
}

function Collect-IPsecDiagnostics {
    param (
        [string]$LocalIPAddress,
        [string]$TargetSubnet,
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$SelectedCert
    )

    Write-Log -Level "DIAG" -Message "=== Starting IKEv2 / IPsec Diagnostic Collection ==="

    foreach ($svcName in @("MpsSvc", "IKEEXT", "PolicyAgent", "BFE")) {
        try {
            $svc = Get-Service -Name $svcName -ErrorAction Stop
            Write-Log -Level "DIAG" -Message "Service '$svcName': Status=$($svc.Status), StartType=$($svc.StartType)"
        }
        catch {
            Write-Log -Level "DIAG" -Message "Service '$svcName' query failed: $($_.Exception.Message)"
        }
    }

    try {
        foreach ($prof in (Get-NetFirewallProfile)) {
            Write-Log -Level "DIAG" -Message "Firewall Profile '$($prof.Name)': Enabled=$($prof.Enabled)"
        }
    }
    catch {
        Write-Log -Level "DIAG" -Message "Firewall profile query failed: $($_.Exception.Message)"
    }

    try {
        $fwSetting = Get-NetFirewallSetting -PolicyStore ActiveStore -ErrorAction SilentlyContinue
        if ($fwSetting) {
            Write-Log -Level "DIAG" -Message "Global CertValidationLevel: $($fwSetting.CertValidationLevel) | Exemptions: $($fwSetting.Exemptions)"
        }
    }
    catch {}

    if ($SelectedCert) {
        $expPol = Get-CertExportPolicyText -Certificate $SelectedCert
        Write-Log -Level "DIAG" -Message "Machine Cert: Subject='$($SelectedCert.Subject)', Issuer='$($SelectedCert.Issuer)', Thumbprint='$($SelectedCert.Thumbprint)', HasPrivateKey=$($SelectedCert.HasPrivateKey), ExportPolicy=$expPol, Expires=$($SelectedCert.NotAfter)"
        $ekus = ($SelectedCert.EnhancedKeyUsageList | ForEach-Object { "$($_.FriendlyName)($($_.ObjectId))" }) -join ", "
        Write-Log -Level "DIAG" -Message "Machine Cert EKUs: $(if ($ekus) { $ekus } else { 'None' })"

        $iaMatches = @(Get-ChildItem -Path "Cert:\LocalMachine\CA" -ErrorAction SilentlyContinue | Where-Object { $_.Subject -eq $SelectedCert.Issuer })
        Write-Log -Level "DIAG" -Message "Intermediate CA store (LocalMachine\CA) matches for Issuer '$($SelectedCert.Issuer)': $($iaMatches.Count)"
    }

    try {
        $rules = Get-NetIPsecRule -DisplayName "$RulePrefix*" -ErrorAction SilentlyContinue
        if ($rules) {
            foreach ($r in $rules) {
                $addr = $r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
                Write-Log -Level "DIAG" -Message "Active IPsec Rule: Name='$($r.DisplayName)', Local='$($addr.LocalAddress -join ',')', Remote='$($addr.RemoteAddress -join ',')', Inbound=$($r.InboundSecurity), Outbound=$($r.OutboundSecurity), Status=$($r.PrimaryStatus)"
            }
        }
    }
    catch {}

    try {
        $startTime = (Get-Date).AddMinutes(-5)
        $ipsecEventIds = @(4653, 4654, 4976, 4977, 4978, 4979, 4980, 4981, 4982, 4983, 4984, 5451, 5452, 5453)
        $events = Get-WinEvent -FilterHashtable @{
            LogName   = "Security"
            Id        = $ipsecEventIds
            StartTime = $startTime
        } -MaxEvents 15 -ErrorAction SilentlyContinue

        if ($events) {
            Write-Log -Level "DIAG" -Message "Found $($events.Count) recent IPsec-related Security Event(s):"
            foreach ($evt in $events) {
                $cleanMsg = ($evt.Message -replace "\r?\n", " | ")
                Write-Log -Level "DIAG" -Message "EventID=$($evt.Id) Time=$($evt.TimeCreated): $cleanMsg"
            }
        }
        else {
            Write-Log -Level "DIAG" -Message "No recent IPsec Security events found (enable auditing with: auditpol /set /subcategory:`"IPsec Main Mode`" /failure:enable)."
        }
    }
    catch {}

    Write-Log -Level "DIAG" -Message "Reminder: Ensure UDP 500, UDP 4500, and IP Protocol 50 (ESP) are allowed between $LocalIPAddress and hosts in $TargetSubnet, BOTH hosts trust the same Root CA, and Intermediate CA is installed in LocalMachine\CA."
    Write-Log -Level "DIAG" -Message "=== End of Diagnostic Collection ==="
}

#endregion

#region Main Execution

# Step 1: Verify Administrator Privileges
try {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Administrator privileges are required. Please run PowerShell as Administrator."
    }
}
catch {
    Write-ExceptionDetails -ErrorRecord $_ -Context "Privilege Verification"
    exit 1
}

# Immediate Purge Branch (-Purge / --purge / -PurgeAll / --purge-all)
if ($isPurge) {
    Invoke-IPsecPurge -AllPolicies:$isPurgeAll
}

# Immediate Renewal Branch (-Renew [-ForceRenew])
if ($Renew) {
    try {
        Invoke-StepCaMtlsRenewal -ForceNow:$ForceRenew
        exit 0
    }
    catch {
        Write-ExceptionDetails -ErrorRecord $_ -Context "step-ca mTLS Certificate Renewal"
        exit 1
    }
}

Write-Log -Level "INFO" -Message "Starting Boot-Persistent Subnet Host-to-Host IKEv2 + ESP Configuration (step-ca CSR / Legacy Fallback)."
Write-Log -Level "INFO" -Message "Log file: $LogPath"
Write-Log -Level "SUCCESS" -Message "Administrator privileges verified."

# Step 2: step-ca Native CNG CSR Enrollment OR Legacy PFX / Pre-Installed Certificate Flow
$useStepCaEnrollment = (-not [string]::IsNullOrWhiteSpace($CaUrl)) -or
                       (-not [string]::IsNullOrWhiteSpace($RootFingerprint)) -or
                       (-not [string]::IsNullOrWhiteSpace($Token))

try {
    if (-not $useStepCaEnrollment -and
        [string]::IsNullOrWhiteSpace($MachinePfxPath) -and
        [string]::IsNullOrWhiteSpace($CertThumbprint)) {

        $pfxFilesCheck = @(Get-ChildItem -Path $scriptDir -Filter "*.pfx" -File -ErrorAction SilentlyContinue)
        if ($pfxFilesCheck.Count -eq 0) {
            Write-Host "`nNo .pfx file found in '$scriptDir'. Select credential source:" -ForegroundColor Yellow
            Write-Host "  [1] Enroll from step-ca server (local non-exportable CNG key + OTT)"
            Write-Host "  [2] Use an already-installed certificate in Cert:\LocalMachine\My"
            $modeChoice = (Read-Host "Select mode [1/2] (Enter for 2)").Trim()
            if ($modeChoice -eq "1") {
                $useStepCaEnrollment = $true
            }
        }
    }

    if ($useStepCaEnrollment) {
        if ([string]::IsNullOrWhiteSpace($CaUrl)) {
            $CaUrl = (Read-Host "Enter step-ca URL (e.g. https://10.24.10.240:9000)").Trim()
        }
        if ([string]::IsNullOrWhiteSpace($RootFingerprint)) {
            $RootFingerprint = (Read-Host "Enter Root CA SHA-256 fingerprint").Trim()
        }
        if ([string]::IsNullOrWhiteSpace($HostName)) {
            $defaultHostName = $env:COMPUTERNAME.ToLowerInvariant()
            $enteredHost = (Read-Host "Enter certificate hostname / DNS SAN (Press Enter for '$defaultHostName')").Trim()
            $HostName = if ([string]::IsNullOrWhiteSpace($enteredHost)) { $defaultHostName } else { $enteredHost }
        }
        if ([string]::IsNullOrWhiteSpace($Token)) {
            $Token = (Read-Host "Paste One-Time Enrollment Token (OTT)").Trim()
        }
        if ([string]::IsNullOrWhiteSpace($CaUrl) -or [string]::IsNullOrWhiteSpace($RootFingerprint) -or [string]::IsNullOrWhiteSpace($Token)) {
            throw "step-ca enrollment requires -CaUrl, -RootFingerprint, and -Token."
        }

        $CertThumbprint = Invoke-StepCaCsrEnrollment `
            -TargetCaUrl $CaUrl `
            -TargetFingerprint $RootFingerprint `
            -TargetToken $Token `
            -TargetHostName $HostName `
            -TargetKeyType $KeyType `
            -TargetIpSan $IpSan
    }
    else {
        # Legacy offline bundle / PFX / pre-installed certificate flow (100% preserved)
        if ([string]::IsNullOrWhiteSpace($RootCertPath)) {
            $autoCa = Join-Path -Path $scriptDir -ChildPath "network-ca.cer"
            if (Test-Path -Path $autoCa) {
                $useAutoCa = Read-Host "Found Root CA file '$autoCa'. Import into LocalMachine\Root? [Y/n]"
                if ([string]::IsNullOrWhiteSpace($useAutoCa) -or $useAutoCa -match '^[Yy]') {
                    $RootCertPath = $autoCa
                }
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($RootCertPath)) {
            if (-not (Test-Path -Path $RootCertPath)) { throw "RootCertPath not found: $RootCertPath" }
            $importedRoot = Import-Certificate -FilePath $RootCertPath -CertStoreLocation "Cert:\LocalMachine\Root"
            Write-Log -Level "SUCCESS" -Message "Imported Root CA into LocalMachine\Root: '$($importedRoot.Subject)' [$($importedRoot.Thumbprint)]"
        }

        if ([string]::IsNullOrWhiteSpace($MachinePfxPath) -and [string]::IsNullOrWhiteSpace($CertThumbprint)) {
            $pfxFiles = @(Get-ChildItem -Path $scriptDir -Filter "*.pfx" -File -ErrorAction SilentlyContinue)
            if ($pfxFiles.Count -eq 1) {
                $useAutoPfx = Read-Host "Found PFX file '$($pfxFiles[0].FullName)'. Import into LocalMachine\My? [Y/n]"
                if ([string]::IsNullOrWhiteSpace($useAutoPfx) -or $useAutoPfx -match '^[Yy]') {
                    $MachinePfxPath = $pfxFiles[0].FullName
                }
            }
            elseif ($pfxFiles.Count -gt 1) {
                Write-Host "`nMultiple .pfx files found in '$scriptDir':" -ForegroundColor Yellow
                for ($i = 0; $i -lt $pfxFiles.Count; $i++) {
                    Write-Host "  [$i] $($pfxFiles[$i].Name)"
                }
                $pfxChoice = (Read-Host "Select a PFX number to import, or press Enter to use an already-installed certificate").Trim()
                if ($pfxChoice -match '^\d+$' -and [int]$pfxChoice -lt $pfxFiles.Count) {
                    $MachinePfxPath = $pfxFiles[[int]$pfxChoice].FullName
                }
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($MachinePfxPath)) {
            if (-not (Test-Path -Path $MachinePfxPath)) { throw "MachinePfxPath not found: $MachinePfxPath" }
            $secPwd = Read-Host -Prompt "Enter PFX export password for '$(Split-Path $MachinePfxPath -Leaf)'" -AsSecureString
            $importedPfx = Import-PfxCertificate -FilePath $MachinePfxPath -CertStoreLocation "Cert:\LocalMachine\My" -Password $secPwd -Exportable:$false
            $leafObj = @($importedPfx) | Where-Object { $_.HasPrivateKey } | Select-Object -First 1
            if (-not $leafObj) {
                throw "Imported PFX did not yield a leaf certificate with a private key."
            }
            $CertThumbprint = $leafObj.Thumbprint
            Write-Log -Level "SUCCESS" -Message "Imported Device Certificate into LocalMachine\My: '$($leafObj.Subject)' [$CertThumbprint]"
        }
    }
}
catch {
    Write-ExceptionDetails -ErrorRecord $_ -Context "Certificate Enrollment / Import"
    exit 1
}

# Step 3: Select and Validate the Device Certificate and Chain to Root CA
$MachineCert = $null
$RootCACert = $null
$SigningAlg = $null
$RootAuthorityDN = $null

try {
    $now = Get-Date
    $validMachineCerts = @(Get-ChildItem -Path "Cert:\LocalMachine\My" | Where-Object {
        $_.HasPrivateKey -and $_.NotAfter -gt $now -and $_.NotBefore -le $now
    } | Sort-Object -Property NotAfter -Descending)

    if ($validMachineCerts.Count -eq 0) {
        throw "No valid device certificates with a private key found in Cert:\LocalMachine\My. Enroll via -CaUrl/-RootFingerprint/-Token or provide network-ca.cer + HOSTNAME.pfx."
    }

    if (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
        $MachineCert = $validMachineCerts | Where-Object { $_.Thumbprint -eq $CertThumbprint.Trim() } | Select-Object -First 1
        if (-not $MachineCert) {
            throw "Certificate with thumbprint '$CertThumbprint' was not found in Cert:\LocalMachine\My."
        }
    }
    elseif ($validMachineCerts.Count -eq 1) {
        $MachineCert = $validMachineCerts[0]
        Write-Log -Level "INFO" -Message "Found device certificate: Subject='$($MachineCert.Subject)' | Issuer='$($MachineCert.Issuer)' | Expires=$($MachineCert.NotAfter)"
        $confirmCert = Read-Host "Use this certificate for IKEv2 IPsec? [Y/n]"
        if (-not ([string]::IsNullOrWhiteSpace($confirmCert) -or $confirmCert -match '^[Yy]')) {
            throw "Certificate selection cancelled by user."
        }
    }
    else {
        Write-Host "`nAvailable valid Machine Certificates in Cert:\LocalMachine\My:" -ForegroundColor Yellow
        for ($i = 0; $i -lt $validMachineCerts.Count; $i++) {
            $c = $validMachineCerts[$i]
            Write-Host "  [$i] Subject: $($c.Subject) | Issuer: $($c.Issuer) | Expires: $($c.NotAfter)"
        }
        $selIndex = Read-Host "Select your device certificate [0-$($validMachineCerts.Count - 1)]"
        if ($selIndex -notmatch '^\d+$' -or [int]$selIndex -ge $validMachineCerts.Count) {
            throw "Invalid selection '$selIndex'."
        }
        $MachineCert = $validMachineCerts[[int]$selIndex]
    }

    $SigningAlg = Get-CertIPsecSigningAlgorithm -Certificate $MachineCert
    Write-Log -Level "SUCCESS" -Message "Selected Machine Certificate: '$($MachineCert.Subject)' | Signing='$SigningAlg' | ExportPolicy=$(Get-CertExportPolicyText -Certificate $MachineCert)"

    $ekuOids = @($MachineCert.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId })
    if (($ekuOids -contains "1.3.6.1.5.5.7.3.1") -and ($ekuOids -contains "1.3.6.1.5.5.7.3.2") -and ($ekuOids -contains "1.3.6.1.5.5.8.2.2")) {
        Write-Log -Level "SUCCESS" -Message "Verified EKUs: Server Auth, Client Auth, and IPsec IKE Intermediate."
    }
    else {
        Write-Log -Level "WARN" -Message "Certificate EKUs ($($ekuOids -join ', ')) do not contain all expected IKEv2 OIDs."
    }

    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    if (-not $chain.Build($MachineCert)) {
        $statusText = ($chain.ChainStatus | ForEach-Object { "$($_.Status): $($_.StatusInformation.Trim())" }) -join "; "
        throw "Certificate chain validation failed: $statusText. Ensure Root CA is in Cert:\LocalMachine\Root and Intermediate CA is in Cert:\LocalMachine\CA."
    }

    $RootCACert = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
    $rootInStore = Get-ChildItem -Path "Cert:\LocalMachine\Root" | Where-Object { $_.Thumbprint -eq $RootCACert.Thumbprint } | Select-Object -First 1
    if (-not $rootInStore) {
        throw "Root CA '$($RootCACert.Subject)' is not installed in Cert:\LocalMachine\Root."
    }

    if ($chain.ChainElements.Count -ge 3) {
        $iaCert = $chain.ChainElements[1].Certificate
        Write-Log -Level "SUCCESS" -Message "Verified 2-tier Chain: Leaf -> Intermediate '$($iaCert.Subject)' -> Root '$($RootCACert.Subject)'"
    }

    $RootAuthorityDN = Get-WindowsIPsecAuthorityString -RootCertificate $RootCACert
    Write-Log -Level "SUCCESS" -Message "Verified Trusted Root CA Authority DN: '$RootAuthorityDN'"
}
catch {
    Write-ExceptionDetails -ErrorRecord $_ -Context "Certificate Selection and Chain Validation"
    Collect-IPsecDiagnostics -LocalIPAddress "N/A" -TargetSubnet "N/A" -SelectedCert $MachineCert
    exit 1
}

# Step 4: Detect Local IP and Local Subnet from Main Interface
$LocalIP = $null
$LocalSubnet = $null
try {
    $detectedObj = Get-PrimaryLocalIPv4

    if ($detectedObj) {
        $detectedIP = $detectedObj.IPAddress
        $detectedAlias = $detectedObj.InterfaceAlias
        Write-Log -Level "INFO" -Message "Auto-detected main interface IP: $detectedIP/$($detectedObj.PrefixLength) (Adapter: '$detectedAlias')"

        $otherIPs = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -ne $detectedIP -and $_.IPAddress -ne "127.0.0.1" -and $_.IPAddress -notlike "169.254.*" }

        if ($otherIPs) {
            Write-Host "Other local IPv4 addresses on this system:" -ForegroundColor DarkGray
            foreach ($alt in $otherIPs) {
                Write-Host "  - $($alt.IPAddress)/$($alt.PrefixLength) ($($alt.InterfaceAlias))" -ForegroundColor DarkGray
            }
        }

        $choice = Read-Host "Use detected local IP '$detectedIP' ($detectedAlias)? [Y/n]"
        $LocalIP = if ([string]::IsNullOrWhiteSpace($choice) -or $choice -match '^[Yy]') { $detectedIP } else { (Read-Host "Enter the desired local IP address").Trim() }
    }
    else {
        $LocalIP = (Read-Host "Could not auto-detect primary IP. Enter local IP address").Trim()
    }

    [void][System.Net.IPAddress]::Parse($LocalIP)
    $selectedIpObj = Get-NetIPAddress -IPAddress $LocalIP -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($selectedIpObj) {
        $LocalSubnet = Get-IPv4NetworkCIDR -IPAddress $LocalIP -PrefixLength $selectedIpObj.PrefixLength
    }
    Write-Log -Level "SUCCESS" -Message "Local IP confirmed: $LocalIP (Detected local subnet: $(if ($LocalSubnet) { $LocalSubnet } else { 'unknown' }))"
}
catch {
    Write-ExceptionDetails -ErrorRecord $_ -Context "Local IP Detection and Validation"
    exit 1
}

# Step 5: Determine and Validate Remote Subnet (CIDR, e.g., /24)
try {
    if ([string]::IsNullOrWhiteSpace($RemoteSubnet)) {
        $suggestedSubnet = if (-not [string]::IsNullOrWhiteSpace($LocalSubnet)) {
            $LocalSubnet
        }
        else {
            $octets = $LocalIP.Split('.')
            if ($octets.Count -eq 4) { "$($octets[0]).$($octets[1]).$($octets[2]).0/24" } else { "" }
        }

        if (-not [string]::IsNullOrWhiteSpace($suggestedSubnet)) {
            $subnetInput = (Read-Host "Enter internal subnet in CIDR notation (Press Enter for '$suggestedSubnet')").Trim()
            $RemoteSubnet = if ([string]::IsNullOrWhiteSpace($subnetInput)) { $suggestedSubnet } else { $subnetInput }
        }
        else {
            $RemoteSubnet = (Read-Host "Enter internal subnet in CIDR notation (e.g., 10.24.10.0/24)").Trim()
        }
    }

    if (-not (Test-ValidCIDR -Cidr $RemoteSubnet)) {
        throw "Invalid RemoteSubnet '$RemoteSubnet'. Use valid CIDR notation (e.g., 10.24.10.0/24)."
    }

    if (-not [string]::IsNullOrWhiteSpace($TestRemoteIP)) {
        [void][System.Net.IPAddress]::Parse($TestRemoteIP)
    }

    Write-Log -Level "SUCCESS" -Message "Target Internal Subnet validated: $RemoteSubnet"
}
catch {
    Write-ExceptionDetails -ErrorRecord $_ -Context "Remote Subnet Validation"
    exit 1
}

# Step 6: Detect Gateway, DNS, DHCP, Proxy, step-ca Server + Optional Interactive Extra Exemptions
$exemptIPs = @()
try {
    # Prevent step-ca server lockout if CA lies inside the IPsec-enforced subnet
    $effectiveCaUrl = $CaUrl
    if ([string]::IsNullOrWhiteSpace($effectiveCaUrl) -and (Test-Path -LiteralPath $StepCaConfigPath)) {
        try {
            $savedCfg = Get-Content -LiteralPath $StepCaConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $effectiveCaUrl = $savedCfg.CaUrl
        }
        catch {}
    }

    if (-not [string]::IsNullOrWhiteSpace($effectiveCaUrl)) {
        $caIPv4 = Resolve-CaUrlIPv4 -Url $effectiveCaUrl
        if ($caIPv4 -and $caIPv4 -ne $LocalIP -and (Test-IPv4InCIDR -IPAddress $caIPv4 -Cidr $RemoteSubnet)) {
            if ($ExtraExemptIPs -notcontains $caIPv4) {
                $ExtraExemptIPs += $caIPv4
                Write-Log -Level "SUCCESS" -Message "step-ca server ($caIPv4 from '$effectiveCaUrl') is inside '$RemoteSubnet' - auto-exempted so enrollment/renewal HTTPS is never blocked."
            }
        }
    }

    $extraPrompt = (Read-Host "Optional: Extra local IPs in '$RemoteSubnet' to exempt from IPsec (comma-separated, Enter for none)").Trim()
    if (-not [string]::IsNullOrWhiteSpace($extraPrompt)) {
        foreach ($item in $extraPrompt.Split(',')) {
            $cleanItem = $item.Trim()
            if (-not [string]::IsNullOrWhiteSpace($cleanItem)) {
                [void][System.Net.IPAddress]::Parse($cleanItem)
                $ExtraExemptIPs += $cleanItem
            }
        }
    }

    $exemptIPs = Get-InfrastructureExemptIPs -LocalIPAddress $LocalIP
    if ($exemptIPs.Count -gt 0) {
        Write-Log -Level "INFO" -Message "Exempted IPs (keeping internet/DNS/DHCP/proxy/step-ca/custom devices unencrypted): $($exemptIPs -join ', ')"
    }
    else {
        Write-Log -Level "WARN" -Message "No Default Gateway, DNS, DHCP, proxy, or step-ca IPs detected on this interface."
    }
}
catch {
    Write-ExceptionDetails -ErrorRecord $_ -Context "Infrastructure Exemption Detection"
    exit 1
}

# Step 7: Configure Boot-Ready Services, Fast Startup, All Firewall Profiles, WFP Exemptions, and Offline CRL
try {
    Import-Module NetSecurity -ErrorAction Stop

    foreach ($svcName in @("BFE", "MpsSvc", "PolicyAgent")) {
        $svc = Get-Service -Name $svcName -ErrorAction Stop
        if ($svc.StartType -ne "Automatic") {
            try {
                Set-Service -Name $svcName -StartupType Automatic -ErrorAction Stop
                Write-Log -Level "SUCCESS" -Message "Service '$svcName' set to Automatic."
            }
            catch {
                Write-Log -Level "WARN" -Message "Could not change StartupType of '$svcName': $($_.Exception.Message)"
            }
        }
        if ($svc.Status -ne "Running") {
            Write-Log -Level "WARN" -Message "Starting service '$svcName'..."
            Start-Service -Name $svcName -ErrorAction Stop
        }
    }

    $ikeSvc = Get-Service -Name "IKEEXT" -ErrorAction Stop
    [void](& sc.exe config IKEEXT start= delayed-auto 2>&1)
    if ($LASTEXITCODE -eq 0) {
        Write-Log -Level "SUCCESS" -Message "Service 'IKEEXT' configured as Automatic (Delayed Start)."
    }
    else {
        Write-Log -Level "WARN" -Message "sc.exe could not set IKEEXT to delayed-auto; falling back to Automatic."
        Set-Service -Name "IKEEXT" -StartupType Automatic -ErrorAction SilentlyContinue
    }
    if ($ikeSvc.Status -ne "Running") {
        Start-Service -Name "IKEEXT" -ErrorAction Stop
    }

    try {
        $powerKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
        if (Test-Path -Path $powerKey) {
            Set-ItemProperty -Path $powerKey -Name "HiberbootEnabled" -Value 0 -ErrorAction Stop
            Write-Log -Level "SUCCESS" -Message "Disabled Windows Fast Startup (HiberbootEnabled=0) for clean boot-time IPsec."
        }
    }
    catch {
        Write-Log -Level "WARN" -Message "Could not disable Fast Startup: $($_.Exception.Message)"
    }

    $disabledProfiles = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled })
    if ($disabledProfiles.Count -gt 0) {
        $names = ($disabledProfiles | ForEach-Object { $_.Name }) -join ", "
        Write-Log -Level "WARN" -Message "Windows Defender Firewall is DISABLED for profile(s): $names."
        $enableFw = Read-Host "Enable Windows Defender Firewall for '$names' now (required for boot-time IPsec)? [Y/n]"
        if ([string]::IsNullOrWhiteSpace($enableFw) -or $enableFw -match '^[Yy]') {
            foreach ($p in $disabledProfiles) {
                Set-NetFirewallProfile -Name $p.Name -Enabled True -PolicyStore PersistentStore
            }
            Write-Log -Level "SUCCESS" -Message "Enabled Windows Defender Firewall for profile(s): $names."
        }
    }

    $fwGlobal = Get-NetFirewallSetting -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    if ($fwGlobal -and $fwGlobal.CertValidationLevel -ne "None") {
        Write-Log -Level "WARN" -Message "CertValidationLevel is '$($fwGlobal.CertValidationLevel)', which can stall or fail offline CA validation."
        $disableCrl = Read-Host "Set CertValidationLevel to 'None' persistently for offline Network CA? [Y/n]"
        if ([string]::IsNullOrWhiteSpace($disableCrl) -or $disableCrl -match '^[Yy]') {
            Set-NetFirewallSetting -PolicyStore PersistentStore -CertValidationLevel None
            Write-Log -Level "SUCCESS" -Message "Set CertValidationLevel to None (PersistentStore)."
        }
    }

    try {
        Set-NetFirewallSetting -PolicyStore PersistentStore -Exemptions NeighborDiscovery, Dhcp -ErrorAction Stop
        Write-Log -Level "SUCCESS" -Message "Configured persistent WFP exemptions: NeighborDiscovery, Dhcp."
    }
    catch {
        Write-Log -Level "WARN" -Message "Could not set global WFP Exemptions (explicit DHCP/DNS rules still apply): $($_.Exception.Message)"
    }
}
catch {
    Write-ExceptionDetails -ErrorRecord $_ -Context "Prerequisite Services & Firewall Check"
    Collect-IPsecDiagnostics -LocalIPAddress $LocalIP -TargetSubnet $RemoteSubnet -SelectedCert $MachineCert
    exit 1
}

$phase1AuthName   = "$RulePrefix-Phase1Auth-Cert"
$mmCryptoName     = "$RulePrefix-MainModeCrypto"
$mmRuleName       = "$RulePrefix-MainModeRule"
$qmCryptoName     = "$RulePrefix-QuickModeCrypto"
$ipsecRuleName    = "$RulePrefix-TransportRule"
$exemptRuleName   = "$RulePrefix-Exempt-Infra"
$exemptDhcpName   = "$RulePrefix-Exempt-DHCP"
$exemptDnsUdpName = "$RulePrefix-Exempt-DNS-UDP"
$exemptDnsTcpName = "$RulePrefix-Exempt-DNS-TCP"

# CRITICAL: NEVER use "Any" for LocalAddress on a Require rule (symmetric endpoint safety).
if ($BindLocalIP) {
    $ruleLocalAddress = $LocalIP
}
elseif (Test-IPv4InCIDR -IPAddress $LocalIP -Cidr $RemoteSubnet) {
    $ruleLocalAddress = $RemoteSubnet
}
elseif (-not [string]::IsNullOrWhiteSpace($LocalSubnet)) {
    $ruleLocalAddress = $LocalSubnet
}
else {
    $ruleLocalAddress = $LocalIP
}
Write-Log -Level "INFO" -Message "IPsec rules scope: LocalAddress=$ruleLocalAddress <-> RemoteAddress=$RemoteSubnet (internet traffic excluded)."

# Step 8: Flush Previous PSK Rules, Old IKEv2 Rules, Helper Firewall Rules, and Live SAs
try {
    $prefixesToClean = @($RulePrefix, "Internal-Subnet-IPsec", "Internal-HostToHost-IPsec") | Select-Object -Unique
    Write-Log -Level "INFO" -Message "Removing previous IPsec rules/sets ($($prefixesToClean -join ', ')) and flushing active SAs..."

    foreach ($pfx in $prefixesToClean) {
        Get-NetIPsecRule -DisplayName "$pfx*" -ErrorAction SilentlyContinue | Remove-NetIPsecRule -Confirm:$false -ErrorAction Stop
        Get-NetIPsecMainModeRule -DisplayName "$pfx*" -ErrorAction SilentlyContinue | Remove-NetIPsecMainModeRule -Confirm:$false -ErrorAction Stop
        Get-NetIPsecQuickModeCryptoSet -DisplayName "$pfx*" -ErrorAction SilentlyContinue | Remove-NetIPsecQuickModeCryptoSet -Confirm:$false -ErrorAction Stop
        Get-NetIPsecMainModeCryptoSet -DisplayName "$pfx*" -ErrorAction SilentlyContinue | Remove-NetIPsecMainModeCryptoSet -Confirm:$false -ErrorAction Stop
        Get-NetIPsecPhase1AuthSet -DisplayName "$pfx*" -ErrorAction SilentlyContinue | Remove-NetIPsecPhase1AuthSet -Confirm:$false -ErrorAction Stop
        Get-NetIPsecPhase2AuthSet -DisplayName "$pfx*" -ErrorAction SilentlyContinue | Remove-NetIPsecPhase2AuthSet -Confirm:$false -ErrorAction Stop
        Get-NetFirewallRule -DisplayName "$pfx*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -Confirm:$false -ErrorAction Stop
    }

    Remove-NetIPsecQuickModeSA -All -Confirm:$false -ErrorAction SilentlyContinue
    Remove-NetIPsecMainModeSA -All -Confirm:$false -ErrorAction SilentlyContinue
    Write-Log -Level "SUCCESS" -Message "Previous rules and active SAs flushed."
}
catch {
    Write-ExceptionDetails -ErrorRecord $_ -Context "Cleanup and SA Flush"
    Collect-IPsecDiagnostics -LocalIPAddress $LocalIP -TargetSubnet $RemoteSubnet -SelectedCert $MachineCert
    exit 1
}

# Step 9: Configure Persistent IKEv2 Policies, Exemptions, Firewall Allow Rules, Boot & Optional Renewal Tasks
try {
    Write-Log -Level "INFO" -Message "Creating Phase 1 Certificate Auth Set (Authority='$RootAuthorityDN', Signing='$SigningAlg')..."
    $p1AuthProposal = New-NetIPsecAuthProposal `
        -Machine `
        -Cert `
        -Authority $RootAuthorityDN `
        -AuthorityType Root `
        -Signing $SigningAlg

    $p1AuthSet = New-NetIPsecPhase1AuthSet `
        -PolicyStore PersistentStore `
        -DisplayName $phase1AuthName `
        -Proposal $p1AuthProposal

    Write-Log -Level "INFO" -Message "Creating Main Mode Crypto Set (AES256 / SHA256 / DH14 & DH19)..."
    $mmProposals = @(
        (New-NetIPsecMainModeCryptoProposal -Encryption AES256 -Hash SHA256 -KeyExchange DH14),
        (New-NetIPsecMainModeCryptoProposal -Encryption AES256 -Hash SHA256 -KeyExchange DH19)
    )
    $mmCryptoSet = New-NetIPsecMainModeCryptoSet `
        -PolicyStore PersistentStore `
        -DisplayName $mmCryptoName `
        -Proposal $mmProposals `
        -ForceDiffieHellman $true

    Write-Log -Level "INFO" -Message "Creating Main Mode Rule for $ruleLocalAddress <-> $RemoteSubnet..."
    $mmRule = New-NetIPsecMainModeRule `
        -PolicyStore PersistentStore `
        -DisplayName $mmRuleName `
        -LocalAddress $ruleLocalAddress `
        -RemoteAddress $RemoteSubnet `
        -MainModeCryptoSet $mmCryptoSet.Name `
        -Phase1AuthSet $p1AuthSet.Name `
        -Profile Any `
        -Enabled True

    Write-Log -Level "INFO" -Message "Creating Quick Mode Crypto Set (ESP AES256 / SHA256, PFS=SameAsMainMode)..."
    $qmCryptoProposal = New-NetIPsecQuickModeCryptoProposal -Encapsulation ESP -Encryption AES256 -ESPHash SHA256
    $qmCryptoSet = New-NetIPsecQuickModeCryptoSet `
        -PolicyStore PersistentStore `
        -DisplayName $qmCryptoName `
        -Proposal $qmCryptoProposal `
        -PerfectForwardSecrecyGroup SameAsMainMode

    Write-Log -Level "INFO" -Message "Creating Firewall allow rules for IKEv2 (UDP 500/4500), ESP (Protocol 50), and ICMPv4 Echo within $RemoteSubnet..."
    [void](New-NetFirewallRule -PolicyStore PersistentStore -DisplayName "$RulePrefix-Allow-IKEv2-In"  -Direction Inbound  -Action Allow -Protocol UDP -LocalPort 500, 4500  -RemoteAddress $RemoteSubnet -Profile Any -Enabled True)
    [void](New-NetFirewallRule -PolicyStore PersistentStore -DisplayName "$RulePrefix-Allow-IKEv2-Out" -Direction Outbound -Action Allow -Protocol UDP -RemotePort 500, 4500 -RemoteAddress $RemoteSubnet -Profile Any -Enabled True)
    [void](New-NetFirewallRule -PolicyStore PersistentStore -DisplayName "$RulePrefix-Allow-ESP-In"    -Direction Inbound  -Action Allow -Protocol 50  -RemoteAddress $RemoteSubnet -Profile Any -Enabled True)
    [void](New-NetFirewallRule -PolicyStore PersistentStore -DisplayName "$RulePrefix-Allow-ESP-Out"   -Direction Outbound -Action Allow -Protocol 50  -RemoteAddress $RemoteSubnet -Profile Any -Enabled True)
    [void](New-NetFirewallRule -PolicyStore PersistentStore -DisplayName "$RulePrefix-Allow-ICMPv4-Echo-In" -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -RemoteAddress $RemoteSubnet -Profile Any -Enabled True)

    Write-Log -Level "INFO" -Message "Creating IPsec Exemption Rules for DHCP (UDP 68<->67) and DNS (UDP/TCP 53)..."
    [void](New-NetIPsecRule `
        -PolicyStore PersistentStore `
        -DisplayName $exemptDhcpName `
        -LocalAddress Any `
        -RemoteAddress Any `
        -Protocol UDP `
        -LocalPort 68 `
        -RemotePort 67 `
        -InboundSecurity None `
        -OutboundSecurity None `
        -Profile Any `
        -Enabled True)

    [void](New-NetIPsecRule `
        -PolicyStore PersistentStore `
        -DisplayName $exemptDnsUdpName `
        -LocalAddress $ruleLocalAddress `
        -RemoteAddress $RemoteSubnet `
        -Protocol UDP `
        -LocalPort Any `
        -RemotePort 53 `
        -InboundSecurity None `
        -OutboundSecurity None `
        -Profile Any `
        -Enabled True)

    [void](New-NetIPsecRule `
        -PolicyStore PersistentStore `
        -DisplayName $exemptDnsTcpName `
        -LocalAddress $ruleLocalAddress `
        -RemoteAddress $RemoteSubnet `
        -Protocol TCP `
        -LocalPort Any `
        -RemotePort 53 `
        -InboundSecurity None `
        -OutboundSecurity None `
        -Profile Any `
        -Enabled True)

    if ($exemptIPs.Count -gt 0) {
        Write-Log -Level "INFO" -Message "Creating IPsec Exemption Rule for exempted IPs: $($exemptIPs -join ', ')..."
        [void](New-NetIPsecRule `
            -PolicyStore PersistentStore `
            -DisplayName $exemptRuleName `
            -LocalAddress $ruleLocalAddress `
            -RemoteAddress $exemptIPs `
            -InboundSecurity None `
            -OutboundSecurity None `
            -Profile Any `
            -Enabled True)
    }

    Write-Log -Level "INFO" -Message "Creating IKEv2 ESP Transport Mode Rule for $ruleLocalAddress <-> $RemoteSubnet..."
    [void](New-NetIPsecRule `
        -PolicyStore PersistentStore `
        -DisplayName $ipsecRuleName `
        -LocalAddress $ruleLocalAddress `
        -RemoteAddress $RemoteSubnet `
        -InboundSecurity Require `
        -OutboundSecurity Require `
        -KeyModule IKEv2 `
        -Mode Transport `
        -Phase1AuthSet $p1AuthSet.Name `
        -QuickModeCryptoSet $qmCryptoSet.Name `
        -Profile Any `
        -Enabled True)

    Install-IPsecBootTask -Prefix $RulePrefix -TargetSubnet $RemoteSubnet

    if ($EnableAutoRenew) {
        if (Test-Path -LiteralPath $StepCaConfigPath) {
            Install-IPsecRenewTask
        }
        else {
            Write-Log -Level "WARN" -Message "-EnableAutoRenew applies to step-ca enrolled hosts; skipped in legacy mode."
        }
    }

    Write-Log -Level "SUCCESS" -Message "IKEv2 ESP Transport Mode rules, exemptions, and automatic boot refresher applied."

    $persistRules = @(Get-NetIPsecRule -PolicyStore PersistentStore -DisplayName "$RulePrefix*" -ErrorAction SilentlyContinue)
    $bootTaskObj  = Get-ScheduledTask -TaskName $BootTaskName -ErrorAction SilentlyContinue
    if ($persistRules.Count -gt 0 -and $bootTaskObj) {
        Write-Log -Level "SUCCESS" -Message "Boot: $($persistRules.Count) persistent IPsec rule(s) + Scheduled Task '$BootTaskName' ready. IPsec will re-activate automatically after every reboot and Wi-Fi reconnect."
    }
    else {
        Write-Log -Level "WARN" -Message "Boot verification incomplete: PersistentRules=$($persistRules.Count), BootTaskPresent=$([bool]$bootTaskObj)."
    }
}
catch {
    Write-ExceptionDetails -ErrorRecord $_ -Context "IKEv2 IPsec Policy Configuration"
    Collect-IPsecDiagnostics -LocalIPAddress $LocalIP -TargetSubnet $RemoteSubnet -SelectedCert $MachineCert
    exit 1
}

# Step 10: Trigger and Verify Encrypted IKEv2 ESP Communication
try {
    if ([string]::IsNullOrWhiteSpace($TestRemoteIP)) {
        $testInput = (Read-Host "Optional: Enter a remote host IP inside '$RemoteSubnet' to test IKEv2 ESP now (or press Enter to skip)").Trim()
        if (-not [string]::IsNullOrWhiteSpace($testInput)) {
            [void][System.Net.IPAddress]::Parse($testInput)
            $TestRemoteIP = $testInput
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($TestRemoteIP)) {
        if ($exemptIPs -contains $TestRemoteIP) {
            Write-Log -Level "WARN" -Message "TestRemoteIP '$TestRemoteIP' is exempted and will intentionally not use IPsec."
        }
        else {
            Write-Log -Level "INFO" -Message "Initiating traffic to $TestRemoteIP to trigger IKEv2 + ESP negotiation..."

            $pingSuccess = $false
            for ($attempt = 1; $attempt -le 5; $attempt++) {
                Write-Log -Level "INFO" -Message "Connection attempt $attempt of 5 to $TestRemoteIP..."
                if (Test-Connection -ComputerName $TestRemoteIP -Count 1 -Quiet -ErrorAction SilentlyContinue) {
                    $pingSuccess = $true
                    Write-Log -Level "SUCCESS" -Message "ICMP reply received from $TestRemoteIP on attempt $attempt."
                    break
                }
                Start-Sleep -Seconds 2
            }

            if (-not $pingSuccess) {
                Write-Log -Level "WARN" -Message "No ICMP reply received from $TestRemoteIP (remote firewall may block ICMP, or IKEv2 negotiation failed)."
            }

            $mmSAs = @(Get-NetIPsecMainModeSA -ErrorAction SilentlyContinue | Where-Object {
                $_.RemoteEndpoint -eq $TestRemoteIP
            })
            $qmSAs = @(Get-NetIPsecQuickModeSA -ErrorAction SilentlyContinue | Where-Object {
                $_.RemoteEndpoint -eq $TestRemoteIP
            })

            if ($mmSAs.Count -gt 0) {
                foreach ($sa in $mmSAs) {
                    Write-Log -Level "SUCCESS" -Message "Main Mode SA Established: $($sa.LocalEndpoint) <-> $($sa.RemoteEndpoint) | KeyModule=$($sa.KeyModule) | Cipher=$($sa.CipherAlgorithm) | Hash=$($sa.HashAlgorithm)"
                }
            }
            else {
                Write-Log -Level "ERROR" -Message "No Main Mode (IKEv2) SA found for $TestRemoteIP."
            }

            if ($qmSAs.Count -gt 0) {
                foreach ($sa in $qmSAs) {
                    Write-Log -Level "SUCCESS" -Message "Quick Mode ESP SA Established: $($sa.LocalEndpoint) <-> $($sa.RemoteEndpoint) | Transform=$($sa.FirstTransformType) | Encap=$($sa.FirstCipherAlgorithm)/$($sa.FirstIntegrityAlgorithm)"
                }
            }
            else {
                Write-Log -Level "ERROR" -Message "No Quick Mode (ESP) SA found for $TestRemoteIP."
            }

            if ($mmSAs.Count -gt 0 -and $qmSAs.Count -gt 0) {
                Write-Log -Level "SUCCESS" -Message "Encrypted IKEv2 ESP host-to-host communication between $LocalIP and $TestRemoteIP is ACTIVE. Internet traffic remains normal."
                Write-Log -Level "INFO" -Message "To reset back to normal unencrypted networking anytime, run: powershell -ExecutionPolicy Bypass -File .\$($MyInvocation.MyCommand.Name) -Purge"
                exit 0
            }
            else {
                Write-Log -Level "ERROR" -Message "IKEv2 policies were applied locally, but SAs could NOT be established with $TestRemoteIP."
                Write-Log -Level "WARN" -Message "Check: (1) Peer $TestRemoteIP is configured, (2) Both hosts trust the same Root CA & Intermediate CA, (3) Firewall enabled on both hosts, (4) UDP 500/4500 and ESP allowed."
                Collect-IPsecDiagnostics -LocalIPAddress $LocalIP -TargetSubnet $RemoteSubnet -SelectedCert $MachineCert
                exit 2
            }
        }
    }
    else {
        Write-Log -Level "INFO" -Message "No test peer provided. IKEv2 ESP policies for $ruleLocalAddress <-> $RemoteSubnet and boot refresher are active; internet traffic remains normal."
        Write-Log -Level "INFO" -Message "To reset back to normal unencrypted networking anytime, run: powershell -ExecutionPolicy Bypass -File .\$($MyInvocation.MyCommand.Name) -Purge"
        exit 0
    }
}
catch {
    Write-ExceptionDetails -ErrorRecord $_ -Context "IKEv2 Connection Establishment and Verification"
    Collect-IPsecDiagnostics -LocalIPAddress $LocalIP -TargetSubnet $RemoteSubnet -SelectedCert $MachineCert
    exit 1
}

#endregion
