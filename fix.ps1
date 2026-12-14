$p = (Resolve-Path '.\WindowsIpsec.ps1').Path
$c = Get-Content -LiteralPath $p -Raw

if ($c -notmatch '\$prevEap') {
    $c = $c.Replace(
        '$bootOut = & $stepExe ca bootstrap --ca-url $TargetCaUrl --fingerprint $cleanFp --force 2>&1',
        '$prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"; try { $bootOut = & $stepExe ca bootstrap --ca-url $TargetCaUrl --fingerprint $cleanFp --force 2>&1 } finally { $ErrorActionPreference = $prevEap }'
    )
    $c = $c.Replace(
        '$signOut = & $stepExe ca sign --ca-url $TargetCaUrl --root $bootRoot --token $TargetToken $csrPath $chainPath 2>&1',
        '$prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"; try { $signOut = & $stepExe ca sign --ca-url $TargetCaUrl --root $bootRoot --token $TargetToken $csrPath $chainPath 2>&1 } finally { $ErrorActionPreference = $prevEap }'
    )
}
$c = $c.Replace(
    'certreq.exe -q -f -accept $leafPath',
    'certreq.exe -accept -machine $leafPath'
)

[System.IO.File]::WriteAllText($p, $c, (New-Object System.Text.UTF8Encoding($false)))

$errs = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$errs)
"Parse errors: $($errs.Count)"
Select-String -Path $p -Pattern 'prevEap|certreq\.exe -accept'