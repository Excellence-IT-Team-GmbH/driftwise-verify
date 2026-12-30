<#
.SYNOPSIS
    Prueft ein Paket des lokalen Agenten von Driftwise vor der Einrichtung. / Checks a Driftwise local agent package before setup.
.DESCRIPTION
    Dieses Skript kommt nicht vom Driftwise-Server. So faellt ein manipuliertes Paket auch dann auf, wenn der Server selbst betroffen waere.
    Der oeffentliche Schluessel der Agent-Pakete steht fest im Skript (Fingerabdruck in README.md). Geprueft wird:
      1. Signatur der Pruefsummendatei (<Paket>.zip.sha256.sig) mit diesem Schluessel (RSA PKCS#1 v1.5, SHA-256),
      2. Inhalt der Pruefsummendatei und SHA-256 des Pakets,
      3. Schluessel im Paket: Die Selbstaktualisierung des Agenten vertraut spaeter genau den Schluesseln, die dieses Skript kennt.
    Aeltere Pakete (bis 2.77.1) tragen diese Signatur noch nicht: Angenommen werden nur die im Skript fest eingetragenen (SHA-256).
    Laeuft unter Windows PowerShell 5.1 und PowerShell 7, aendert nichts.

    This script does not come from the Driftwise server, so a tampered package is detected even if the server itself were affected.
    It checks the signature, the SHA-256 and the keys inside the package. It changes nothing.
.PARAMETER Path
    Das Paket driftwise-agent-<Version>.zip; .sha256 und .sha256.sig liegen daneben (Driftwise: Tenant > Lokaler Agent).
    The package; the .sha256 and .sha256.sig files are next to it (Driftwise: Tenant > Local agent).
.EXAMPLE
    .\Test-M365AgentPackage.ps1 -Path .\driftwise-agent-2.82.16.zip
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [string]$SumPath,
    [string]$SignaturePath
)
$ErrorActionPreference = 'Stop'

# Oeffentliche Schluessel der Agent-Pakete. Bei einem Schluesselwechsel stehen hier voruebergehend der bisherige und der neue.
# Fingerabdruck: SHA256:qTy8Zv0s/j7VzG+IokXEHs5WMP7no0xsfHH9BaiCACQ
$script:AgentKeys = @(
    'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC+t0oIsEcwrd3yBaBML7fU+LTFJ1OGQLqVu8i2lR2866m9nq3hN2oKqbz1H66yAY7su6fDUHK1b8QYxb8UBmnqi+e31yUUrGTet2nXanLY+de+3R+vQJZFEQtEiD7ER3ST+Xzkvc3UuwICLudegeO5uWrl5226g02oNp6g0TM6azQ72ZXnKpkVDjt+K0V02dRfKJD46bRho8WIj6B9eRGr2ZbJSrN2Mn+9RwHLrnqAqyLI9bpouf6h7UG2jQWViegxrseaaFCA/6VXt9BLOH/PDpvxGH1HwTaT3o8N6FLeArqZBt7FMhdqK2GhtaZ4vsYWkLy8u/aUh1/+2lYQgLmiShLRWvkgSYCHfzIEy0J3ZB8w0hkLS094h4LL4GL4XWOil+Nn5Ma0WGbuc8yzz1/fq1YKauL4420W1+9ZTwxWqgJm/m2hIMvcdAqupw5LLbVAHnuIXLVIrzylQiDX6qZtmGtZRARONs/88A6u2724XxFwDO1wAan40hNI0jUx/NU='
)
# Release-Schluessel des Herstellers; liegt als M365ReleaseKey.psd1 im Paket. Mit ihm signierte Pakete nimmt dieses Skript NICHT an.
# Fingerabdruck: SHA256:DIT+hX/qoO3uU53kOmuogJ/P3kXHihwPaBfjTvQF8iY
$script:ReleaseKey = 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7JXJjW4ahsQQ33nIG+LaMDWJG2Ft5a6kuUEpGfWPWGQvhL2Li2jlEqmeq/mkcSOvvK8sKqLbp2E1yN+JEEJQzSk32zByN8PRgZFJQ5vg5HZ4BpfvfQQ9u8A6x9+RQ0veaLB7UYWoM8cUNpft1G19RbxuFRyudGOP2doVafzB7VuTPv8lwKzsSo2KkrLC0mvP2M0J2YwCy0qZdEHhqgkF3QAtPaUYnv4ydOIOKE2q8BlTZXaZ/QtjDHcplC/Ahvm/q8vRg8ml0eqiqFQfi5dcwJsxWGUJnkw5NCPFHMtJkym0cYHi1Tpk4VEq7EhPkx8qEiKjyY9Ch7+8nfjPllMw9tTezJDIjqaz37uMFmudqGMk1eVjP1u3TcarneaF7EdTB14VH5OcjowoaqEtmSb33jF7/hH3XUmrUJwLXemGDvFCkPMchjUl8D8fB0rFXAg1FQEciHNRzlZq4jbNX9y3GzSRlPmhzwZjrAR3GNBTxnHqgyoksdjZycaktpsh6SCk='
# Aeltere Pakete tragen noch nicht die Signatur mit dem Schluessel der Agent-Pakete. Angenommen werden nur genau diese (SHA-256 des Pakets).
# Die Liste ist abgeschlossen: ab 2.77.2 gilt allein der Schluessel der Agent-Pakete.
$script:PinnedUntil = [version]'2.77.1'
$script:Pinned = @{
    '2.75.0' = 'f117f86ec128b1808d2571f126da3355d405b344e2b4240bd76e69cf38ea9f3b'
    '2.75.1' = '4773fddae1fc805fe72d4b19a113d329116b8512bb53240b44859b3df2255b3f'
    '2.76.0' = '57b44af090074ec2710e0ca058b4ed3e40de70e8958ab5c09ca6e5d4ef636b62'
    '2.77.0' = 'ec0d60041b76282a696500cf8921f92d6f1eabd12381f9278edc75f8e48755d2'
    '2.77.1' = '8e7e2d8bc2836ae7ec2fcaf09f1b732ff6afb6c30cb3b1b4364a7d812bbc0ad5'
}

function Stop-Check([string]$German, [string]$English) {
    throw "NICHT EINRICHTEN: $German`nDO NOT INSTALL: $English"
}

function Read-SshField([byte[]]$Data, [ref]$Pos) {
    $p = $Pos.Value
    if ($p + 4 -gt $Data.Length) { throw 'Schluessel: ungueltiges Format.' }
    $len = ([int]$Data[$p] -shl 24) -bor ([int]$Data[$p + 1] -shl 16) -bor ([int]$Data[$p + 2] -shl 8) -bor [int]$Data[$p + 3]
    if ($len -lt 0 -or $p + 4 + $len -gt $Data.Length) { throw 'Schluessel: ungueltiges Format.' }
    $Pos.Value = $p + 4 + $len
    $out = New-Object byte[] $len
    if ($len) { [Array]::Copy($Data, $p + 4, $out, 0, $len) }
    , $out
}

function ConvertFrom-SshRsaKey([string]$Key) {
    $parts = @("$Key".Trim() -split '\s+')
    if ($parts.Count -lt 2 -or $parts[0] -ne 'ssh-rsa') { throw 'Schluessel: erwartet wird "ssh-rsa AAAA...".' }
    $blob = [Convert]::FromBase64String($parts[1])
    $pos = 0
    if ([Text.Encoding]::ASCII.GetString((Read-SshField $blob ([ref]$pos))) -ne 'ssh-rsa') { throw 'Schluessel: ungueltiges Format.' }
    $e = Read-SshField $blob ([ref]$pos)
    $n = Read-SshField $blob ([ref]$pos)
    $trim = { param([byte[]]$b) $i = 0; while ($i -lt $b.Length - 1 -and $b[$i] -eq 0) { $i++ }; , ([byte[]]$b[$i..($b.Length - 1)]) }
    $r = New-Object System.Security.Cryptography.RSAParameters
    $r.Exponent = & $trim $e
    $r.Modulus = & $trim $n
    if ($r.Modulus.Length * 8 -lt 2048) { throw 'Schluessel: mindestens 2048 Bit erforderlich.' }
    $r
}

function Get-SshFingerprint([string]$Key) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { 'SHA256:' + [Convert]::ToBase64String($sha.ComputeHash([Convert]::FromBase64String((@("$Key".Trim() -split '\s+'))[1]))).TrimEnd('=') }
    finally { $sha.Dispose() }
}

function Test-Signature([byte[]]$Data, [byte[]]$Signature, [string]$Key) {
    $rsa = if ($PSVersionTable.PSEdition -eq 'Desktop') { New-Object System.Security.Cryptography.RSACng } else { [System.Security.Cryptography.RSA]::Create() }
    try {
        $rsa.ImportParameters((ConvertFrom-SshRsaKey $Key))
        $rsa.VerifyData($Data, $Signature, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    }
    finally { $rsa.Dispose() }
}

function Get-PackageKey($Archive, [string]$Name) {
    # Schluessel aus <Name> im Paket ohne Kommentar; '' = Datei fehlt, ist doppelt oder enthaelt nicht genau einen Schluessel.
    $entry = @($Archive.Entries | Where-Object { ($_.FullName.Replace('\', '/') -split '/')[-1] -eq $Name })
    if ($entry.Count -ne 1) { return '' }
    $reader = New-Object IO.StreamReader($entry[0].Open())
    try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
    if ([regex]::Matches($text, '(?im)^[^#\r\n]*PublicKey').Count -ne 1) { return '' }
    [regex]::Match($text, "(?m)^\s*PublicKey\s*=\s*'(ssh-rsa [A-Za-z0-9+/=]+)(?: [^'\r\n]*)?'").Groups[1].Value
}

$zipFile = (Resolve-Path -LiteralPath $Path).ProviderPath
if (-not $SumPath) { $SumPath = "$zipFile.sha256" }
if (-not $SignaturePath) { $SignaturePath = "$zipFile.sha256.sig" }
foreach ($f in $SumPath, $SignaturePath) {
    if (-not (Test-Path -LiteralPath $f)) { throw "Datei fehlt: $f (in Driftwise unter Tenant > Lokaler Agent herunterladen).`nFile missing: $f (download it in Driftwise under Tenant > Local agent)." }
}

# 1. Version und SHA-256 aus der Pruefsummendatei
$sumBytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $SumPath).ProviderPath)
$m = [regex]::Match([Text.Encoding]::ASCII.GetString($sumBytes), '^([0-9a-f]{64})  (driftwise-agent-(\d{1,4}\.\d{1,4}\.\d{1,6})\.zip)\r?\n?$')
if (-not $m.Success) { Stop-Check 'Die Pruefsummendatei hat ein unbekanntes Format.' 'The checksum file has an unknown format.' }
$version = $m.Groups[3].Value
$hash = (Get-FileHash -LiteralPath $zipFile -Algorithm SHA256).Hash.ToLowerInvariant()
if ($hash -ne $m.Groups[1].Value) { Stop-Check "SHA-256 des Pakets ($hash) passt nicht zur Pruefsummendatei." "The SHA-256 of the package ($hash) does not match the checksum file." }

if ([version]$version -le $script:PinnedUntil) {
    # 2a. Aelteres Paket: nur die fest eingetragenen Pakete, unabhaengig von jeder Signatur
    if (-not $script:Pinned.ContainsKey($version) -or $script:Pinned[$version] -cne $hash) {
        Stop-Check "Dieses Paket der aelteren Version $version ist nicht bekannt. Bitte in Driftwise ein aktuelles Paket herunterladen." "This package of the older version $version is not known. Please download a current package in Driftwise."
    }
    Write-Host "Paket in Ordnung / Package is valid: $($m.Groups[2].Value), Version $version`nSHA-256: $hash" -ForegroundColor Green
    return
}

# 2b. Signatur der Pruefsummendatei, nur mit dem Schluessel der Agent-Pakete
try { $sig = [Convert]::FromBase64String([IO.File]::ReadAllText((Resolve-Path -LiteralPath $SignaturePath).ProviderPath).Trim()) }
catch { Stop-Check 'Die Signaturdatei ist nicht lesbar.' 'The signature file cannot be read.' }
$used = @($script:AgentKeys | Where-Object { Test-Signature $sumBytes $sig $_ })[0]
if (-not $used) { Stop-Check 'Die Signatur der Pruefsumme passt nicht zum Schluessel der Agent-Pakete.' 'The signature of the checksum does not match the key of the agent packages.' }

# 3. Schluessel im Paket: nur solche, die dieses Skript kennt
Add-Type -AssemblyName System.IO.Compression.FileSystem
$za = [IO.Compression.ZipFile]::OpenRead($zipFile)
try { $packageAgentKey = Get-PackageKey $za 'M365AgentKey.psd1'; $packageReleaseKey = Get-PackageKey $za 'M365ReleaseKey.psd1' }
finally { $za.Dispose() }
if ($script:AgentKeys -cnotcontains $packageAgentKey) {
    Stop-Check 'Der Schluessel der Agent-Pakete im Paket (M365AgentKey.psd1) fehlt oder ist unbekannt. Bitte zuerst die aktuelle Fassung dieses Pruefskripts laden.' 'The agent package key inside the package (M365AgentKey.psd1) is missing or unknown. Please get the current version of this script first.'
}
if ($packageReleaseKey -cne $script:ReleaseKey) { Stop-Check 'Die Datei M365ReleaseKey.psd1 im Paket fehlt oder enthaelt einen unbekannten Schluessel.' 'The file M365ReleaseKey.psd1 inside the package is missing or contains an unknown key.' }
Write-Host "Paket in Ordnung / Package is valid: $($m.Groups[2].Value), Version $version`nSchluessel / Key: $(Get-SshFingerprint $used)" -ForegroundColor Green
