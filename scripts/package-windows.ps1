# SPDX-License-Identifier: AGPL-3.0-only
#Requires -Version 7.4
# Builds the offline desktop installer without starting the application or driver.
param(
    [string]$SignedHelper,
    [string]$SignerSha256,
    [switch]$Desktop,
    [switch]$Lab
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$root = [IO.Path]::GetFullPath("$PSScriptRoot/..")
$inputs = "$root/.local/windivert-pc11"
$packageVersion = (Select-String -LiteralPath "$root/Cargo.toml" -Pattern '^version = "(\d+\.\d+\.\d+(?:-beta\.\d+)?)"$').Matches.Groups[1].Value
if (!$packageVersion) { throw 'Invalid package version' }
# Keep the published inventory intact even when testing a same-version rebuild.
$target = if ($Lab) { "$root/.local/target/windows-lab/$packageVersion" } else { "$root/.local/target/$packageVersion" }
if ($Lab -and ($env:ROUTELEAP_UPDATE_REPO -or $env:ROUTELEAP_UPDATE_KEY)) {
    throw 'The offline lab must not configure an update feed'
}
$stage = "$target/desktop-payload"
$buildTarget = "$target/desktop"
$rawHelper = Join-Path $target 'RouteLeapService-desktop-unsigned.exe'
if ([bool]$env:ROUTELEAP_UPDATE_REPO -ne [bool]$env:ROUTELEAP_UPDATE_KEY) { throw 'Supply both ROUTELEAP_UPDATE_REPO and ROUTELEAP_UPDATE_KEY, or neither' }
if ($env:ROUTELEAP_UPDATE_REPO) {
    if ($env:ROUTELEAP_UPDATE_REPO -cnotmatch '\A(?!.*--)[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/RouteLeap\z') { throw 'Update repository must be owner/RouteLeap' }
    try { $updateKey = [Convert]::FromBase64String($env:ROUTELEAP_UPDATE_KEY) } catch { throw 'Update key must be base64-encoded Ed25519 public key bytes' }
    if ($updateKey.Length -ne 32 -or !($updateKey -ne 0) -or [Convert]::ToBase64String($updateKey) -cne $env:ROUTELEAP_UPDATE_KEY) { throw 'Update key must be canonical base64 for a nonzero 32-byte public key' }
}
if ([bool]$SignedHelper -ne [bool]$SignerSha256) { throw 'Supply both SignedHelper and SignerSha256, or neither' }
if ($SignedHelper -and [IO.Path]::GetFullPath($SignedHelper, $root) -eq $rawHelper) {
    throw 'SignedHelper must not be the unsigned handoff path'
}
$output = "$target/RouteLeap-Setup.exe"
Remove-Item Env:ROUTELEAP_PACKET_SHA256, Env:ROUTELEAP_PACKET_SIGNER -ErrorAction SilentlyContinue
Remove-Item Env:ROUTELEAP_DEV_PACKET_SHA256 -ErrorAction SilentlyContinue
$env:CARGO_HOME = "$root/.local/cargo"
$env:CARGO_NET_OFFLINE = 'true'
$env:TEMP = $env:TMP = "$root/.local/tmp"
$env:PATH = "$root/.local/rust/bin;$root/.tools/mingw64/bin;$env:PATH"
$env:ROUTELEAP_BUNDLE = $stage
$env:CARGO_BUILD_JOBS = '2'
foreach ($dir in $stage, $env:TEMP, "$root/out") { [void][IO.Directory]::CreateDirectory($dir) }
# The previous target used this same private staging directory.
foreach ($obsolete in 'RouteLeapPacket.exe', 'RouteLeapPacket.exe.sha256') {
    [IO.File]::Delete([IO.Path]::Combine($stage, $obsolete))
}
. "$PSScriptRoot/packet-signature.ps1"

function Assert-Digest([byte[]]$Bytes, [string]$Pin, [string]$Name) {
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)) -ne $Pin) {
        throw "Wrong SHA-256: $Name"
    }
}
function Read-Pinned([string]$Name, [string]$Pin) {
    $data = [IO.File]::ReadAllBytes("$inputs/$Name")
    Assert-Digest $data $Pin $Name
    return ,$data
}
function Read-Member([string]$Name) {
    $entry = $zip.GetEntry("WinDivert-2.2.2-A/$Name")
    if (!$entry -or !$entry.Length -or $entry.Length -gt 1MB) { throw "Invalid member: $Name" }
    $stream = $entry.Open()
    try {
        $data = [byte[]]::new($entry.Length)
        $stream.ReadExactly($data, 0, $data.Length)
        return ,$data
    } finally { $stream.Dispose() }
}
function Assert-X64([byte[]]$Bytes, [string]$Name) {
    $pe = [BitConverter]::ToInt32($Bytes, 60)
    if ([BitConverter]::ToUInt16($Bytes, 0) -ne 0x5a4d -or
        [BitConverter]::ToUInt32($Bytes, $pe) -ne 0x4550 -or
        [BitConverter]::ToUInt16($Bytes, $pe + 4) -ne 0x8664 -or
        [BitConverter]::ToUInt16($Bytes, $pe + 24) -ne 0x20b) { throw "Not x64 PE32+: $Name" }
}

# Extract from the exact bytes checked. Never unpack arbitrary paths, tools or x86 files.
$binary = Read-Pinned 'WinDivert-2.2.2-A.zip' '63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15'
$source = Read-Pinned 'WinDivert-2.2.2-Source.zip' '8e904fbeef2a6180ffc533e9b636afd14282af7510e421a9cb381d978302acd9'
$zip = [IO.Compression.ZipArchive]::new([IO.MemoryStream]::new($binary, $false))
try {
    $payload = [ordered]@{
        'WinDivert.dll' = Read-Member 'x64/WinDivert.dll'
        'WinDivert64.sys' = Read-Member 'x64/WinDivert64.sys'
        'WinDivert-LICENSE.txt' = Read-Member 'LICENSE'
        'WinDivert-README.txt' = Read-Member 'README'
        'WinDivert-2.2.2-Source.zip' = $source
        'RouteLeap-LICENSE.txt' = [IO.File]::ReadAllBytes("$root/LICENSE")
    }
} finally { $zip.Dispose() }
Assert-Digest $payload['WinDivert.dll'] 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2' 'DLL'
Assert-Digest $payload['WinDivert64.sys'] '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2' 'SYS'
foreach ($name in 'WinDivert.dll', 'WinDivert64.sys') { Assert-X64 $payload[$name] $name }

# The panel runs as the interactive user; only setup requests elevation.
function New-DesktopResources([string]$Version) {
    if ($Version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$') { throw 'Unsupported file version' }
    $numbers = "$($Matches[1]),$($Matches[2]),$($Matches[3]),0"
    $res = "$target/desktop-resources"
    [void][IO.Directory]::CreateDirectory($res)
    Push-Location $res
    try {
        & "$root/.local/rust/bin/rustc.exe" --edition 2024 "$root/scripts/windows-icon.rs" -o "$res/icon.exe"
        & "$res/icon.exe"
        $manifest = [IO.File]::ReadAllText("$root/scripts/desktop.manifest")
        if (!$manifest.Contains('level="asInvoker"')) { throw 'Panel execution level missing' }
        [IO.File]::WriteAllText("$res/panel.manifest", $manifest)
        [IO.File]::WriteAllText("$res/setup.manifest", $manifest.Replace('level="asInvoker"', 'level="requireAdministrator"'))
        foreach ($name in 'RouteLeap', 'RouteLeap-Setup', 'RouteLeapService', 'Uninstall') {
            $description = switch ($name) {
                'RouteLeap'        { 'RouteLeap' }
                'RouteLeap-Setup'  { 'RouteLeap Setup' }
                'RouteLeapService' { 'RouteLeap Service' }
                'Uninstall'        { 'RouteLeap Uninstaller' }
            }
            # SCM launches the service; it needs version metadata but no UI manifest.
            $ui = if ($name -ne 'RouteLeapService') {
                $manifestName = if ($name -eq 'RouteLeap-Setup') { 'setup.manifest' } else { 'panel.manifest' }
                "1 ICON `"RouteLeap.ico`"`n1 24 `"$manifestName`""
            }
            @"
$ui
1 VERSIONINFO
FILEVERSION $numbers
PRODUCTVERSION $numbers
FILEOS 0x40004
FILETYPE 1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "FileDescription", "$description\0"
      VALUE "FileVersion", "$Version\0"
      VALUE "OriginalFilename", "$name.exe\0"
      VALUE "ProductName", "RouteLeap\0"
      VALUE "ProductVersion", "$Version\0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"@ | Set-Content -Encoding ascii "$name.rc"
            & "$root/.tools/mingw64/bin/windres.exe" -F pe-x86-64 -O coff -i "$name.rc" -o "$name.o"
            # Cargo fingerprints link arguments, not the contents of an object.
            $hash = (Get-FileHash "$name.o" -Algorithm SHA256).Hash
            $dest = "$res/$name-$hash.o"
            Move-Item "$name.o" $dest -Force
            "-Clink-arg=$dest"
        }
    } finally { Pop-Location }
}
$previousFlags = $env:CARGO_ENCODED_RUSTFLAGS
Push-Location $root
try {
    # Strip build locations from dependency panic sites as well.
    $flags = if ($previousFlags) {
        @($previousFlags)
    } elseif ($env:RUSTFLAGS) {
        @($env:RUSTFLAGS -split '\s+' | Where-Object { $_ })
    } else { @() }
    $env:CARGO_ENCODED_RUSTFLAGS = (@($flags) + @(
        "--remap-path-prefix=$root=/routeleap"
        "--remap-path-prefix=$($root.Replace('\','/'))=/routeleap"
        "--remap-path-prefix=$env:CARGO_HOME=/cargo"
    )) -join [char]31
    $featureFlags = @('--no-default-features', '--features', 'desktop')
    $metadata = & "$root/.local/rust/bin/cargo.exe" metadata --format-version 1 @featureFlags --locked --offline --filter-platform x86_64-pc-windows-gnu | ConvertFrom-Json
    $version = ($metadata.packages | Where-Object { $_.id -in $metadata.workspace_members }).version
    if ($version -cne $packageVersion) { throw 'Cargo package version mismatch' }
    $panelRes, $setupRes, $serviceRes, $uninstallRes = New-DesktopResources $version
    $notices = [Text.StringBuilder]::new()
    [void]$notices.AppendLine('WinDivert 2.2.2-A (x64) | LGPLv3 or GPLv2').AppendLine('Copyright © Basil 2011-2022').AppendLine('Upstream: https://github.com/basil00/WinDivert').AppendLine('Bundled: WinDivert-LICENSE.txt, WinDivert-README.txt, WinDivert-2.2.2-Source.zip').AppendLine()
    [void]$notices.AppendLine('Public Suffix List | MPL-2.0 (Mozilla and contributors)').AppendLine('Source and license: https://publicsuffix.org/list/public_suffix_list.dat / https://mozilla.org/MPL/2.0/').AppendLine('Modified offline ASCII snapshot supplied in src/public-suffixes.txt.').AppendLine()
    foreach ($pkg in ($metadata.packages | Sort-Object name,version)) {
        if ($pkg.id -in $metadata.workspace_members) { continue }
        [void]$notices.AppendLine("$($pkg.name) $($pkg.version) | $($pkg.license)")
        $dir = [IO.Path]::GetDirectoryName($pkg.manifest_path)
        $files = @([IO.Directory]::GetFiles($dir) | Where-Object {
            [IO.Path]::GetFileName($_).ToUpperInvariant() -cmatch '^(LICENSE|LICENCE|COPYING|UNLICENSE|NOTICE|COPYRIGHT)'
        } | Sort-Object)
        # The crate archive omits its upstream LICENSE.md at revision 051c9d47.
        if ($pkg.name -eq 'boringtun' -and $pkg.version -eq '0.7.1') {
            $files = @("$PSScriptRoot/boringtun-LICENSE.txt")
        }
        if (!$files.Count) { throw "Missing redistribution notice: $($pkg.name)" }
        foreach ($file in $files) {
            [void]$notices.AppendLine([IO.File]::ReadAllText($file)).AppendLine()
        }
    }
    $payload['ThirdPartyNotices.txt'] = [Text.Encoding]::UTF8.GetBytes($notices.ToString())
    & "$root/.local/rust/bin/cargo.exe" rustc --bin routeleap-packet --locked --release --offline @featureFlags --target-dir $buildTarget -- $serviceRes
    $unsigned = [IO.File]::ReadAllBytes("$buildTarget/release/routeleap-packet.exe")
    Assert-X64 $unsigned 'unsigned packet helper'
    [IO.File]::WriteAllBytes($rawHelper, $unsigned)
    if ($SignedHelper) {
        $verified = Read-VerifiedPacketHelper $SignedHelper $SignerSha256 $unsigned
    } else {
        # Private build: pin the exact helper without installing a trust root.
        $verified = @{ Bytes=$unsigned; SHA256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($unsigned)); Signer=$null }
    }
    $payload['RouteLeapService.exe'] = $verified.Bytes
    $env:ROUTELEAP_PACKET_SHA256 = $verified.SHA256
    $env:ROUTELEAP_PACKET_SIGNER = $verified.Signer
    $env:ROUTELEAP_DEV_PACKET_SHA256 = $verified.SHA256
    $panelBin = 'routeleap-desktop'
    $flags = @('--release', '--locked', '--offline', '--bin', $panelBin) + $featureFlags
    & "$root/.local/rust/bin/cargo.exe" rustc @flags --target-dir $buildTarget -- $panelRes
    $payload['RouteLeap.exe'] = [IO.File]::ReadAllBytes("$buildTarget/release/$panelBin.exe")
    Assert-X64 $payload['RouteLeap.exe'] 'panel'
    & "$root/.local/rust/bin/cargo.exe" rustc --bin routeleap-uninstall --locked --release --offline @featureFlags --target-dir $buildTarget -- -Dwarnings $uninstallRes
    $payload['Uninstall.exe'] = [IO.File]::ReadAllBytes("$buildTarget/release/routeleap-uninstall.exe")
    Assert-X64 $payload['Uninstall.exe'] 'uninstall launcher'
    foreach ($item in $payload.GetEnumerator()) {
        [IO.File]::WriteAllBytes("$stage/$($item.Key)", $item.Value)
        [IO.File]::WriteAllBytes("$stage/$($item.Key).sha256", [Security.Cryptography.SHA256]::HashData($item.Value))
    }
    # Separate target tree: never replace the normal panel with a self-embedding build.
    $setupTarget = "$target/desktop-setup"
    & "$root/.local/rust/bin/cargo.exe" rustc @flags --target-dir $setupTarget -- --cfg routeleap_setup -Dwarnings $setupRes
    foreach ($path in "$stage/RouteLeapService.exe", "$stage/RouteLeap.exe", "$stage/Uninstall.exe", "$setupTarget/release/$panelBin.exe") {
        $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
        if ($info.ProductVersion -cne $version -or $info.FileVersion -cne $version) {
            throw "Version resource mismatch: $([IO.Path]::GetFileName($path))"
        }
    }
    $image = [IO.File]::ReadAllBytes("$setupTarget/release/$panelBin.exe")
    Assert-X64 $image 'setup'
    # Latin-1 is a one-to-one byte mapping, including NUL. Compare ordinally.
    $contents = [Text.Encoding]::Latin1.GetString($image)
    foreach ($item in $payload.GetEnumerator()) {
        if (!$contents.Contains([Text.Encoding]::Latin1.GetString($item.Value), [StringComparison]::Ordinal)) {
            throw "Linked payload missing or altered: $($item.Key)"
        }
    }
    $paths = $contents.Replace("`0",'').Replace('/','\')
    if ($paths.Contains($root, [StringComparison]::OrdinalIgnoreCase) -or
        $paths -match '(?i)[a-z]:\\(?:users|documents and settings)\\') {
        throw 'Desktop package contains a local build path'
    }
    [IO.File]::WriteAllBytes($output, $image)
    "Helper SHA-256: $($verified.SHA256); signer SHA-256: $($verified.Signer)"
    "Desktop x64 unsigned setup: $($image.Length) bytes, $($payload.Count) payloads; SHA-256: $([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($image)))"
} finally {
    Remove-Item Env:ROUTELEAP_PACKET_SHA256, Env:ROUTELEAP_PACKET_SIGNER -ErrorAction SilentlyContinue
    Remove-Item Env:ROUTELEAP_DEV_PACKET_SHA256 -ErrorAction SilentlyContinue
    if ($null -eq $previousFlags) {
        Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue
    } else {
        $env:CARGO_ENCODED_RUSTFLAGS = $previousFlags
    }
    Pop-Location
}
