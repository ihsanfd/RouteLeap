// SPDX-License-Identifier: AGPL-3.0-only
//! Guardian-owned, tagged NRPT rules for the isolated selective trial.
use std::{
    ffi::OsString,
    io,
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
}
#[link(name = "dnsapi")]
unsafe extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

const REMOVE: &str = r#"
$ErrorActionPreference='Stop'
$p=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'WindowsPowerShell\v1.0\Modules\DnsClient\DnsClient.psd1')
Import-Module -Name $p
function Owned { Get-DnsClientNrptRule | Where-Object { $_.Comment -like 'RouteLeap-Temp-*' } }
$rules=@(Owned)
$devNames=@('www.mozilla.org','www.microsoft.com','www.cloudflare.com','www.iana.org')
# Accept the complete legacy dev inventory for rollback only, never for installation.
function Test-LegacyInventory([string[]]$Entries) {
    if ($Entries.Count -ne 7 -or @($Entries -cnotmatch '\A[a-z.]+\z').Count) { return $false }
    [Array]::Sort($Entries,[StringComparer]::Ordinal)
    $bytes=[Text.Encoding]::ASCII.GetBytes([string]::Join([char]0,$Entries))
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') -ceq 'C60EF34D5A579D190AC2173329027D5D870FD451BAD82D8D7F13E3D86CD4F185'
    } finally { $sha.Dispose() }
}
foreach ($rule in $rules) {
    $names=@($rule.Namespace)
    $servers=@($rule.NameServers)
    $validServers=$servers.Count -eq 1 -and $servers[0] -ceq '127.0.0.1'
    $auto=$rule.Comment -ceq 'RouteLeap-Temp-auto-root' -and
        $names.Count -eq 1 -and $names[0] -ceq '.'
    $dev=$rule.Comment -ceq 'RouteLeap-Temp-dev-live' -and (
        ($names.Count -eq $devNames.Count -and
         @(Compare-Object -ReferenceObject $devNames -DifferenceObject $names -CaseSensitive).Count -eq 0) -or
        (Test-LegacyInventory $names))
    if (-not $validServers -or -not ($auto -or $dev)) {
        throw 'Unrecognized RouteLeap-tagged NRPT rule; refusing removal'
    }
}
foreach ($rule in $rules) { Remove-DnsClientNrptRule -Name $rule.Name -Force }
if (@(Owned).Count) { throw 'NRPT rollback incomplete' }
"#;
const INSTALL_AUTO: &str = r#"
$ErrorActionPreference='Stop'
$p=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'WindowsPowerShell\v1.0\Modules\DnsClient\DnsClient.psd1')
Import-Module -Name $p
function Check-Namespaces($rules, $allowRoot) {
    foreach ($rule in $rules) {
        $names=@($rule.Namespace)
        if ($names.Count -eq 0 -or @($names | Where-Object {
            $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) -or
            $_ -cne $_.Trim() -or ($_ -match '^[.*]+$' -and $_ -cne '.')
        }).Count) {
            throw 'Malformed or ambiguous NRPT namespace'
        }
        if (@($names | Where-Object { $_ -ceq '.' }).Count -and
            (-not $allowRoot -or $names.Count -ne 1)) {
            throw 'Conflicting NRPT root'
        }
    }
}
function Snapshot($rules) {
    foreach ($rule in $rules) {
        # Compare all exposed policy properties, not just servers: DNSSEC and
        # other enterprise settings must remain effective as well.
        $properties=[ordered]@{}
        # Exclude CIM transport metadata, which includes provider objects and
        # changes between reads. A policy snapshot contains only rule fields.
        $fields=if ($rule -is [Microsoft.Management.Infrastructure.CimInstance]) {
            $rule.CimInstanceProperties
        } else { $rule.PSObject.Properties }
        foreach ($property in @($fields | Sort-Object Name)) {
            $properties[$property.Name]=$property.Value
        }
        ConvertTo-Json -InputObject $properties -Depth 20 -Compress
    }
}
$local=@(Get-DnsClientNrptRule)
$before=@(Get-DnsClientNrptPolicy -Effective)
Check-Namespaces ($local + $before) $false
$baseline=@(Snapshot $before)
Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment 'RouteLeap-Temp-auto-root' | Out-Null
$rules=@(Get-DnsClientNrptRule | Where-Object { $_.Comment -like 'RouteLeap-Temp-*' })
if ($rules.Count -ne 1 -or $rules[0].Comment -cne 'RouteLeap-Temp-auto-root' -or
    @($rules[0].Namespace).Count -ne 1 -or @($rules[0].Namespace)[0] -cne '.' -or
    @($rules[0].NameServers).Count -ne 1 -or @($rules[0].NameServers)[0] -cne '127.0.0.1') {
    throw 'NRPT installation incomplete'
}
$after=@(Get-DnsClientNrptPolicy -Effective)
Check-Namespaces $after $true
$roots=@($after | Where-Object { @($_.Namespace) -ccontains '.' })
if ($roots.Count -ne 1 -or @($roots[0].Namespace).Count -ne 1 -or
    @($roots[0].NameServers).Count -ne 1 -or @($roots[0].NameServers)[0] -cne '127.0.0.1') {
    throw 'Effective NRPT root not installed'
}
$remaining=@(Snapshot @($after | Where-Object { @($_.Namespace) -cnotcontains '.' }))
$baseline=@($baseline | Sort-Object -CaseSensitive)
$remaining=@($remaining | Sort-Object -CaseSensitive)
if ($baseline.Count -ne $remaining.Count) { throw 'Effective NRPT policies changed' }
for ($i=0; $i -lt $baseline.Count; $i++) {
    if ($baseline[$i] -cne $remaining[$i]) { throw 'Effective NRPT policies changed' }
}
"#;
const INSTALL: &str = r#"
Add-DnsClientNrptRule -Namespace $devNames -NameServers '127.0.0.1' -Comment 'RouteLeap-Temp-dev-live'
$rules=@(Owned)
if ($rules.Count -ne 1 -or $rules[0].Namespace.Count -ne $devNames.Count) { throw 'NRPT installation incomplete' }
"#;

fn system_dir() -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 32768];
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..len])))
}

fn command(script: &str, timeout: Duration) -> io::Result<()> {
    let result = run(script, timeout);
    let flushed = unsafe { DnsFlushResolverCache() } != 0;
    result.and(if flushed { Ok(()) } else { Err(io::Error::other("DNS cache flush failed")) })
}

// Do not repeat a failed mutation in the background. A repaired installation
// or a restarted SCM service can independently restore a clean state.
#[cfg(feature = "desktop")]
pub(super) fn require_clear() -> io::Result<()> {
    run(r#"
$ErrorActionPreference='Stop'
$p=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'WindowsPowerShell\v1.0\Modules\DnsClient\DnsClient.psd1')
Import-Module -Name $p
if (@(Get-DnsClientNrptRule | Where-Object { $_.Comment -like 'RouteLeap-Temp-*' }).Count) { exit 1 }
"#, Duration::from_secs(5))
}

fn run(script: &str, timeout: Duration) -> io::Result<()> {
    let system = system_dir()?;
    let executable = system.join(r"WindowsPowerShell\v1.0\powershell.exe");
    let modules = system.join(r"WindowsPowerShell\v1.0\Modules");
    let mut child = Command::new(executable)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .current_dir(&system)
        .env("PSModulePath", modules)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                break if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("NRPT command failed"))
                };
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(io::ErrorKind::TimedOut.into());
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(error);
            }
        }
    }
}

pub(super) fn repair() -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND},
        System::Threading::OpenEventW,
    };
    // The worker's global lock is held by our caller. Refuse to race a
    // guardian that is still draining after the worker has exited.
    let guardian = unsafe {
        OpenEventW(0x0010_0000, 0, windows_sys::w!(r"Global\RouteLeap.Packet.NrptActive"))
    };
    if !guardian.is_null() {
        unsafe { CloseHandle(guardian) };
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "NRPT guardian busy"));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_FILE_NOT_FOUND as i32) {
        return Err(error);
    }
    command(REMOVE, Duration::from_secs(15))
}

pub(super) struct Rules(bool);
impl Rules {
    pub(super) fn install_auto(timeout: Duration) -> io::Result<Self> {
        let rules = Self(true);
        command(&format!("{REMOVE}{INSTALL_AUTO}"), timeout)?;
        Ok(rules)
    }

    pub(super) fn install(timeout: Duration) -> io::Result<Self> {
        // Arm rollback before the first command: even a failed or interrupted
        // installation can have created some rules.
        let rules = Self(true);
        command(&format!("{REMOVE}{INSTALL}"), timeout)?;
        Ok(rules)
    }
    pub(super) fn cleanup(&mut self) -> io::Result<()> {
        if self.0 {
            command(REMOVE, Duration::from_secs(15))?;
            self.0 = false;
        }
        Ok(())
    }
}
impl Drop for Rules {
    fn drop(&mut self) {
        if self.0 {
            let _ = self.cleanup();
        }
    }
}
