// SPDX-License-Identifier: AGPL-3.0-only
//! Guardian-owned, tagged NRPT rules for the isolated selective trial.
use std::{
    ffi::OsString,
    io,
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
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

const CLIENT: &str = r#"
$ErrorActionPreference='Stop'
$p=[IO.Path]::Combine([Environment]::GetFolderPath('System'),'WindowsPowerShell\v1.0\Modules\DnsClient\DnsClient.psd1')
Import-Module -Name $p
function Owned { Get-DnsClientNrptRule | Where-Object { $_.Comment -like 'RouteLeap-Temp-*' } }
"#;
const INVENTORY: &str = r#"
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
function Loopback($rule) {
    $servers=@($rule.NameServers)
    $servers.Count -eq 1 -and $servers[0] -ceq '127.0.0.1'
}
function Root($rule) {
    $names=@($rule.Namespace)
    $names.Count -eq 1 -and $names[0] -ceq '.' -and (Loopback $rule)
}
function Effective-Loopback { @(Get-DnsClientNrptPolicy -Effective | Where-Object { Root $_ }) }
function Recognized($rule) {
    if ([string]::IsNullOrWhiteSpace($rule.Name) -or
        [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($rule.Name)) { return $false }
    if ($rule.Comment -cmatch '\ARouteLeap-Temp-auto-root(?:-[0-9a-f]{32})?\z') {
        return (Root $rule)
    }
    $names=@($rule.Namespace)
    $rule.Comment -cmatch '\ARouteLeap-Temp-dev-live(?:-[0-9a-f]{32})?\z' -and (Loopback $rule) -and (
        ($names.Count -eq $devNames.Count -and
         @(Compare-Object -ReferenceObject $devNames -DifferenceObject $names -CaseSensitive).Count -eq 0) -or
        ($rule.Comment -ceq 'RouteLeap-Temp-dev-live' -and (Test-LegacyInventory $names)))
}
function Select-Rollback($inventory, $tag) {
    $rules=@($inventory | Where-Object {
        $_.Comment -like 'RouteLeap-Temp-*' -and (!$tag -or $_.Comment -ceq $tag)
    })
    if ($tag -and $rules.Count -gt 1) { throw 'Duplicate NRPT session' }
    foreach ($rule in $rules) {
        if (!(Recognized $rule)) { throw 'Unrecognized RouteLeap-tagged NRPT rule' }
        if (@($rules | Where-Object { $_.Comment -ceq $rule.Comment }).Count -ne 1 -or
            @($rules | Where-Object { $_.Name -ceq $rule.Name }).Count -ne 1) {
            throw 'Duplicate NRPT ownership'
        }
    }
    $rules
}
"#;

// An active guardian selects its exact nonce, never another session's tags.
// Offline repair (no $tag) runs only under the worker lock with no guardian.
const REMOVE: &str = r#"
function Selected { Select-Rollback @(Owned) $tag }
function Remove-Selected {
    $rules=@(Selected)
    $changed=$false
    try {
        foreach ($rule in $rules) {
            $current=@(Selected | Where-Object { $_.Name -ceq $rule.Name })
            if ($current.Count -ne 1 -or $current[0].Comment -cne $rule.Comment -or
                !(Recognized $current[0])) { throw 'NRPT ownership changed' }
            Remove-DnsClientNrptRule -Name $current[0].Name -Force
            $changed=$true
        }
        if (@(Selected).Count) { throw 'NRPT rollback incomplete' }
        # Never reissue deletion while the effective view is catching up.
        $deadline=[Diagnostics.Stopwatch]::StartNew()
        while (@(Effective-Loopback).Count) {
            if ($deadline.ElapsedMilliseconds -ge $effectiveWaitMs) { throw 'Ambiguous effective loopback root remains' }
            Start-Sleep -Milliseconds 100
        }
        if (@(Selected).Count) { throw 'NRPT ownership changed during release' }
    } finally {
        # Preserve the existing post-mutation refresh, after policy convergence.
        # An inspection or a repeated cleanup must not flush the machine cache.
        if ($changed) { Clear-DnsClientCache }
    }
    return $changed
}
"#;

const INSTALL_AUTO: &str = r#"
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
if (@($local | Where-Object { $_.Comment -like 'RouteLeap-Temp-*' }).Count) { throw 'NRPT busy' }
$before=@(Get-DnsClientNrptPolicy -Effective)
Check-Namespaces ($local + $before) $false
$baseline=@(Snapshot $before)
$stop=[Threading.EventWaitHandle]::OpenExisting('Global\RouteLeap.Packet.EmergencyStop')
try {
    if ($stop.WaitOne(0)) { throw 'Stopping' }
    Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment $tag | Out-Null
} finally { $stop.Dispose() }
$rules=@(Owned)
if ($rules.Count -ne 1 -or $rules[0].Comment -cne $tag -or !(Recognized $rules[0])) {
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
if (@(Owned).Count) { throw 'NRPT busy' }
Add-DnsClientNrptRule -Namespace $devNames -NameServers '127.0.0.1' -Comment $tag | Out-Null
$rules=@(Owned)
if ($rules.Count -ne 1 -or $rules[0].Comment -cne $tag -or !(Recognized $rules[0])) {
    throw 'NRPT installation incomplete'
}
"#;

fn system_dir() -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 32768];
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..len])))
}

fn flush() -> io::Result<()> {
    if unsafe { DnsFlushResolverCache() } != 0 {
        Ok(())
    } else {
        Err(io::Error::other("DNS cache flush failed"))
    }
}

fn command(script: &str, timeout: Duration) -> io::Result<()> {
    run(script, timeout).and(flush())
}

#[cfg(feature = "desktop")]
#[derive(Default)]
pub(crate) struct Policy {
    pub(crate) owned: bool,
    pub(crate) ambiguous: bool,
    pub(crate) effective: bool,
    pub(crate) conflict: bool,
}

#[cfg(feature = "desktop")]
impl Policy {
    fn decode(code: Option<i32>) -> io::Result<Self> {
        match code {
            Some(code @ 64..=75) => Ok(Self {
                owned: code & 1 != 0,
                ambiguous: code & 2 != 0,
                effective: code & 4 != 0,
                conflict: code & 8 != 0,
            }),
            Some(5) => Err(io::ErrorKind::PermissionDenied.into()),
            _ => Err(io::Error::other("NRPT inspection failed")),
        }
    }
}

#[cfg(feature = "desktop")]
pub(crate) fn inspect() -> io::Result<Policy> {
    // Reserve a nonzero range for a complete observation. Neither a stopped
    // PowerShell process nor a failed CIM query can report an empty inventory.
    const READ: &str = r#"
$bits=64
foreach ($rule in @(Get-DnsClientNrptRule)) {
    if ($rule.Comment -like 'RouteLeap-Temp-*') {
        if (Recognized $rule) { $bits=$bits -bor 1 } else { $bits=$bits -bor 2 }
    }
}
$policy=@(Get-DnsClientNrptPolicy -Effective)
$roots=@($policy | Where-Object { @($_.Namespace) -ccontains '.' })
$ownedRoot=@(Get-DnsClientNrptRule | Where-Object { (Recognized $_) -and (Root $_) })
if ($roots.Count -eq 1 -and (Root $roots[0]) -and $ownedRoot.Count -eq 1) {
    $bits=$bits -bor 4
} elseif ($roots.Count) { $bits=$bits -bor 8 }
exit $bits
"#;
    const FAILURE: &str = r#"
} catch {
    if ($_.CategoryInfo.Category -in 'PermissionDenied','SecurityError' -or
        $_.Exception -is [UnauthorizedAccessException] -or
        $_.Exception.NativeErrorCode -eq 'AccessDenied' -or
        $_.Exception.HResult -eq -2147024891) { exit 5 }
    exit 1
}
"#;
    let script = format!("try {{\n{CLIENT}{INVENTORY}{READ}{FAILURE}");
    Policy::decode(wait(spawn(&script)?, Duration::from_secs(5))?.code())
}

// Do not repeat a failed mutation in the background. A repaired installation
// or a restarted SCM service can independently restore a clean state.
#[cfg(feature = "desktop")]
pub(super) fn require_clear() -> io::Result<()> {
    run(&format!("{CLIENT}{INVENTORY}\nif (@(Owned).Count -or @(Effective-Loopback).Count) {{ exit 1 }}"), Duration::from_secs(5))
}

fn run(script: &str, timeout: Duration) -> io::Result<()> {
    success(wait(spawn(script)?, timeout)?)
}

fn success(status: ExitStatus) -> io::Result<()> {
    if status.success() { Ok(()) } else { Err(io::Error::other("NRPT command failed")) }
}

fn spawn(script: &str) -> io::Result<Child> {
    let system = system_dir()?;
    let executable = system.join(r"WindowsPowerShell\v1.0\powershell.exe");
    let modules = system.join(r"WindowsPowerShell\v1.0\Modules");
    Command::new(executable)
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
        .spawn()
}

fn wait(mut child: Child, timeout: Duration) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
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
    remove(&format!("{CLIENT}{INVENTORY}\n$tag=$null\n{REMOVE}"))
}

fn remove(script: &str) -> io::Result<()> {
    let status = wait(spawn(&format!("{script}\n$effectiveWaitMs=8000\nif (Remove-Selected) {{ exit 10 }}"))?, Duration::from_secs(15))?;
    match status.code() {
        Some(0) => Ok(()),
        Some(10) => Ok(()),
        _ => Err(io::Error::other("NRPT rollback failed")),
    }
}

// Keep ownership even across timeout, cancellation or a partial install.
// The guardian polls the child without ever blocking heartbeat processing.
pub(super) struct Rules {
    tag: String,
    pending: Option<(Child, Instant)>,
    armed: bool,
}

impl Rules {
    fn new(mode: &str) -> io::Result<Self> {
        use windows_sys::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        let mut nonce = [0; 16];
        if unsafe {
            BCryptGenRandom(std::ptr::null_mut(), nonce.as_mut_ptr(), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG)
        } != 0 {
            return Err(io::Error::other("NRPT session identity unavailable"));
        }
        Ok(Self {
            tag: format!("RouteLeap-Temp-{mode}-{:032x}", u128::from_le_bytes(nonce)),
            pending: None,
            armed: false,
        })
    }

    fn script(&self, body: &str) -> String {
        format!("{CLIENT}{INVENTORY}\n$tag='{}'\n{body}", self.tag)
    }

    pub(super) fn begin_auto() -> io::Result<Self> {
        let mut rules = Self::new("auto-root")?;
        let child = spawn(&rules.script(INSTALL_AUTO))?;
        rules.pending = Some((child, Instant::now() + Duration::from_secs(3)));
        rules.armed = true;
        Ok(rules)
    }

    pub(super) fn installed(&mut self) -> io::Result<bool> {
        let Some((child, deadline)) = &mut self.pending else { return Ok(true) };
        match child.try_wait()? {
            Some(status) => {
                self.pending = None;
                success(status)?;
                flush()?;
                Ok(true)
            }
            None if Instant::now() < *deadline => Ok(false),
            None => Err(io::ErrorKind::TimedOut.into()),
        }
    }

    pub(super) fn install(timeout: Duration) -> io::Result<Self> {
        let mut rules = Self::new("dev-live")?;
        rules.armed = true;
        command(&rules.script(INSTALL), timeout)?;
        Ok(rules)
    }

    pub(super) fn cleanup(&mut self) -> io::Result<()> {
        if self.armed {
            if let Some((child, deadline)) = self.pending.take() {
                // A concurrent stop may have arrived during Add. Settle the
                // command before enumerating its side effects, within its
                // existing deadline. `wait` also reaps a timed-out child.
                let _ = wait(child, deadline.saturating_duration_since(Instant::now()));
            }
            // Disarm before mutation: neither Drop nor a second caller may
            // repeat a failed deletion.
            self.armed = false;
            remove(&self.script(REMOVE))?;
        }
        Ok(())
    }
}
impl Drop for Rules {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.cleanup();
        }
    }
}
