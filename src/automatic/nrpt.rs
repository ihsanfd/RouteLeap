// SPDX-License-Identifier: AGPL-3.0-only
//! Guardian-owned, tagged NRPT rules for the isolated selective trial.
use std::{
    ffi::OsString,
    io,
    os::windows::{ffi::OsStringExt, io::AsRawHandle, process::CommandExt},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
mod watch;
use watch::{Signal, Watch};
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, WaitForSingleObject};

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
function Points-To-Resolver($rule) {
    @($rule.Namespace) -ccontains '.' -and @($rule.NameServers) -ccontains '127.0.0.1'
}
function Effective-Loopback {
    Get-DnsClientNrptPolicy -Effective | Where-Object { Points-To-Resolver $_ }
}
function Check-Clear {
    $local=@(Get-DnsClientNrptRule)
    if (@($local | Where-Object { $_.Comment -like 'RouteLeap-Temp-*' -or (Points-To-Resolver $_) }).Count -or
        @(Effective-Loopback).Count) { throw 'NRPT release unverified' }
}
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
            @($inventory | Where-Object { $_.Name -eq $rule.Name }).Count -ne 1) {
            throw 'Duplicate NRPT ownership'
        }
    }
    $rules
}
"#;

// An active guardian selects its exact nonce, never another session's tags.
// Offline repair (no $tag) runs only under the worker lock with no guardian.
const REMOVE: &str = r#"
function Selected { Select-Rollback @(Get-DnsClientNrptRule) $tag }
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
    } finally {
        # Preserve the existing post-mutation refresh, after policy convergence.
        # An inspection or a repeated cleanup must not flush the machine cache.
        if ($changed) { Clear-DnsClientCache }
    }
    # The refresh itself can overlap a policy update. Neither the old local
    # inventory nor a pre-refresh effective read certifies final release.
    $final=@(Get-DnsClientNrptRule)
    if (@(Select-Rollback $final $tag).Count -or
        @($final | Where-Object { Points-To-Resolver $_ }).Count -or
        @(Effective-Loopback).Count) {
        throw 'NRPT ownership changed during release'
    }
    return $changed
}
"#;

const VERIFY: &str = r#"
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
function Check-Active {
    $local=@(Get-DnsClientNrptRule)
    $script:after=@(Get-DnsClientNrptPolicy -Effective)
    Check-Namespaces ($local + $script:after) $true
    $rules=@(Select-Rollback $local $null)
    $localRoots=@($local | Where-Object { @($_.Namespace) -ccontains '.' })
    $roots=@($script:after | Where-Object { @($_.Namespace) -ccontains '.' })
    if ($rules.Count -ne 1 -or $rules[0].Comment -cne $tag -or !(Root $rules[0]) -or
        $localRoots.Count -ne 1 -or $roots.Count -ne 1 -or !(Root $roots[0])) {
        throw 'Local or effective NRPT root lost'
    }
}
"#;

const ARM_ROOT: &str = r#"
function Add-Root($stop) {
    if ($stop.WaitOne(0)) { throw 'Stopping' }
    Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment $tag | Out-Null
    # The guardian drains this child before removal. Cancellation wins over
    # a simultaneous subscription, including a stop during the provider call.
    $events=[Threading.WaitHandle[]]@($stop,$watching)
    if (!$added.Set() -or [Threading.WaitHandle]::WaitAny($events,3000) -ne 1) { throw 'Guardian unavailable' }
}
"#;

const INSTALL_AUTO: &str = r#"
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
try { Add-Root $stop } finally { $stop.Dispose() }
Check-Active
$remaining=@(Snapshot @($after | Where-Object { @($_.Namespace) -cnotcontains '.' }))
$baseline=@($baseline | Sort-Object -CaseSensitive)
$remaining=@($remaining | Sort-Object -CaseSensitive)
if ($baseline.Count -ne $remaining.Count) { throw 'Effective NRPT policies changed' }
for ($i=0; $i -lt $baseline.Count; $i++) {
    if ($baseline[$i] -cne $remaining[$i]) { throw 'Effective NRPT policies changed' }
}
Clear-DnsClientCache
exit 11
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

const FAILURE: &str = r#"
} catch {
    if ($_.CategoryInfo.Category -in 'PermissionDenied','SecurityError' -or
        $_.Exception -is [UnauthorizedAccessException] -or
        $_.Exception.NativeErrorCode -eq 'AccessDenied' -or
        $_.Exception.HResult -eq -2147024891) { exit 5 }
    exit 1
}
"#;

#[cfg(feature = "desktop")]
pub(crate) fn inspect() -> io::Result<Policy> {
    // Reserve a nonzero range for a complete observation. Neither a stopped
    // PowerShell process nor a failed CIM query can report an empty inventory.
    const READ: &str = r#"
$bits=64
$local=@(Get-DnsClientNrptRule)
try { $null=Select-Rollback $local $null } catch { $bits=$bits -bor 2 }
foreach ($rule in $local) {
    if ($rule.Comment -like 'RouteLeap-Temp-*') {
        if (Recognized $rule) { $bits=$bits -bor 1 } else { $bits=$bits -bor 2 }
    }
}
$policy=@(Get-DnsClientNrptPolicy -Effective)
$roots=@($policy | Where-Object { @($_.Namespace) -ccontains '.' })
$localRoots=@($local | Where-Object { @($_.Namespace) -ccontains '.' })
if ($roots.Count -eq 1 -and (Root $roots[0]) -and $localRoots.Count -eq 1 -and
    (Recognized $localRoots[0]) -and (Root $localRoots[0]) -and !($bits -band 2)) {
    $bits=$bits -bor 4
} elseif ($roots.Count -or $localRoots.Count) { $bits=$bits -bor 8 }
exit $bits
"#;
    let script = format!("try {{\n{CLIENT}{INVENTORY}{READ}{FAILURE}");
    Policy::decode(wait(spawn(&script)?, Duration::from_secs(5))?.code())
}

// Do not repeat a failed mutation in the background. A repaired installation
// or a restarted SCM service can independently restore a clean state.
#[cfg(feature = "desktop")]
pub(super) fn require_clear() -> io::Result<()> {
    let script = format!("try {{\n{CLIENT}{INVENTORY}\nCheck-Clear\nexit 11\n{FAILURE}");
    verified(wait(spawn(&script)?, Duration::from_secs(5))?)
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

fn cancel(child: &mut Child) {
    let _ = child.kill();
    unsafe {
        WaitForSingleObject(child.as_raw_handle(), 500);
    }
}

fn wait(mut child: Child, timeout: Duration) -> io::Result<ExitStatus> {
    wait_until(&mut child, Instant::now() + timeout)
}

fn wait_until(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        if Instant::now() >= deadline {
            cancel(child);
            return Err(io::ErrorKind::TimedOut.into());
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                cancel(child);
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
    let guardian = unsafe { OpenEventW(0x0010_0000, 0, super::watchdog::NRPT_ACTIVE) };
    if !guardian.is_null() {
        unsafe { CloseHandle(guardian) };
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "NRPT guardian busy"));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_FILE_NOT_FOUND as i32) {
        return Err(error);
    }
    remove(&format!("{CLIENT}{INVENTORY}\n$tag=$null\n{REMOVE}"), None)
}

pub(super) fn nonce() -> io::Result<u128> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut bytes = [0; 16];
    if unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            16,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err(io::Error::other("NRPT session identity unavailable"));
    }
    Ok(u128::from_le_bytes(bytes))
}

fn verified(status: ExitStatus) -> io::Result<()> {
    // Exit 0 can also mean PowerShell was stopped before the final read.
    match status.code() {
        Some(11) => Ok(()),
        Some(5) => Err(io::Error::from_raw_os_error(5)),
        _ => Err(io::Error::other("NRPT unverified")),
    }
}

#[cfg(feature = "desktop")]
pub(super) fn repair_session(id: u128, end: Instant) -> io::Result<()> {
    remove(
        &format!("{CLIENT}{INVENTORY}\n$tag='RouteLeap-Temp-auto-root-{id:032x}'\n{REMOVE}"),
        Some(end),
    )
}

fn removal_deadline(start: Instant, end: Option<Instant>) -> Instant {
    let limit = start + Duration::from_secs(15);
    end.map_or(limit, |end| end.min(limit))
}

fn remove(script: &str, end: Option<Instant>) -> io::Result<()> {
    let deadline = removal_deadline(Instant::now(), end);
    // The child retains the worker exclusion through the mutation even if
    // its caller crashes. Never borrow a future session's lock: the random
    // permit must still exist *after* opening the lock.
    let name = format!(r"Global\RouteLeap.Packet.Remove.{:032x}", nonce()?);
    let _permit = Signal::new(&name)?;
    let script = format!(
        r#"try {{
{script}
$lock=[Threading.Mutex]::OpenExisting('Global\RouteLeap.Automatic')
$permit=[Threading.EventWaitHandle]::OpenExisting('{name}')
$effectiveWaitMs=8000
$null=Remove-Selected
exit 11
{FAILURE}"#
    );
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let status = wait_until(&mut spawn(&script)?, deadline)?;
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    verified(status)
}

#[derive(Default)]
struct Observation {
    reading: bool,
    dirty: bool,
}
#[derive(Debug, PartialEq, Eq)]
enum Action {
    Idle,
    Read,
    Wait,
    Verified,
}

impl Observation {
    fn next(&mut self, changed: bool, completed: bool) -> Action {
        self.dirty |= changed;
        if self.reading && !completed {
            return Action::Wait;
        }
        self.reading = self.dirty;
        if std::mem::take(&mut self.dirty) {
            Action::Read
        } else if completed {
            Action::Verified
        } else {
            Action::Idle
        }
    }
}

struct Activation {
    added: Signal,
    watching: Signal,
}

// Keep ownership even across timeout, cancellation or a partial install.
// The guardian polls the child without ever blocking heartbeat processing.
pub(super) struct Rules {
    tag: String,
    pending: Option<(Child, Instant)>,
    activation: Option<Activation>,
    watch: Option<Watch>,
    observation: Observation,
    armed: bool,
}

impl Rules {
    fn new(mode: &str, id: u128) -> Self {
        Self {
            tag: format!("RouteLeap-Temp-{mode}-{id:032x}"),
            pending: None,
            activation: None,
            watch: None,
            observation: Observation::default(),
            armed: false,
        }
    }

    fn script(&self, body: &str) -> String {
        format!("{CLIENT}{INVENTORY}\n$tag='{}'\n{body}", self.tag)
    }

    pub(super) fn begin_auto(id: u128) -> io::Result<Self> {
        let mut rules = Self::new("auto-root", id);
        let added = format!(r"Global\RouteLeap.Packet.Added.{id:032x}");
        let watching = format!(r"Global\RouteLeap.Packet.Watching.{id:032x}");
        rules.activation = Some(Activation {
            added: Signal::new(&added)?,
            watching: Signal::new(&watching)?,
        });
        let script = rules.script(&format!(
            r#"
$lock=[Threading.Mutex]::OpenExisting('Global\RouteLeap.Automatic')
$added=[Threading.EventWaitHandle]::OpenExisting('{added}')
$watching=[Threading.EventWaitHandle]::OpenExisting('{watching}')
{VERIFY}{ARM_ROOT}{INSTALL_AUTO}"#
        ));
        let deadline = Instant::now() + Duration::from_secs(3);
        rules.pending = Some((spawn(&script)?, deadline));
        rules.observation.reading = true;
        rules.armed = true;
        Ok(rules)
    }

    pub(super) fn installed(
        &mut self,
        withdraw: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<bool> {
        if let Some(activation) = &self.activation
            && activation.added.raised()?
        {
            self.watch = Some(Watch::start()?);
            activation.watching.set()?;
            self.activation = None;
        }
        let mut completed = false;
        let mut until = None;
        if let Some((child, deadline)) = &mut self.pending {
            if Instant::now() >= *deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if let Some(status) = child.try_wait()? {
                verified(status)?;
                if self.watch.is_none() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                until = Some(*deadline);
                self.pending = None;
                completed = true;
            }
        }
        let changed = match &mut self.watch {
            Some(watch) => watch.changed()?,
            None => false,
        };
        match self.observation.next(changed, completed) {
            Action::Read => {
                // Process creation can itself block. Withdraw cached proof first.
                withdraw()?;
                // Invalidate in-flight reads, but never extend the original
                // budget during policy churn. Idle sessions spawn nothing.
                let end = until.unwrap_or_else(|| Instant::now() + Duration::from_secs(3));
                let script = self.script(&format!("{VERIFY}\nCheck-Active\nexit 11"));
                self.pending = Some((spawn(&script)?, end));
                Ok(false)
            }
            Action::Wait => Ok(false),
            Action::Verified | Action::Idle => Ok(true),
        }
    }

    pub(super) fn install(timeout: Duration) -> io::Result<Self> {
        let mut rules = Self::new("dev-live", nonce()?);
        rules.armed = true;
        command(&rules.script(INSTALL), timeout)?;
        Ok(rules)
    }

    pub(super) fn cleanup(&mut self) -> io::Result<()> {
        if self.armed {
            // Disarm before mutation: neither Drop nor a second caller may
            // repeat a failed deletion.
            self.armed = false;
            if let Some((mut child, deadline)) = self.pending.take() {
                // An install can have mutated policy even on command failure.
                // Require process exit, not successful installation. If it
                // cannot be settled only the service job can recover safely.
                if let Err(error) = wait_until(&mut child, deadline)
                    && child.try_wait()?.is_none()
                {
                    return Err(error);
                }
            }
            remove(&self.script(REMOVE), None)?;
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
