<p align="center">
  <img src="docs/routeleap.png" width="420" alt="RouteLeap">
</p>

# RouteLeap 0.4.3

**Choose which apps and sites use WireGuard. Keep the rest on your usual connection.**

Built in Rust for Windows x64 · No analytics · [Türkçe](README.tr.md) · [AGPL-3.0](LICENSE)

**[Download for Windows x64](https://github.com/ihsanfd/RouteLeap/releases/download/v0.4.3/RouteLeap-0.4.3-Setup.exe)** · 7.91 MB · [v0.4.3](https://github.com/ihsanfd/RouteLeap/releases/tag/v0.4.3) · [Verify your download](#verify-your-download)

[Linux preview for Ubuntu Desktop 24.04 x64](https://github.com/ihsanfd/RouteLeap/releases/tag/linux-v0.4.0-preview.1) · [Linux setup and recovery](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.4.0-preview.1/linux/README.md)

Suppose a site needs the tunnel while you're playing a game. Add the site in RouteLeap and keep the game on your direct connection. You can change either rule without disconnecting everything else.

## How RouteLeap chooses a route

- **Smart learning** compares direct and tunneled connections. If both fail, that failure alone won't create a rule.
- **Active routes** shows which sites and apps use the tunnel. Add your own choices or keep a destination direct with an exclusion.
- In **Routes**, press **Ctrl+F** to find a site or app and **Enter** to focus the results. Select a row to see its details below the list. **Esc** clears the search field.
- **Connection Doctor** works offline. It separates service and session state, local and effective DNS rules, and UDP and TCP replies. A clean disconnect does not prove Internet access. The optional network test compares two Windows DNS and HTTPS controls before and after activation and after removal. It runs only with consent in the current panel; choose **No** on the test prompt to revoke it. A single failed site is not proof of a general outage. Opening it starts the local check. With a ready tunnel, it also sends a cookie-free HTTPS request without following redirects or saving content. Observing an app’s traffic requires a separate confirmation.
- Close WireSock before connecting. Even the same configuration is not a like-for-like test: RouteLeap does not apply profile `DNS`, `AllowedApps`, `DisallowedApps` or `#@ws:` directives. Compare endpoints, effective routes and DNS scope separately.

## Get started

You'll need a WireGuard profile. RouteLeap doesn't include a VPN server or an account.

1. [Verify the installer](#verify-your-download), then run it and choose **Install**. Setup needs administrator approval to install `RouteLeapService`. The panel runs under your normal Windows account.
2. Choose **Connect**. **Create a profile (Recommended)** registers this device with Cloudflare WARP when you accept the terms. This experimental integration is unofficial and registration may be declined. **Use your own profile** opens the WireGuard `.conf` picker. Only use authorized files. When dropping a file, **Save** selects it without connecting, **Save and connect** connects immediately, and **Cancel** leaves the slot unchanged.
3. Select **Connect** if needed. Check the last tunnel proof separately from Windows DNS and normal Internet access in the session report.

**Discord** startup is optional and off by default. With a supported desktop installation, enable it under **Settings → Start with Windows** after turning off Discord’s own startup. If your last choice was Connect, RouteLeap waits up to five minutes at sign-in and requests launch once the tunnel, DNS and relevant policy are ready. This does not test Discord connectivity or voice. To restore independent startup, use Discord → User Settings → Windows Settings.

### Connection recovery

After **Connect**, retry continues through an outage even with the panel hidden. **Disconnect**, **Quit** and **Restore my internet** cancel future attempts across restarts. Hiding the window, sleep, an update or Windows shutdown does not. RouteLeap does not start a service stopped by an administrator.

If you lose access, select **Restore my internet** in the panel or tray menu. **Ctrl+Alt+F10** works only while the panel is running and Windows has registered the shortcut. Recovery checks removal of temporary RouteLeap rules. It neither resets Windows networking nor assumes internet access is back. A temporary readiness failure can be retried after safe rollback. If rule removal cannot be confirmed, recover first. If the connection was paused to protect normal access, check **Connection Doctor**.

With **Start with Windows** enabled, signing in to the same account reconnects the same profile if your last request was Connect. After a manual disconnect only the panel starts. On first migration, an enabled `auto-login` with no saved decision uses the selected profile. Windows startup restrictions always apply. A removed or replaced profile is never silently substituted.

## Everyday controls

| To | Do this |
| --- | --- |
| Pause learning | Turn off **Smart learning**. Saved rules and exclusions still apply. |
| Keep a site or app direct | Choose **Always connect directly** in **Active routes**. For apps, this applies to the selected installation unless you explicitly choose all matching names. |
| Forget a rule without excluding it | Choose **Remove only this entry**. For an inherited rule, edit the parent domain instead. Smart learning can add a removed entry again. |
| Clear learned routes | Check the counts before confirming. Manual sites, apps, subdomain choices and exclusions stay in place. |
| End a session | Right-click the tray icon and choose **Quit**. Closing the window hides the panel. |

The service starts with Windows. While disconnected, it stays idle without temporary DNS rules or an active packet driver. Updates and removal need administrator approval.

An update resumes an active connection with the same profile even when **Start with Windows** is off. It does not reconnect after a manual stop. If an update fails, **Check again** refreshes the release list. Review the version again before downloading.

**Offline maintenance:** `Uninstall.exe` in the installation folder, **Settings → Repair / remove**, Windows **Installed apps** and **Programs and Features** open the same protected maintenance tool. Neither the download nor internet access is required. If the panel will not open, choose **Restore my internet**. If maintenance is missing or the installation is older, open a verified 0.4.3 installer. After recovering an interrupted operation, reopen Setup and choose the intended action again.If an interrupted 0.4.2 operation requires the original maintenance tool, place the verified `RouteLeap-0.4.2-Setup.exe` next to the 0.4.3 installer. Do not delete unknown files.

**Uninstall → Remove completely** removes the app and service along with this account’s saved profiles, settings, routes and verified installation backups. To keep your data, select **Uninstall and keep profiles and settings** instead. Original imports, other accounts and items of uncertain ownership are left alone. Review the final report for retained items and any required restart.

## Routing limits

Windows IPv6 can stay enabled. Reaching a configured DNS server over IPv4 or IPv6 is separate from carrying IPv6 traffic through the tunnel. Direct applications keep using Windows networking. When a target requires the tunnel but has no usable tunneled IPv6 path, that connection may fail; an allowed IPv4 destination is evaluated separately. There is no system-wide kill switch. Browser DNS settings, encrypted server names and shared addresses can prevent target identification. You may need to refresh a newly learned site.

A saved rule is not evidence of a connection. A verified DNS answer can use a temporary, destination-specific address. New connections using that cached address revalidate expired permissions. If independent DNS, an earlier session’s cache or an unidentified process prevents attribution, RouteLeap does not redirect a shared IP or the entire browser. An observed reply is not proof of page content.

**Direct TCP reset** can indicate that the browser did not use the site-specific address. RouteLeap refreshes verification for that name when needed; it cannot move an established TCP connection to another path. In Firefox, you can add just the affected domain under **Settings → Privacy & Security → DNS over HTTPS → Manage Exceptions**. That name and its subdomains use system DNS even when RouteLeap is off. Other sites keep their encrypted DNS setting. RouteLeap does not change browser preferences.

Profiles and saved rules are encrypted locally with Windows DPAPI. RouteLeap collects no analytics and is provided as is, without warranty. [Privacy](PRIVACY.md) · [Security](SECURITY.md)

## Verify your download

Compare the installer hash with [SHA256SUMS for 0.4.3](https://github.com/ihsanfd/RouteLeap/releases/download/v0.4.3/SHA256SUMS). For older versions, use the manifest attached to that release.

Setup and RouteLeapService have no Windows publisher signature. SmartScreen may warn you, and managed devices may block installation. See [Windows download guidance](ANTIVIRUS.md).

<details>
<summary>PowerShell command and update checks</summary>

```powershell
Get-FileHash .\RouteLeap-0.4.3-Setup.exe -Algorithm SHA256
```

The panel checks GitHub for releases every 12 hours or on request. Enable beta releases in Settings to see pre-releases. **Update available** shows the installed and offered versions. Only **Download and install** starts the download. Before asking for administrator approval, RouteLeap verifies the Ed25519 signature on `SHA256SUMS` and the installer hash. These checks cover the update files and do not establish the Windows publisher's identity.

</details>

<details>
<summary>Field testing and dependency notes</summary>

Field tests still pending include service recovery after an interrupted upgrade, repair when a site’s web firewall (WAF) blocks the exit address or a profile is broken, clean Windows VM installation, a second ISP, sustained two-way voice and 24/72-hour runs.

[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) matches `curve25519-dalek` 4.1.3 through `boringtun` → `x25519-dalek`. The affected AVX-512 backend in this version requires nightly Rust. This release uses Rust Stable, and X25519 is unaffected.

</details>

## Build from source

Windows x64 · Rust 1.101 Stable · GNU/MinGW · PowerShell 7.6 LTS

```powershell
cargo build --release --locked
```

This command builds the binaries without installing the service. The public snapshot omits internal tests. Source builds do not check for updates unless you supply your own `ROUTELEAP_UPDATE_REPO` (`owner/RouteLeap`) and `ROUTELEAP_UPDATE_KEY` (the 32 public Ed25519 bytes in Base64) at build time. Never supply a private key to Cargo.

For a complete installer, run `./scripts/package-windows.ps1 -Desktop` with the Windows GNU Rust tools in `.local/rust/bin`, MinGW in `.tools/mingw64/bin`, a populated offline Cargo cache in `.local/cargo` and the pinned `WinDivert-2.2.2-A.zip` and `WinDivert-2.2.2-Source.zip` archives in `.local/windivert-pc11`. The script checks their SHA-256 digests before packaging. These external inputs are not bundled in the source archive.

[License](LICENSE) · [Third-party notices](docs/THIRD_PARTY_NOTICES.txt) · [BoringTun](scripts/boringtun-LICENSE.txt) · [WinDivert](scripts/WinDivert-LICENSE.txt)
