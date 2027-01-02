# RouteLeap for Windows

**Route one website through WireGuard without tunneling your entire browser.** Keep your game on its usual connection, or send a whole app through the tunnel. RouteLeap is a native Windows app written in Rust. It collects no analytics.

**[Download for Windows x64](https://github.com/ihsanfd/RouteLeap/releases/download/v0.4.4/RouteLeap-0.4.4-Setup.exe)** · 7.96 MB · [Release notes for 0.4.4](https://github.com/ihsanfd/RouteLeap/releases/tag/v0.4.4) · [Verify your download](#verify-your-download) · [Linux preview](#linux-preview) · [Windows error codes and troubleshooting (Turkish)](docs/errors.md)

<p align="center">
  <img src="docs/routeleap-windows.png" width="480" alt="RouteLeap for Windows before connecting, with Smart learning on and no saved routes">
</p>

## Performance

| RouteLeap 0.4.3 | Measured result | What it means |
| --- | ---: | --- |
| Private RAM | **18.9 MiB** | Median combined private working set |
| CPU usage | **0.18%** | Average share of total CPU capacity |
| Time to connect | **3.39 s** | From **Connect** to **Connected** in one trial |
| Direct routing decision | **41 ns** | Median cost per decision in a local test with a full flow table |

We sampled **all five RouteLeap processes** for 30 seconds on one Windows 11 PC with the packet worker running. We didn't generate test traffic for the RAM and CPU measurements. Resource use varies with traffic and hardware.

<details>
<summary>How we measured</summary>

- **RAM and CPU:** We read Windows process counters once a second. For each of 31 readings, we added up the RAM used exclusively by the panel, service and their child processes. This excludes shared pages and driver memory. Together the processes used 1.09 CPU seconds in 30 seconds. We divided that time by elapsed time and the number of logical processors.
- **Connection:** In a separate session, we timed how long the panel took to report a connection. The endpoint, DNS and network conditions affect this time. It does not measure how long a site takes to load.
- **Routing:** An optimized build processed five batches of 8,192 synthetic direct-path packets. The average cost per decision in each batch was 46, 41, 42, 40 and 40 ns. The table shows the median. This test used known socket owners and no network adapter. It measures neither WireGuard throughput nor online game latency.

</details>

## How RouteLeap compares

| Tool | How it handles traffic |
| --- | --- |
| **RouteLeap** | Routes selected sites and apps through WireGuard. Smart learning compares direct and tunneled connections. |
| GoodbyeDPI | Handles interference from deep packet inspection locally, without a VPN tunnel. |
| WireSock Secure Connect | Splits traffic by app or IP subnet using WireGuard or AmneziaWG. |

The measurements above are for RouteLeap alone. We haven't tested all three tools under equivalent conditions.

**Switching from WireSock?** Close it before connecting. RouteLeap does not apply the profile's `DNS`, `AllowedApps`, `DisallowedApps` or `#@ws:` directives. Check your routes and DNS settings separately, even if you import the same file.

## Get started

1. [Verify the installer](#verify-your-download), run it and choose **Install**. Windows asks for administrator approval to install `RouteLeapService`. The panel runs under your normal account.
2. Select **Connect**. Choose **Use your own profile** to open a WireGuard `.conf` file you're authorized to use. Alternatively, **Create a profile (Recommended)** registers your device with Cloudflare WARP after you accept its terms. This experimental integration is unofficial and registration may be declined. RouteLeap does not provide a VPN server or account.
3. Open **Routes → Route rules**. Enter a domain and select **+ Add site**, or choose **+ Add app** and select an executable. Refresh the page or reconnect the app so it opens a new connection.

**Smart learning** compares direct and tunneled connections. If both fail, that failure alone won't create a rule. Turn learning off to use only your saved rules and exclusions.

## Everyday controls

| To | In the panel |
| --- | --- |
| Find a rule | Open **Routes**, press **Ctrl+F** and type a site or app name. **Enter** focuses results. **Esc** clears the search. |
| Keep a site or app direct | Select its rule, then **Entry actions → Always connect directly**. For apps, this applies to the selected installation unless you choose all matching names. |
| Forget a rule | Select **Remove only this entry**. For an inherited rule, edit the parent domain. Smart learning can add a removed entry again. |
| Clear learned routes | Choose **Reset learned** and review the counts. Manual entries, subdomain choices and exclusions stay in place. |
| End a session | Choose **Disconnect** or right-click the tray icon and choose **Quit**. Closing the window only hides it. |

When you drop a profile onto the panel, **Save** selects it without connecting, **Save and connect** connects immediately, and **Cancel** leaves the slot unchanged.

## Connection recovery

**Lost access?** Choose **Restore my internet** in the panel or tray menu. **Ctrl+Alt+F10** also works while the panel is running if Windows registered the shortcut. Recovery stops retries and checks that RouteLeap removed its temporary rules. It does not reset Windows networking or guarantee that internet access is back.

Open **Connection Doctor** to check the service, the current session, DNS rules and local UDP and TCP replies. This works offline. The **Session report** shows the last tunnel check separately from Windows DNS and internet access.

Setup and **Connection Doctor** show a suggested action alongside the error code, even offline. Follow the current warning first. An older code in the report does not mean the problem is still present.

<details>
<summary>Network tests and troubleshooting</summary>

**Check tunnel** tests HTTPS through a ready tunnel. The optional **Network test** compares Windows DNS and HTTPS results for two destinations before activation, while connected and after disconnection. Permission lasts for the current panel session. Choose **No** at the prompt to revoke it. Observing an app requires separate confirmation.

A single failed site does not mean the connection is down. Use **Diagnose and repair** for that site. The check can send a cookie-free HTTPS request without following redirects or saving page content. A reply alone does not verify the page or voice quality.

</details>

<details>
<summary>Automatic retries, Windows startup and Discord</summary>

After **Connect**, RouteLeap retries through an outage even when hidden. A pending retry can move forward when the network returns, available DNS servers change or the computer wakes. **Disconnect**, **Quit** and **Restore my internet** cancel future attempts across restarts. Sleep, updates and Windows shutdown do not. If temporary rule removal cannot be confirmed, recover first. RouteLeap will not start a service stopped by an administrator.

The service starts with Windows. While disconnected, it stays idle without temporary DNS rules or an active packet driver. With **Start with Windows** enabled, signing back in to the same account reconnects the same profile if your last request was **Connect**. After a manual stop, only the panel starts. On first migration, an enabled `auto-login` with no saved decision uses the selected profile. Windows startup restrictions apply. RouteLeap will not substitute a different profile.

If a routed Discord chat connection gets no initial reply or resets early, RouteLeap can try another verified address on the next connection to `discord.com` or `gateway.discord.gg`. This does not move a voice call or an established chat connection. It cannot fix a Discord outage or a channel permission issue.

Optional Discord startup is off by default. If you use the supported desktop app, turn off Discord's own startup and enable **Settings → Start with Windows → Open Discord when the connection is ready**. If you last chose **Connect**, RouteLeap waits up to five minutes at sign-in for the tunnel, DNS and routing policy, then requests launch once. It does not test Discord connectivity or voice. To restore independent startup, use **Discord → User Settings → Windows Settings**.

</details>

## Routing limits

**There is no system-wide kill switch.** Direct apps use Windows networking. You can leave IPv6 enabled. Reaching a DNS server over IPv6 does not mean the tunnel carries IPv6. If a destination requires the tunnel but has no usable tunneled IPv6 path, that connection may fail. RouteLeap evaluates an allowed IPv4 destination separately.

<details>
<summary>Why a saved site might still connect directly</summary>

A saved rule does not prove a connection used the tunnel. Browser DNS settings, encrypted server names and shared addresses can prevent identification. A verified DNS answer can use a temporary address specific to the destination. New connections using a cached address must renew expired permissions. If RouteLeap cannot identify a destination or process, it does not redirect a shared IP or the entire browser.

**Direct TCP reset** can mean the browser did not use the site-specific address. RouteLeap can refresh verification for that name but cannot move an established TCP connection. Try reloading the site. In Firefox you can add just that domain under **Settings → Privacy & Security → DNS over HTTPS → Manage Exceptions**. That name and its subdomains will use system DNS even when RouteLeap is off. Other sites keep their encrypted DNS setting. RouteLeap does not change browser preferences.

</details>

RouteLeap encrypts profiles and saved rules locally with Windows DPAPI. Your DNS and tunnel providers can still see traffic relevant to their roles. [Privacy](PRIVACY.md) · [Security](SECURITY.md)

## Verify your download

Compare the installer hash with [SHA256SUMS for 0.4.4](https://github.com/ihsanfd/RouteLeap/releases/download/v0.4.4/SHA256SUMS). For older versions, use the manifest attached to that release.

Setup and RouteLeapService have no Windows publisher signature. SmartScreen may warn you, and managed devices may block installation. See [Windows download guidance](ANTIVIRUS.md).

<details>
<summary>PowerShell command and update checks</summary>

```powershell
Get-FileHash .\RouteLeap-0.4.4-Setup.exe -Algorithm SHA256
```

The panel checks GitHub for releases every 12 hours or on request. Enable beta releases in Settings to see pre-releases. **Update available** shows the installed and offered versions. Only **Download and install** starts the download. Before asking for administrator approval, RouteLeap verifies the Ed25519 signature on `SHA256SUMS` and the installer hash. These checks cover the update files and do not establish the Windows publisher's identity.

</details>

<details>
<summary>Updates, offline repair and removal</summary>

An update resumes an active connection with the same profile even if **Start with Windows** is off. It won't reconnect after a manual stop. If an update fails, choose **Check again** and review the offered version before downloading.

For offline maintenance, open **Settings → Repair / remove**, run `Uninstall.exe` from the installation folder or use Windows **Installed apps** or **Programs and Features**. These options open the same maintenance tool. Updates and removal need administrator approval.

If the panel won't open, choose **Restore my internet** in the maintenance tool. If the tool is missing or outdated, run the verified 0.4.4 installer. After recovering an interrupted operation, reopen Setup and choose the intended action again. If an interrupted 0.4.2 operation requires the original tool, put the verified `RouteLeap-0.4.2-Setup.exe` next to the 0.4.4 installer. Don't delete unknown files.

**Uninstall → Remove completely** removes the app and service along with this account's saved profiles, settings, routes and verified installation backups. To retain your data, choose **Uninstall and keep profiles and settings**. Original imports, other accounts and items of uncertain ownership are left alone. Check the final report for retained items and any required restart.

</details>

<details>
<summary>Field testing and dependency notes</summary>

Field tests still pending include service recovery after an interrupted upgrade, repair when a site’s web firewall (WAF) blocks the exit address or a profile is broken, clean Windows VM installation, a second ISP, sustained two-way voice and 24/72-hour runs.

Advisory `RUSTSEC-2026-0620` matches `curve25519-dalek` 4.1.3 through `boringtun` → `x25519-dalek`. The affected AVX-512 backend in this version requires nightly Rust. This release uses Rust Stable, and X25519 is unaffected.

</details>

## Linux preview

The separate [Ubuntu Desktop 24.04 x64 preview](https://github.com/ihsanfd/RouteLeap/releases/tag/linux-v0.4.3-preview.1) has its own [installation and recovery guide](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.4.3-preview.1/linux/README.md). The screenshot and measurements above are for Windows.

## Build from source

Windows x64 · Rust 1.101 Stable · GNU/MinGW · PowerShell 7.6 LTS

```powershell
cargo build --release --locked
```

This command builds the binaries without installing the service. The public snapshot omits internal tests. Source builds do not check for updates unless you supply your own `ROUTELEAP_UPDATE_REPO` (`owner/RouteLeap`) and `ROUTELEAP_UPDATE_KEY` (the 32 public Ed25519 bytes in Base64) at build time. Never supply a private key to Cargo.

For a complete installer, run `./scripts/package-windows.ps1 -Desktop` with the Windows GNU Rust tools in `.local/rust/bin`, MinGW in `.tools/mingw64/bin`, a populated offline Cargo cache in `.local/cargo` and the pinned `WinDivert-2.2.2-A.zip` and `WinDivert-2.2.2-Source.zip` archives in `.local/windivert-pc11`. The script checks their SHA-256 digests before packaging. These external inputs are not bundled in the source archive.

[AGPL-3.0-only](LICENSE) · [Third-party notices](docs/THIRD_PARTY_NOTICES.txt) · [BoringTun](scripts/boringtun-LICENSE.txt) · [WinDivert](scripts/WinDivert-LICENSE.txt) · [Turkish guide](README.tr.md)

RouteLeap is provided as is, without warranty.
