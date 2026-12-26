<p align="center">
  <img src="docs/routeleap.png" width="420" alt="RouteLeap">
</p>

# RouteLeap

**Choose which apps and sites use WireGuard. Keep the rest on your usual connection.**

Built in Rust for Windows x64 · No analytics · [Türkçe](README.tr.md) · [AGPL-3.0](LICENSE)

**[Download for Windows x64](https://github.com/ihsanfd/RouteLeap/releases/download/v0.3.0-beta.2/RouteLeap-0.3.0-beta.2-Setup.exe)** · 5.4 MB · [v0.3.0-beta.2](https://github.com/ihsanfd/RouteLeap/releases/tag/v0.3.0-beta.2) · [Verify your download](#verify-your-download)

Suppose a site needs the tunnel while you're playing a game. Add the site in RouteLeap and keep the game on your direct connection. You can change either rule without disconnecting everything else.

## How RouteLeap chooses a route

- **Smart learning** compares direct and tunneled connections. If both fail, that failure alone won't create a rule.
- **Active routes** shows which sites and apps use the tunnel. Add your own choices or keep a destination direct with an exclusion.
- **Connection doctor** checks the tunnel. Use **Diagnose and repair** to investigate an individual route.

## Get started

You'll need a WireGuard profile. RouteLeap doesn't include a VPN server or an account.

1. [Verify the installer](#verify-your-download), then run it and choose **Install**. Setup needs administrator approval to install `RouteLeapService`. The panel runs under your normal Windows account.
2. Import a WireGuard `.conf` file you're authorized to use. You can also try experimental WARP registration after reviewing Cloudflare's terms. This integration is unofficial and the provider may decline registration.
3. Select **Connect**. **Tunnel ready** means RouteLeap verified a TLS connection through the tunnel. Individual sites and apps may still have their own connection issues.

## Everyday controls

| To | Do this |
| --- | --- |
| Pause learning | Turn off **Smart learning**. Saved rules and exclusions still apply. |
| Keep a site or app direct | Remove it from **Active routes**. It stays in **Exclusions** until you allow it again. |
| End a session | Right-click the tray icon and choose **Quit**. Closing the window hides the panel. |

The service starts with Windows. While disconnected, it stays idle without temporary DNS rules or an active packet driver. Updates and removal need administrator approval. Uninstall keeps your data unless you select the deletion checkbox.

## What to expect in this beta

Selective routing covers IPv4. RouteLeap has no kill switch. Browser DNS settings, encrypted server names and shared IP addresses can affect which route a connection takes. You may need to refresh a newly learned site.

Profiles and saved rules are encrypted locally with Windows DPAPI. RouteLeap collects no analytics and is provided as is, without warranty. [Privacy](PRIVACY.md) · [Security](SECURITY.md)

## Verify your download

Compare the installer with a trusted copy of [SHA256SUMS](https://github.com/ihsanfd/RouteLeap/releases/download/v0.3.0-beta.2/SHA256SUMS). See [Windows download guidance](ANTIVIRUS.md) for publisher verification and security warnings.

<details>
<summary>PowerShell command and update checks</summary>

```powershell
Get-FileHash .\RouteLeap-0.3.0-beta.2-Setup.exe -Algorithm SHA256
```

The panel checks GitHub for releases every 12 hours or on request. Enable beta releases in Settings to see pre-releases. Downloads begin when you click **Update**. Before asking for administrator approval, RouteLeap verifies the Ed25519 signature on `SHA256SUMS` and the installer hash. These checks cover the update files and do not establish the Windows publisher's identity.

</details>

<details>
<summary>Field testing and dependency notes</summary>

Field tests still pending include repair when a site’s web firewall (WAF) blocks the exit address or a profile is broken, clean Windows VM installation, a second ISP, sustained two-way voice and 24/72-hour runs.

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
