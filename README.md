![RouteLeap](docs/routeleap.png)

# RouteLeap

**Selective WireGuard routing for Windows x64** · `0.3.0-beta.2` · [Türkçe](README.tr.md) · [AGPL-3.0-only](LICENSE)

Keep ordinary connections on your network. Send only the sites and apps that need a different path through your WireGuard tunnel.

RouteLeap compares direct and tunneled connectivity before learning a route. If a site fails on both paths, that alone is not a reason to route it. You can inspect what changed, add a site or app yourself, or keep a destination on your direct connection.

RouteLeap is an open-source selective routing tool, not a free VPN service: it includes no server or account, collects no telemetry and is provided **as is**, without warranty.

## Get started

1. **Verify the installer.** Compare the SHA-256 of `RouteLeap-0.3.0-beta.2-Setup.exe` with a trusted copy of `SHA256SUMS`. This beta is unsigned. SmartScreen may warn you; a matching hash alone does not establish publisher identity.
2. **Install.** Approve the Windows prompt, then choose **Install**. Setup uses a protected folder in Program Files and installs `RouteLeapService`. The panel runs as your normal user. Connecting does not require a new administrator prompt.
3. **Choose a profile.** Import a WireGuard `.conf` file you are authorized to use, or opt into experimental WARP registration after reviewing Cloudflare’s terms. Registration is unofficial and can be declined by the provider.
4. **Connect.** Look for **Tunnel ready**. This means RouteLeap verified a TLS connection through the tunnel, not just a WireGuard handshake.

**Setup SHA-256** · `F7845D7B8E1CE612D73E710E22EF8BCF33286191570DE870521B9F0106F43B99`

```powershell
Get-FileHash .\RouteLeap-0.3.0-beta.2-Setup.exe -Algorithm SHA256
```

The panel checks GitHub for releases every 12 hours or on request. Enable beta releases in Settings to see pre-releases. Downloads start only after you click Update. RouteLeap checks the Ed25519 signature on `SHA256SUMS` and the installer hash before requesting administrator approval. This is separate from Windows publisher signing.

## Stay in control

| What you want | What to do |
| --- | --- |
| Stop learning new routes | Turn off **Smart learning**. Saved routes and exclusions still apply. |
| Keep a site or app direct | Remove it from **Active routes**. It stays in **Exclusions** until you allow it again. |
| Check a connection | Use **Diagnose and repair** for one route, or **Connection doctor** for the tunnel. |
| End a session | Right-click the tray icon and choose **Quit**. Closing the window only hides the panel. |

The service starts with Windows. When disconnected, it stays idle without an active packet driver or temporary DNS rules. Setup, updates and removal require administrator approval. Uninstall keeps your data unless you select the deletion checkbox.

**Before you rely on it:** RouteLeap is IPv4-focused, not a full-device VPN or a kill switch. Independent browser DNS, encrypted server names and shared IP addresses can affect routing. A new site may need a refresh after learning. Profiles and saved rules are encrypted locally with Windows DPAPI. RouteLeap has no analytics telemetry. [Privacy](PRIVACY.md) · [Security](SECURITY.md) · [Antivirus guidance](ANTIVIRUS.md)

**Still awaiting field tests:** repair when a site’s web firewall (WAF) blocks the exit address or a profile is broken, clean Windows VM installation, a second ISP, sustained two-way voice and 24/72-hour runs.

**Dependency notice:** [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) matches `curve25519-dalek` 4.1.3 through `boringtun` → `x25519-dalek`. The affected AVX-512 backend in this version requires nightly Rust. This release uses Rust Stable, and X25519 is unaffected.

### Build from source

Windows x64 · Rust 1.101 Stable · GNU/MinGW · PowerShell 7.6 LTS

```powershell
cargo build --release --locked
```

This builds the binaries, not an installed service. The public snapshot omits internal tests. Source builds do not check for updates unless you supply your own `ROUTELEAP_UPDATE_REPO` (`owner/RouteLeap`) and `ROUTELEAP_UPDATE_KEY` (the 32 public Ed25519 bytes in Base64) at build time. Never supply a private key to Cargo.

For a complete installer, run `./scripts/package-windows.ps1 -Desktop` with the Windows GNU Rust tools in `.local/rust/bin`, MinGW in `.tools/mingw64/bin`, a populated offline Cargo cache in `.local/cargo` and the pinned `WinDivert-2.2.2-A.zip` and `WinDivert-2.2.2-Source.zip` archives in `.local/windivert-pc11`. The script checks their SHA-256 digests before packaging. These external inputs are not bundled in the source archive.

[License](LICENSE) · [Third-party notices](docs/THIRD_PARTY_NOTICES.txt) · [BoringTun](scripts/boringtun-LICENSE.txt) · [WinDivert](scripts/WinDivert-LICENSE.txt)
