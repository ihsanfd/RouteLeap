# RouteLeap for Linux · Preview 1

**Ubuntu 24.04 x86-64** · English and Turkish · A single-peer WireGuard profile is required.

[Download the .deb](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.1/routeleap_0.1.0-preview.1_amd64.deb) · [Setup and limits](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.1.0-preview.1/linux/README.md) · [Türkçe](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.1.0-preview.1/linux/README.md#türkçe) · [Windows 0.3.0](https://github.com/ihsanfd/RouteLeap/releases/tag/v0.3.0)

Select individual sites, keep exceptions direct, or launch an application through WireGuard. Smart mode compares direct and tunneled TLS connections on sites you add. Game mode limits routing to TCP 443 on the selected addresses. Check the handshake and traffic in the panel, or observe TCP and UDP packet counts for a launched application for up to 60 seconds.

![Linux desktop panel](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.1/RouteLeap-Linux-en.png)

## Install

Run these commands from the directory where you saved the package. Launch the panel as your desktop user. A graphical Polkit authentication agent is required.

```sh
sudo apt install ./routeleap_0.1.0-preview.1_amd64.deb
routeleap
```

Choose a private, user-readable WireGuard .conf file, add a site and select **Connect**. To remove RouteLeap, disconnect, quit the panel and run `sudo apt remove routeleap`. Your profile and preferences remain in place.

## Scope of this preview

- Linux uses the kernel's WireGuard interface, Rust route decisions, a session helper and a PyQt5 panel. No account or VPN server is included.
- The panel checks for new Linux releases on request. Downloads and package installation are manual. SHA256SUMS covers the published package, Linux source bundle and screenshots.
- IPv4 only, no kill switch. System DNS remains in use. Addresses shared by several sites may affect their routes. Game mode leaves all UDP on the usual connection, including voice and QUIC.
- Compared with Windows 0.3.0, Smart checks only the sites you enter. Apps need to be launched here. The preview lacks WARP registration, advanced DNS filters, Windows-style site repair, automatic discovery, per-app direct overrides and integrated upgrade rollback.
- Tested on a GitHub-hosted Ubuntu 24.04 VM with isolated, real WireGuard peers, TCP, UDP, TLS, systemd scopes, application counters, desktop controls and package removal. The desktop ran offscreen. Interactive password prompts, third-party VPN providers, live calls, games and other distributions remain unverified.

## Türkçe

[Ubuntu 24.04 x64 paketini indir](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.1/routeleap_0.1.0-preview.1_amd64.deb) · [Türkçe panel](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.1/RouteLeap-Linux-tr.png)

Bu ön sürümde kendi WireGuard profiliniz gerekir. Akıllı mod elle eklenen sitelerde çalışır. Uygulamayı panelden başlatın. Oyun modunda yalnız seçili adreslerin TCP 443 bağlantıları tünele girer. DNS değişmez. IPv6 ve UDP tabanlı ses bağlantıları oyun modunda olağan yolu izler. Windows sürümündeki WARP kaydı, gelişmiş DNS filtreleri, otomatik keşif ve uygulama içinden yükseltme henüz yok. Gerçek oyun veya ses kalitesi ölçülmedi.
