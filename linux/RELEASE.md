## Ubuntu Desktop 24.04 · x86-64

[Download the .deb](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.2/routeleap_0.1.0-preview.2_amd64.deb) · [English and Turkish guide](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.1.0-preview.2/linux/README.md) · [Comparison with Windows](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.1.0-preview.2/linux/docs/parity.md)

Preview 2 adds eight encrypted profile slots, optional WARP registration, automatic site discovery, direct app exceptions and detection of running applications in dedicated systemd groups. Search active routes, pause learning, compare direct and tunneled access, or observe a selected app for up to 60 seconds. The panel also supports ad and tracker domain lists, selected-site DNS over HTTPS, a dark theme and optional login startup.

**Install or upgrade from Preview 1** by disconnecting and quitting RouteLeap, then running these commands in the download directory.

```sh
sudo apt install ./routeleap_0.1.0-preview.2_amd64.deb
routeleap
```

Use a normal user session with a Polkit agent. For saved preferences, unlock a desktop Secret Service keyring. Choose your own WireGuard profile or review the provider terms before attempting experimental WARP registration. No account is included.

**Recovery and updates.** The session watcher handles unexpected helper exits. If both processes stop, use **Connection Doctor → Clean up session** while disconnected. Future in-panel upgrades require a current system GitHub CLI, approval and matching build attestations for both packages. Automatic checks are optional. The package, source archive, screenshots, build provenance bundle and checksums are attached.

**What was tested.** A disposable Ubuntu 24.04 VM exercised isolated kernel WireGuard peers, DNS and HTTPS fixtures, per-application TCP/UDP routing, game rules, keyring storage, forced exits, offscreen Qt and a failed package upgrade with rollback. No live WARP registration, third-party service account, game latency or interactive desktop authorization was tested. This Linux preview leaves Windows 0.3.0 as the stable release.

Only IPv4 is routed. No kill switch. Shared application groups, first packets, browser DNS or IPv6 may take the original path. DNS features depend on the local systemd-resolved IPv4 stub. Selected-site DoH can fall back to unencrypted system DNS.

![RouteLeap for Linux](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.2/RouteLeap-Linux-en.png)

## Türkçe

Ubuntu 24.04 x64 için ikinci Linux ön sürümü. Eski sürüm açıksa bağlantıyı kesin ve panelden çıkın. Yukarıdaki komutları indirme klasöründe çalıştırın. Paneli normal kullanıcı olarak açın.

Şifreli profiller, deneysel WARP kaydı, otomatik site öğrenme, uygulama istisnaları, alt alan seçenekleri, reklam ve izleyici filtreleri, bağlantı tanısı ve çevrimdışı kurtarma eklendi. **Yollar** sekmesinden siteleri ve uygulamaları birlikte yönetebilirsiniz. Otomatik güncelleme kontrolü isteğe bağlıdır. Kurulum onay gerektirir.

Gerçek WireGuard trafiği yalıtılmış Ubuntu ortamında sınandı. WARP tarafında sağlayıcı yanıtları benzetildi. Canlı Discord, Roblox, oyun gecikmesi ve etkileşimli masaüstü yetkilendirmesi doğrulanmadı. Paylaşılan işlem grupları ve uygulamaların kendi DNS ayarları kapsamı sınırlayabilir. IPv6 yönlendirilmez.

![Türkçe Linux paneli](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.2/RouteLeap-Linux-tr.png)
