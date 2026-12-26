## RouteLeap for Linux · Preview 4

[Download the .deb](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.4/routeleap_0.1.0-preview.4_amd64.deb) · [Setup and recovery](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.1.0-preview.4/linux/README.md) · [Windows comparison](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.1.0-preview.4/linux/docs/parity.md)

**Ubuntu Desktop 24.04 x86-64**. This preview leaves Windows 0.3.0 as the stable release.

- Opt into application learning. RouteLeap looks for two learned destinations on separate addresses observed within 20 seconds while both routes remain active. A learned application can send its other new connections through the tunnel too. Review learned paths in **Routes**. Clearing learned data preserves manual choices.
- Route individual applications sharing a systemd group, including their first new TCP or UDP connection. The optional socket matcher uses kernel BTF and libbpf. Dedicated groups and the built-in launcher remain available on fallback.
- Import a WireGuard profile from **First connection**. If the initial handshake fails, RouteLeap can try up to three other public IPv4 addresses for the same hostname and peer.
- Choose failed DNS retries through Cloudflare or prefer IPv4 for eligible selected sites. Both options start off.
- Check public responses from Discord Gateway or the Roblox home page in **Connection Doctor**. No credentials are sent. A public response cannot confirm sign-in, voice, streaming or a game session.
- Request disconnection from the desktop launcher or assign a shortcut to `routeleap --emergency-stop`. Supported Wayland desktops can also offer a session shortcut.

### Install or update

Disconnect and quit RouteLeap before installing manually. From the download directory run

```sh
sudo apt install ./routeleap_0.1.0-preview.4_amd64.deb
routeleap
```

Use a regular desktop account, a Polkit agent and an unlocked Secret Service keyring. Preview 3 can also check for this update in the panel with preview releases enabled. In-app installation requires approval, a current GitHub CLI and verified build attestations. The source archive, checksums, screenshots and provenance bundle are attached.

### Test coverage

The Ubuntu VM exercises kernel WireGuard, initial peer failure, shared-group selection, DNS, X11, Wayland rendering, emergency stop, recovery on process exit, the public Preview 3 upgrade transaction and rollback after a deliberately broken update. UDP timing uses an isolated local peer. Debian 13 receives a separate package and startup test only. The virtual desktop does not test interactive Polkit approval or a specific desktop's shortcut permission dialog.

Only IPv4 is routed. Applications with independent DNS, sandboxing, shared interpreters or existing sockets can take another path. DNS features require the local systemd-resolved IPv4 stub. No kill switch. WARP registration is experimental and requires your acceptance of the provider's terms. Live registration, personal accounts, gameplay and real-world latency remain unverified.

![RouteLeap Linux](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.4/RouteLeap-Linux-en.png)

## Türkçe

**Ubuntu 24.04 x64 için dördüncü Linux ön sürümü.** Elle güncelleme yapacaksanız bağlantıyı kesip uygulamadan çıkın. Yukarıdaki komutları indirme klasöründe çalıştırın. Preview 3 kullanıyorsanız ön sürümler açıkken panelden de güncelleme isteyebilirsiniz.

Uygulama öğrenme artık ayrı bir onayla açılabiliyor. Aynı uygulamanın iki ayrı öğrenilmiş hedefe en fazla 20 saniye arayla gözlenen bağlantıları aranıyor. Bu işlem yalnızca kendi kullanıcınızın bağlantılarına bakıyor. Yeni kural uygulamanın diğer bağlantılarını da tünele gönderebilir. **Yollar** sekmesinde sonucu inceleyebilir veya kuralı kaldırabilirsiniz.

Aynı işlem grubunda çalışan uygulamalar desteklenen çekirdeklerde ayrı yönlendirilebiliyor. İlk bağlantı ekranı yenilendi. İlk el sıkışması başarısız olursa aynı sunucunun diğer adresleri denenebiliyor. DNS kurtarma ve seçili sitelerde IPv4 tercihi isteğe bağlı. **Bağlantı Doktoru** üzerinden Discord Gateway veya Roblox ana sayfası kontrol edilebiliyor. **Acil durdur** seçeneğine masaüstü menüsünden de ulaşabilirsiniz.

Gerçek WireGuard trafiği yalıtılmış Ubuntu ortamında sınandı. İnternet gerektirmeyen kurtarma için gerekirse **Bağlantı Doktoru → Oturumu temizle** yolunu izleyin. WARP kaydı için sağlayıcının koşullarını kabul etmeniz gerekir. Gerçek hesapla giriş, sesli görüşme, ekran paylaşımı, oyun ve internet üzerindeki ping doğrulanmadı. IPv6 tünele alınmaz.

![Türkçe Linux paneli](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.4/RouteLeap-Linux-tr.png)
