# RouteLeap for Linux · Preview 2

Choose the sites and applications that use WireGuard. Everything else follows the connection you already have. Built for **Ubuntu Desktop 24.04 x86-64**. English and Türkçe.

[Download the Debian package](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.2/routeleap_0.1.0-preview.2_amd64.deb) · [Release notes and checksums](https://github.com/ihsanfd/RouteLeap/releases/tag/linux-v0.1.0-preview.2) · [Windows comparison and test coverage](docs/parity.md) · [Türkçe](#türkçe)

![RouteLeap desktop on Linux](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.1.0-preview.2/RouteLeap-Linux-en.png)

## Install or upgrade from Preview 1

Disconnect and quit any previous instance. From the directory containing the downloaded package, run

```sh
sudo apt install ./routeleap_0.1.0-preview.2_amd64.deb
routeleap
```

Open the panel as your regular desktop user. You need a graphical Polkit agent. A Secret Service keyring such as GNOME Keyring is required for saved profiles and encrypted preferences. Application matching uses a systemd user session, cgroup v2 and nftables. DNS features require the systemd-resolved IPv4 stub over both UDP and TCP.

1. Choose a single-peer WireGuard configuration you are authorized to use. **Choose profile** references an external file. Keep it private and readable by your user. **Profiles · WARP** can import a copy into one of eight encrypted slots. Check syntax offline with `routeleap --check-profile /path/to/client.conf`.
2. For a site, add its domain and choose **Tunnel**, **Direct** or **Smart**. You can also add a public IPv4 address with a fixed route. For apps, enable app routing before connecting and choose an executable. Your peer must allow 0.0.0.0/0 for app routing.
3. Select **Connect** and approve the session helper. **Interface ready** describes local configuration. The handshake indicates peer contact. **Tunnel verified** requires a separate successful TLS/HTTP check to www.cloudflare.com. The check is optional.
4. Open **Routes** to search sites, apps, exclusions and learned names. **Connection Doctor** can compare a public site directly and through WireGuard. Application observation shows up to 60 seconds of IPv4 TCP and UDP counters. A web check or packet count cannot certify a voice call, a login or a game.

## Choose the scope

- **Smart** checks the direct TLS path first. A route requires verified tunnel success on every observed address when direct checks fail. The optional background discovery feature observes eligible DNS answers and checks sites asynchronously. The first connection can take the original path. Retry the site after verification.
- **Pause** by turning off automatic discovery. Previously saved names can be rechecked. **Forget** lets a site be learned again. **Always direct** adds an exclusion. **Clear learned routes** keeps manual rules, scopes, apps and filters. Only a limited set of recently saved names is checked immediately at startup.
- **Applications** matches dedicated application groups in the current user session. A launcher, interpreter, shared group, sandbox or an app that hands off to another process may evade matching. Launch through RouteLeap for an initial dedicated scope. Name-based matching requires separate confirmation and can cover unrelated installations with the same basename.
- **Game mode** sends only TCP/443 on selected addresses into the tunnel. UDP including QUIC and voice uses the existing path. This turns off whole-app routing. No latency or compatibility guarantee.
- **Ad and tracker controls** use small built-in domain lists. Optional UTF-8 .txt lists support up to 4 MiB and 100,000 entries. Examples include `block ads.shop.org`, `*.ads.shop.org`, `allow billing.shop.org` and `direct Game`. Direct app names are case-sensitive and count toward the 32-app limit. Edit filters while disconnected. A shared hostname cannot reliably distinguish a video from its ads.
- **DNS over HTTPS** is off by default. When enabled, selected public Smart and Tunnel domains and permitted subdomains can send IPv4 queries to Cloudflare. A failure falls back to the system resolver, which may be unencrypted. Browser DNS, non-stub resolvers, caches, IPv6 and applications using direct IP addresses can bypass DNS features. Synthesized replies do not provide DNSSEC validation.

## Privacy, recovery and updates

Profiles, saved names and rules are personal data. The desktop uses encrypted settings in `~/.config/routeleap/panel.json` or the corresponding XDG location. Preview 1 settings migrate on a successful save. An unlocked keyring protects the encryption key. Temporary mode does not overwrite an unreadable file. External profiles remain separate.

Experimental WARP registration requires accepting Cloudflare's terms and explicitly registering. Cloudflare sees the connection, generated public key and device registration fields. The private key remains local. The integration is unofficial and the provider may refuse it. Removing a local profile does not cancel a provider registration. No VPN server or account is included.

Discovery and diagnostics can make DNS, TLS and HTTPS requests. The optional startup probe contacts www.cloudflare.com. GitHub receives release requests when you check manually or enable a 12-hour check while the panel runs. Installation is separate and needs confirmation, a modern system GitHub CLI with attestation support, Polkit and both attested packages. The updater checks the repository, source branch, workflow and package identity. A failed startup check triggers an attempt to restore the old package. Preview 1 users must upgrade manually.

Only IPv4 is routed. There is no kill switch. A shared address can affect more than one site. One RouteLeap session per network namespace. Disconnect or use the tray's emergency stop to restore the session's routing. A separate cleanup process watches the helper. If both processes terminate, reopen the panel, choose **Connection Doctor → Clean up session** while disconnected and approve the request. Recovery verifies the session record under /run, user, lock, interface identity, rules and table handles. Early startup failures, a missing record or external changes can prevent cleanup. Stop and check the machine before reconnecting if cleanup is incomplete. An ordinary reboot clears these temporary kernel objects.

A change in the default network or a return from suspend triggers new route checks. This does not guarantee that an existing TCP connection survives the change. **Ctrl+Alt+F10** invokes emergency stop while the panel has keyboard focus.

**Quit** ends a hidden session. To uninstall, disconnect, turn off login startup and quit, then run `sudo apt remove routeleap`. To remove encrypted data as well, use **Erase local data and quit** while disconnected before uninstalling. This leaves external profile files untouched.

## Türkçe

Ubuntu 24.04 x64 için yukarıdaki paketi indirin. Önceki sürüm açıksa bağlantıyı kesip uygulamadan çıkın. Kurulum komutlarını indirme klasöründe çalıştırın. Paneli normal kullanıcı olarak açın. Yetki için Polkit, kayıtlı profiller için açık bir masaüstü anahtarlığı gerekir.

**Profil seç** harici WireGuard dosyanızı yerinde kullanır. **Profiller · WARP** sekiz şifreli kayıt alanı sunar. WARP kaydı deneyseldir. Cloudflare koşullarını kabul edip ayrıca onay verdiğinizde kayıt isteği gönderilir. Sağlayıcı kaydı reddedebilir. Yerel kaydı silmek Cloudflare kaydını iptal etmez.

**Siteler** bölümünde hedefi ve yolu seçin. **Akıllı** mod önce doğrudan TLS bağlantısını sınar. Otomatik keşif açıkken uygun DNS yanıtlarından yeni siteler öğrenilebilir. İlk bağlantıyı tekrar denemeniz gerekebilir. **Yollar** sekmesinde uygulamaları, siteleri ve istisnaları birlikte arayabilirsiniz. Öğrenilenleri temizlemek elle eklenen kuralları ve istisnaları korur.

Uygulamaları bağlanmadan önce etkinleştirin. Ayrı bir systemd grubunda çalışan uygulamalar tanınabilir. Paylaşılan işlem grupları, ilk paketler ve farklı bir sürece aktarılan bağlantılar kapsam dışında kalabilir. Oyun modunda seçili IPv4 adresleri için yalnızca TCP 443 tünele gider. Ses ve QUIC dahil UDP normal yolda kalır. Ses kalitesi ve ping garantisi yoktur.

DNS özellikleri systemd-resolved yerel IPv4 çözücüsünü gerektirir. Tarayıcının kendi DNS’i bunları atlayabilir. İsteğe bağlı HTTPS DNS seçilen sitelerin IPv4 sorgularını Cloudflare’a gönderir. Hata halinde sistem DNS’ine dönülür ve sorgular şifresiz gidebilir. Reklam filtresi yalnızca ayrı alan adlarını ayırabilir. IPv6 yönlendirilmez. Tünel durduğunda trafik engellenmez.

Tepsiden **Acil durdur** etkin bağlantıyı keser. Ağ yardımcısı kapanırsa ayrı bir süreç geçici kuralları temizlemeyi dener. İki süreç de kapanırsa paneli yeniden açın ve bağlantı kapalıyken **Bağlantı Doktoru → Oturumu temizle** seçeneğini kullanın. Kurtarma için internet gerekmez. Sahipliği doğrulanamayan kurallar temizlenmez. Panel kapatıldığında tepsi kullanılabiliyorsa çalışmaya devam eder. Kaldırmak için bağlantıyı kesin, oturum açılışını devre dışı bırakıp uygulamadan çıkın ve `sudo apt remove routeleap` çalıştırın. İsteğe bağlı veri temizliğini paketi kaldırmadan önce yapın. Harici .conf dosyaları korunur.

## Build and verification

The Linux panel and networking helpers use Python and PyQt5. The routing policy is Rust. Build from the matching source archive or branch with a recent stable rustc and dpkg on Ubuntu 24.04. The build reads the shared files `src/client_hello.rs` and `src/public-suffixes.txt` from the repository root.

```sh
cd linux
sh packaging/build.sh
QT_QPA_PLATFORM=offscreen /usr/bin/python3 -B -m unittest discover -s tests
```

The shared Public Suffix List extract retains its [MPL 2.0](https://mozilla.org/MPL/2.0/) notice.

The privileged integration suite installs and removes packages. Use only a disposable Ubuntu test VM. [License](../LICENSE)
