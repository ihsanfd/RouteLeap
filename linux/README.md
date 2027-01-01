# RouteLeap for Linux · 0.4.3 Preview 1

Choose the sites and applications that use WireGuard. Unselected traffic normally stays on your existing connection. Shared destinations can affect routing. Built for **Ubuntu Desktop 24.04 x86-64**. English and Türkçe.

[Download the Debian package](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.4.3-preview.1/routeleap_0.4.3-preview.1_amd64.deb) · [Release notes and checksums](https://github.com/ihsanfd/RouteLeap/releases/tag/linux-v0.4.3-preview.1) · [Windows comparison and test coverage](docs/parity.md) · [Türkçe](#türkçe)

![RouteLeap desktop on Linux](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.4.3-preview.1/RouteLeap-Linux-en.png)

## Install or upgrade

Disconnect and quit any previous instance. From the directory containing the verified package, run

```sh
sudo apt install ./routeleap_0.4.3-preview.1_amd64.deb
routeleap
```

Open the panel as your regular desktop user. You need a graphical Polkit agent. A Secret Service keyring such as GNOME Keyring is required for saved profiles and encrypted preferences. Application matching uses a systemd user session, cgroup v2 and nftables. DNS features require the systemd-resolved IPv4 stub over both UDP and TCP.

1. **First connection** opens the import and optional registration dialog. Choose a single-peer WireGuard configuration you are authorized to use. **Choose profile** references an external file. Keep it private and readable by your user. **Profiles · WARP** can import a copy into one of eight encrypted slots. Check syntax offline with `routeleap --check-profile /path/to/client.conf`.
2. For a site, add its domain and choose **Tunnel**, **Direct** or **Smart**. You can also add a public IPv4 or IPv6 address with a fixed route. For apps, enable app routing before connecting and choose an executable. Your peer must allow 0.0.0.0/0 for app routing.
3. Select **Connect** and approve the session helper. **Interface ready** describes local configuration. The handshake indicates peer contact. **Tunnel verified** requires a separate successful TLS/HTTP check to www.cloudflare.com. The check is optional.
4. Open **Routes** to search sites, apps, exclusions and learned names. **Connection Doctor** can compare a public site directly and through WireGuard. Application observation shows up to 60 seconds of TCP and UDP counters. **Test service** checks the Discord public gateway response or the Roblox home page on the current IPv4 path. The selected service sees your exit IP. No account, token or cookie is required. These checks do not establish login, voice or gameplay.

## Changes in 0.4.3

- Connection Doctor separates IPv4 and IPv6 results. A network change invalidates the earlier comparison. Look for the two results beside each site.
- A local DNS timeout or SERVFAIL can trigger one TCP retry to the same system resolver within a shared three-second budget. The resolver still selects the upstream server.
- Unrelated rule edits can retain pending lookups and live routes. A direct exclusion withdraws known matching destinations while other names are being checked.
- Login can wait up to five minutes for a missing external profile with a previously saved fingerprint. An edited profile needs confirmation. Discord shares this deadline with connection readiness.

## Desktop controls

- **Choose a profile.** On first use, create a WARP profile after reviewing the provider terms or import your own. While disconnected, drop one local WireGuard `.conf` on the window. Choose Save, Save and connect, or Cancel. The original is untouched.
- **Find a route.** Ctrl+F opens Routes and focuses search. Enter selects the first match. Esc in the search field clears it. Select a grouped row to see the base and www results separately.
- **Wait for Discord at login.** This is off by default. Enable both sign-in options, turn off Discord’s own startup, add a Discord tunnel rule, then opt in under Settings and connect once. On the next matching login RouteLeap waits up to five minutes for an authorized session, a WireGuard handshake and an applied route. A conflicting direct rule prevents launch. Requires the standard Discord Debian package in `/usr/share/discord`. Snap and Flatpak launches are unsupported.
- **Check a disconnected session.** Open Connection Doctor to inspect local rules, the session record and both DNS transports on the local resolver. The optional network comparison uses DNS and HTTPS over IPv4 and IPv6 to example.com and www.iana.org, which see the exit address. Open the doctor before connecting for a recent baseline. Routing can pause after repeated matching losses of both controls on every previously working family, or repeated failure of both local DNS transports while the observer is active. A working control on either family prevents a network pause. Reconnect manually when ready.
- **Restore my internet** ends the current session or requests permission to clean up an interrupted one. RouteLeap checks its saved policy rows, table names and link after removal. It does not reset the system firewall or fix an ISP outage.
- **Repair offline.** After quitting, run `sudo /usr/sbin/routeleap-repair --check` to inspect the installed runtime and `sudo /usr/sbin/routeleap-repair` to restore damaged or missing program files. Requires an intact matching archive, repair utility, system dependencies and parent folders. Profiles and settings are outside the archive.
- Slow TCP clients now wait outside the DNS worker pool. UDP and TCP have separate bounded quotas. Under heavy load excess requests can still time out. Equal IPv4 and IPv6 exclusions reuse the compiled sets while local networks are unchanged.

## Reconnecting and saved destinations

- **Recover after an outage.** Leave the panel running, including in the tray. The authorized helper waits for a missing peer name or unavailable transport route. It retries with bounded backoff and no attempt limit. On a long interruption the tray can notify you. Choose **Try now** to shorten the wait. The session report separates a configured interface from a verified tunnel.
- **Resume at sign-in.** Enable **Open at login** and **Resume last connection request**, then connect once. Returning to the same desktop account uses the same profile. A changed file or slot requires a manual decision. Explicit disconnect, emergency stop and Quit cancel the request. The first migration honors an earlier connect-at-login opt-in. The desktop can still require a keyring unlock or Polkit approval. Denied permission, unexpected helper exit or incomplete cleanup require attention.
- **Renew active saved sites.** A fresh local DNS answer for a saved site can wait up to 2.5 seconds for a matching route when verification is pending. Other names skip this wait. Recently used saved sites have a bounded 15-minute recheck window. Renewals compare address sets and retest the path. A changed network cancels the old generation.
- **See the recent path.** When supported, Routes shows recent TCP or UDP port 443 traffic at a matching address, including direct TCP resets. An observed reset can request a fresh check of just that site. It never grants a tunnel rule by itself. The browser may need a new connection. Linux routes by destination and user. A shared address, an independent resolver, or an old cached address can still prevent attribution.

## Choose the scope

- **Smart** checks the direct TLS path first. A route requires verified tunnel success on every observed address when direct checks fail. The optional background discovery feature observes eligible DNS answers and checks sites asynchronously. The first connection can take the original path. Retry the site after verification.
- **Pause** by turning off automatic discovery. Previously saved names can be rechecked. **Forget** lets a site be learned again. **Always direct** adds an exclusion. **Clear learned routes** keeps manual rules, scopes, apps and filters. Only a limited set of recently saved names is checked immediately at startup.
- **Applications** shows which matcher is available for a selected rule. It can distinguish executables even inside a shared cgroup. On a compatible kernel with BTF and libbpf, RouteLeap tags new IPv4 and compatible IPv6 TCP/UDP sockets by executable, desktop user and network namespace. This includes the first new connection after policy activation. Reopen existing connections after changing rules. For a replaced executable, reselect it or reconnect. If socket tagging is unavailable, RouteLeap matches verified dedicated groups. Launch through RouteLeap to create one. Shared interpreters, sandboxed apps, pre-existing sockets, alternative mount paths and handoffs to other processes can still escape matching. Name-based matching requires separate confirmation and can cover unrelated installations with the same basename.
- **Learn apps from two verified sites** is a separate opt-in. Enable site learning and app routing, then confirm the application option. A local unprivileged check uses /proc to associate your open TCP/443 sockets with two different learned sites on separate IP addresses. It does not inspect message content. Connections can be simultaneous or observed within 20 seconds while both verified site routes remain active. Browsers, interpreters and ambiguous matches are skipped where identifiable. Address sharing can still produce errors. The panel stores up to 16 learned paths in its encrypted settings, with no socket or IP history. The resulting rule covers new TCP and UDP traffic to other sites too. Manual rules and direct exceptions take priority. Review or remove learned entries on **Routes**.
- **Game mode** sends only TCP/443 on selected addresses into the tunnel. UDP including QUIC and voice uses the existing path. This turns off whole-app routing. No latency or compatibility guarantee.
- **Ad and tracker controls** use small built-in domain lists. Optional UTF-8 .txt lists support up to 4 MiB and 100,000 entries. Examples include `block ads.shop.org`, `*.ads.shop.org`, `allow billing.shop.org` and `direct Game`. Direct app names are case-sensitive and count toward the 32-app limit. Edit filters while disconnected. A shared hostname cannot reliably distinguish a video from its ads.
- **DNS over HTTPS** is off by default. When enabled, selected public Smart and Tunnel domains and permitted subdomains can send IPv4 queries to Cloudflare. A failure falls back to the system resolver, which may be unencrypted. Browser DNS, non-stub resolvers, caches, IPv6 and applications using direct IP addresses can bypass DNS features. Synthesized replies do not provide DNSSEC validation.
- **Retry failed DNS** separately lets Cloudflare resolve certain failed requests for selected or saved names. **Prefer IPv4** can withhold eligible unsigned IPv6 answers and optional IPv6 hints for selected domains with recent public IPv4 evidence. Both choices start off. This does not disable IPv6 on the system.
- **Endpoint failover** uses up to three other public IPv4 addresses resolved for the same WireGuard hostname. The key, port, profile and MTU stay fixed. Initial fallback requires outgoing attempts without a handshake. After sustained failure the helper can resolve the same hostname again. A numeric endpoint is fixed.

## Privacy, recovery and updates

Profiles, saved names and rules are personal data. The desktop uses encrypted settings in `~/.config/routeleap/panel.json` or the corresponding XDG location. Preview 1 settings migrate on a successful save. An unlocked keyring protects the encryption key. Temporary mode does not overwrite an unreadable file. External profiles remain separate.

Experimental WARP registration requires accepting Cloudflare's terms and explicitly registering. Cloudflare sees the connection, generated public key and device registration fields. The private key remains local. The integration is unofficial and the provider may refuse it. Removing a local profile does not cancel a provider registration. No VPN server or account is included.

Discovery and diagnostics can make DNS, TLS and HTTPS requests. The optional startup probe contacts www.cloudflare.com. Connection recovery uses WireGuard peer traffic and local route checks. With persistent keepalive off, RouteLeap can briefly enable it on its own interface to request an empty peer packet and immediately restore the setting. A local interface or handshake alone cannot confirm page delivery.

The encrypted settings include a fingerprint of the last requested profile and up to 192 timestamped session codes. The event list contains no destination names, addresses, keys or packet contents. On supported systems a temporary nftables table observes the selected user's traffic to up to 1,024 unambiguous active addresses. Address and TCP tuple observations expire after 30 seconds and are discarded on cleanup. No packet contents are stored or uploaded.

 GitHub receives release requests when you check manually or enable a 12-hour check while the panel runs. Installation is separate and needs confirmation, a modern system GitHub CLI with attestation support, Polkit and both attested packages. The updater checks the repository, source branch, workflow and package identity. A failed startup check triggers an attempt to restore the old package. Preview 1 users must upgrade manually.

Selective IPv6 needs an enabled IPv6 stack, a usable IPv6 source in the WireGuard profile, a peer allowing `::/0` and MTU ≥ 1280. Keep the IPv4 source and IPv4 endpoint. IPv6-only profiles and IPv6 transport to the peer are unsupported. There is no kill switch. A shared address can affect more than one site. One RouteLeap session per network namespace. Disconnect or use the tray's emergency stop to restore the session's routing. A separate cleanup process watches the helper. If both processes terminate, reopen the panel, choose **Connection Doctor → Clean up session** while disconnected and approve the request. Recovery verifies the session record under /run, user, lock, interface identity, rules and table handles. Early startup failures, a missing record or external changes can prevent cleanup. Stop and check the machine before reconnecting if cleanup is incomplete. An ordinary reboot clears these temporary kernel objects.

A change in the default network or a return from suspend triggers new route checks. This does not guarantee that an existing TCP connection survives the change. Use **Emergency stop** in the desktop launcher or assign a free keyboard shortcut to `routeleap --emergency-stop`. The command only asks your running panel to disconnect. It does not start a panel or prove recovery. On supported Wayland desktops the Connection Doctor can request a shortcut for this session through the GlobalShortcuts portal (requires python3-gi). Some desktops reserve Ctrl+Alt+F10.

**Quit** ends a hidden session. To uninstall, disconnect, turn off login startup and quit, then run `sudo apt remove routeleap`. To remove encrypted data as well, use **Erase local data and quit** while disconnected before uninstalling. This leaves external profile files untouched.

## Türkçe

**0.4.3 ön sürümü**

Ubuntu 24.04 x64 için [Linux paketini indir](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.4.3-preview.1/routeleap_0.4.3-preview.1_amd64.deb). Önce bağlantıyı kesin ve uygulamadan çıkın. İndirme klasöründe `sudo apt install ./routeleap_0.4.3-preview.1_amd64.deb` komutunu çalıştırın.

- Bağlantı Doktoru IPv4 ve IPv6 sonuçlarını ayrı gösterir. Ağ değiştiğinde önceki karşılaştırmayı kullanmaz.
- Yerel DNS zaman aşımında veya SERVFAIL yanıtında aynı çözücüye en fazla bir kez TCP ile yeniden sorulur. İki deneme için toplam süre üç saniyedir.
- İlgisiz bir kural değiştiğinde geçerli sorgular ve yollar korunabilir. Yeni doğrudan istisnaya ait bilinen hedefler diğer sorguların bitmesini beklemez.
- Oturum açılışında daha önce doğrulanmış harici profil dosyası gecikirse beş dakikaya kadar beklenir. Dosya değiştiyse elle onay gerekir. Discord başlangıcı bu süreyi paylaşır.

**Masaüstü seçenekleri**

- İlk bağlantıda WARP profili oluşturabilir veya kendi profilinizi seçebilirsiniz. Bağlantı kapalıyken pencereye tek bir yerel `.conf` dosyası bırakın. Kaydetme ve bağlanma için ayrı seçenekler vardır.
- **Ctrl+F** Yollar’da aramayı açar. **Enter** ilk sonucu seçer. Arama alanında **Esc** filtreyi temizler. Gruplu satırı seçince her iki adresin sonucu görünür.
- **Bağlantı Doktoru** bağlantı kapalıyken de çalışır. Bağlanmadan önce açın. **Ağı karşılaştır** seçeneği example.com ve www.iana.org adreslerine IPv4 ve IPv6 ile DNS ve HTTPS denetimi yapar. İki site de çıkış IP’nizi görür. Bir sitenin veya tek başına bir adres ailesinin kaybı, diğerinde başarılı bir kontrol varken yönlendirmeyi durdurmaz. Önceden çalışan tüm ailelerde iki hedefin de aynı biçimde tekrar başarısız olması veya izleme açıkken iki yerel DNS taşımasının birden tekrar kaybolması yönlendirmeyi duraklatabilir. Kontrolden sonra **Bağlan**’ı seçin.
- **İnternetimi geri getir** etkin oturumu durdurur. Oturum yarım kalmışsa yönetici onayıyla uygulamanın kendi kurallarını kaldırmayı dener ve sonucu denetler. Ev ağını sıfırlamaz.
- Kurulum dosyası silindiyse uygulamadan çıkın. Çevrimdışı kontrol için `sudo /usr/sbin/routeleap-repair --check`, uygulama dosyalarını onarmak için `sudo /usr/sbin/routeleap-repair` çalıştırın. Onarım aracı, arşiv, sistem bağımlılıkları ve üst klasörler sağlam olmalıdır. Kaldırmak için `sudo apt remove routeleap` kullanın.
- Discord’u bekletme varsayılan olarak kapalıdır. Aşağıdaki iki oturum seçeneğini açın, Discord’un otomatik başlatmasını kapatın, tünel kuralı ekleyin ve Ayarlar’dan Discord seçeneğini etkinleştirin. Sonraki oturumda en fazla beş dakika beklenir. Yalnızca standart Discord `.deb` kurulumu desteklenir.
- Yavaş TCP istemcileri için bekleme DNS işçilerinden ayrıldı. UDP ve TCP için ayrı sınırlar var. Aşırı yükte bazı sorgular yine zaman aşımına uğrayabilir.

**Yeniden bağlanma** · Ağ yolu veya sunucu adı kullanılamadığında yetki verilmiş yardımcı yeniden dener. Panel tepsideyken de çalışır. **Şimdi dene** beklemeyi kısaltır. Oturum raporunda son hata, son başarı ve sonraki deneme görünür. Yerel arayüzün hazır olması, belirli bir sitenin açıldığını kanıtlamaz.

**Oturum açınca başlat** ve **Son bağlantı isteğini sürdür** seçeneklerini açıp bir kez bağlanın. Aynı hesapla tekrar oturum açtığınızda aynı profille devam edilir. Elle bağlantıyı kesmek, acil durdurma veya uygulamadan çıkmak isteği iptal eder. Profil değiştiğinde, anahtarlık kilitliyken veya yetki gerektiğinde kullanıcı müdahalesi gerekebilir.

Etkin kayıtlı hedefler yeniden denetlenir. Eski bir eşleşmeyi yenilemek için yalnızca ilgili kayıtlı adın yerel DNS yanıtı en fazla 2,5 saniye bekleyebilir. Yollar ekranındaki gözlem, son 30 saniyede aynı adrese giden 443 numaralı bağlantı noktası trafiğini gösterir. Ortak IP’ler ve tarayıcıya özel DNS ayırt etmeyi sınırlayabilir. Şifreli tercihlerde son profilin özeti ve en fazla 192 zaman damgalı olay kodu tutulur. Geçici trafik gözlemleri diske yazılmaz.

Ubuntu 24.04 x64 için yukarıdaki paketi indirin. Önceki sürüm açıksa bağlantıyı kesip uygulamadan çıkın. Kurulum komutlarını indirme klasöründe çalıştırın. Paneli normal kullanıcı olarak açın. Yetki için Polkit, kayıtlı profiller için açık bir masaüstü anahtarlığı gerekir.

**İlk bağlantı** ile profil içe aktarabilir veya ayrı onay vererek WARP kaydını başlatabilirsiniz. **Profil seç** harici WireGuard dosyanızı yerinde kullanır. **Profiller · WARP** sekiz şifreli kayıt alanı sunar. WARP kaydı deneyseldir. Cloudflare koşullarını kabul edip ayrıca onay verdiğinizde kayıt isteği gönderilir. Sağlayıcı kaydı reddedebilir. Yerel kaydı silmek Cloudflare kaydını iptal etmez.

**Siteler** bölümünde hedefi ve yolu seçin. **Akıllı** mod önce doğrudan TLS bağlantısını sınar. Otomatik keşif açıkken uygun DNS yanıtlarından yeni siteler öğrenilebilir. İlk bağlantıyı tekrar denemeniz gerekebilir. **Yollar** sekmesinde uygulamaları, siteleri ve istisnaları birlikte arayabilirsiniz. Öğrenilenleri temizlemek elle eklenen kuralları ve istisnaları korur.

Uygulamaları bağlanmadan önce etkinleştirin. Çekirdek desteği ve libbpf varsa aynı işlem grubundaki uygulamalar yeni TCP ve UDP bağlantılarında ayrı tanınır. Bu destek yoksa yalnızca doğrulanabilen ayrı gruplar kullanılır. Eski bağlantıları yeniden açın. Program dosyası değiştiyse yeniden seçin veya tüneli yeniden başlatın. Ortak yorumlayıcılar, korumalı uygulamalar ve işlemi devralan başka programlar kapsam dışında kalabilir. Oyun modunda seçili IPv4 adresleri için yalnızca TCP 443 tünele gider. Ses ve QUIC dahil UDP normal yolda kalır. Ses kalitesi ve ping garantisi yoktur.

DNS özellikleri systemd-resolved yerel IPv4 çözücüsünü gerektirir. Tarayıcının kendi DNS’i bunları atlayabilir. İsteğe bağlı HTTPS DNS seçilen sitelerin IPv4 sorgularını Cloudflare’a gönderir. Hata halinde sistem DNS’ine dönülür ve sorgular şifresiz gidebilir. Reklam filtresi yalnızca ayrı alan adlarını ayırabilir. Seçici IPv6 için sistemde IPv6 açık olmalı, profilde bir IPv6 adresi, `::/0` ve en az 1280 MTU bulunmalıdır. WireGuard sunucusuna dış bağlantı ve profilin ana adresi hâlâ IPv4 gerektirir. Tünel durduğunda trafik engellenmez.

**İki doğrulanmış siteden uygulama öğren** ayrı bir onayla açılır. Site öğrenme ve uygulama yönlendirme açık olmalıdır. Aynı uygulamanın iki ayrı öğrenilmiş siteye farklı IP adresleri üzerinden TCP 443 bağlantısı kurması aranır. İki site yolu da geçerliyken en fazla 20 saniye arayla gözlenen bağlantılar birlikte değerlendirilebilir. Yalnızca kendi işlemleriniz yerel olarak eşleştirilir. Mesaj içerikleri okunmaz. En fazla 16 uygulama yolu şifreli ayarlarda tutulur. IP geçmişi saklanmaz. Kural uygulamanın diğer sitelere giden yeni TCP ve UDP bağlantılarını da kapsar. Ortak sunucular hatalı eşleşme yaratabilir. **Yollar** sekmesinden kuralı kaldırabilir veya uygulamayı doğrudan bağlantıda tutabilirsiniz.

**Bağlantı Doktoru → Hizmeti dene** ile Discord’un herkese açık Gateway yanıtını veya Roblox ana sayfasını kontrol edebilirsiniz. Hizmet çıkış IP adresinizi görür. Oturum açılmaz, ses ve oyun sınanmaz. **Hatalı DNS yanıtında Cloudflare’ı dene** uygun seçili veya kayıtlı alan adlarını Cloudflare’a iletebilir. **Seçili sitelerde IPv4’ü tercih et** ancak geçerli bir genel IPv4 yanıtı görüldüğünde devreye girer. İki seçenek de kapalı başlar.

Sunucunun adı birden fazla genel IPv4 adresine çözülüyorsa ve ilk el sıkışması gerçekleşmezse aynı anahtar ve bağlantı noktasıyla en fazla üç alternatif denenir. Başka bir profile geçilmez.

Uygulama simgesinin menüsünü kullanabilir veya masaüstü ayarlarından `routeleap --emergency-stop` komutuna kısayol atayabilirsiniz. Destekleyen Wayland masaüstlerinde Bağlantı Doktoru açık oturum için kısayol isteyebilir. Komut çalışan panele durdurma isteği gönderir. Temizliği ayrıca kontrol edin.

Tepsiden **Acil durdur** etkin bağlantıyı keser. Ağ yardımcısı kapanırsa ayrı bir süreç geçici kuralları temizlemeyi dener. İki süreç de kapanırsa paneli yeniden açın ve bağlantı kapalıyken **Bağlantı Doktoru → İnternetimi geri getir** seçeneğini kullanın. Kurtarma için internet gerekmez. Sahipliği doğrulanamayan kurallar temizlenmez. Panel kapatıldığında tepsi kullanılabiliyorsa çalışmaya devam eder. Kaldırmak için bağlantıyı kesin, oturum açılışını devre dışı bırakıp uygulamadan çıkın ve `sudo apt remove routeleap` çalıştırın. İsteğe bağlı veri temizliğini paketi kaldırmadan önce yapın. Harici .conf dosyaları korunur.

## Build and verification

The Linux panel and networking helpers use Python and PyQt5. The routing policy is Rust. Build from the matching source archive or branch with a recent stable rustc, dpkg, clang-18, libbpf-dev and linux-libc-dev on Ubuntu 24.04. The build reads the shared files `src/client_hello.rs` and `src/public-suffixes.txt` from the repository root.

```sh
cd linux
sh packaging/build.sh
QT_QPA_PLATFORM=offscreen /usr/bin/python3 -B -m unittest discover -s tests
```

The shared Public Suffix List extract retains its [MPL 2.0](https://mozilla.org/MPL/2.0/) notice.

The privileged integration suite installs and removes packages. Use only a disposable Ubuntu test VM. [License](../LICENSE)
