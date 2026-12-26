# RouteLeap for Linux · Desktop Preview

Choose which sites and applications use WireGuard. This is the Linux preview for **Ubuntu 24.04 x86-64**, separate from the Windows release. It shares Rust host and IPv4 checks with the Windows source, uses a Rust route policy engine, and controls Linux WireGuard with a Python helper and a PyQt5 panel. English and Turkish are available.

## Install

Download the Debian package from the [Linux pre-release](https://github.com/ihsanfd/RouteLeap/releases/tag/linux-v0.1.0-preview.1). In the download directory run

```sh
sudo apt install ./routeleap_0.1.0-preview.1_amd64.deb
routeleap
```

Run the panel as your desktop user. A graphical Polkit authentication agent must be available. Choose an existing single-peer WireGuard .conf you are authorized to use. Your own user must be able to read the file. Keep it private (mode 600). The file stays in place. RouteLeap stores paths and rules as local JSON readable by your user, without an additional encryption layer. It does not copy the private key to preferences. To check syntax without opening the panel, run `routeleap --check-profile /path/to/client.conf`.

Add a public IPv4 address or an exact site name, then select **Connect**. Approve the session helper. The first routed connection can initiate the handshake. “Interface ready” means the local interface is configured. The handshake and byte counters show separate evidence of communication with the peer.

- **Tunnel** adds IPv4 routes for the selected addresses, subject to the peer's AllowedIPs.
- **Direct** excludes matching addresses from RouteLeap. Existing routing policies on your machine still apply.
- **Smart** compares verified TLS connections on port 443 for the names you enter. It routes a site if the direct attempts fail and each resolved address succeeds over WireGuard. Clearing learned routes keeps your manual rules. Smart can learn again on the next check.
- **Applications** requires a systemd user session, cgroup v2, kernel socket matching, nftables, and a peer allowing 0.0.0.0/0. Enable before connecting. Launch an executable from this panel. Existing instances and programs that leave the selected scope may stay on their original path.
- **Observe an app** counts IPv4 TCP and UDP packets for a running launch for up to 60 seconds. The counters refer to its systemd scope and can include child processes. Linux socket matching can miss traffic, including some incoming UDP packets. These counts cannot establish call quality or a successful login.
- **Game mode** routes only TCP port 443 for selected IPv4 addresses. All UDP, including voice and QUIC, follows existing routes. This can leave voice chat or a website unreachable. This mode turns off whole-app routing.
- **Check for updates** requests public release metadata from GitHub only on click. The panel recognizes Linux releases and asks before opening a new version's GitHub page. Download and install packages manually. GitHub receives normal connection metadata.
- **Disconnect** removes the session rules. Use **Quit** from the tray to exit. Disconnect and quit before removing with `sudo apt remove routeleap`. Preferences in ~/.config/routeleap/panel.json (or XDG_CONFIG_HOME) are kept.

## Scope

Only IPv4 is routed. No kill switch. This preview uses system DNS, rechecks selected names about once a minute, and doesn't replace your resolver. DNS lookups, IPv6, browser DNS and cached or shared addresses can take another path. Host routes work at IP level and can affect unrelated sites at the same address. A known direct exception wins over overlapping tunnel routes. One active session per machine. Keep the profile's DNS and IPv6 needs in mind as these settings are ignored. Profile hooks are rejected. No WARP enrollment, system-wide discovery of new sites, or automatic update installation. The user chooses which names to check. Only configured Smart sites receive automatic connectivity probes.

## Differences from Windows 0.3.0

You need your own profile. Smart works on a list of up to 64 rules for exact sites and IP addresses. It cannot discover all destinations from system traffic and the app launcher does not intercept already running processes. There is no separate per-executable direct rule, wildcard scope editor, DNS ad/tracker filter, custom filter list, or equivalent of the Windows site repair tool. Connection Doctor shows peer contact and traffic. Updates are manual with no background service, signed update manifest or integrated rollback. The SHA256SUMS file lets you check a download against the published files.

## Türkçe

Ubuntu 24.04 x64 için Linux ön sürümü. Yukarıdaki komutlarla paketi kurun ve paneli normal kullanıcı olarak açın. Türkçe düğmesiyle dili değiştirebilirsiniz. Kendi WireGuard profilinizi seçin. Site veya genel IPv4 adresini ekleyip **Bağlan**’ı seçin. Yetki isteyen yardımcı yalnızca bağlantı boyunca çalışır.

**Akıllı** mod eklediğiniz siteleri TLS üzerinden karşılaştırır. **Doğrudan** seçimi bilinen çakışmalarda önceliklidir. **Uygulamalar** bölümünden yeni başlattığınız programlar desteklenir. Sistem DNS'i değişmez. Ortak IP adresleri diğer siteleri de etkileyebilir. **Oyun modu** seçtiğiniz adreslerde yalnız TCP 443 trafiğini yönlendirir. UDP, ses ve QUIC trafiği olağan yolu izler. Bu modda uygulamanın tamamını yönlendirme seçeneği kapanır. **Uygulama gözlemi** panelden açtığınız uygulamanın işlem grubunda IPv4 TCP ve UDP paketlerini 60 saniyeye kadar sayar. Bazı paketler eşleşmeyebilir. Bu veriler ses kalitesini ölçmez.

**Güncellemeleri denetle** seçeneğine basınca GitHub'daki Linux sürümleri kontrol edilir. Kurulum elle yapılır. Windows 0.3.0 ile karşılaştırıldığında deneysel WARP kaydı, tüm yeni hedefleri otomatik keşfetme, alt alan kapsamları, zaten çalışan uygulamaları yakalama, uygulamaya özel doğrudan bağlantı istisnası, gelişmiş DNS filtreleri, site onarımı ve otomatik sürüm geri alma bulunmuyor. Kurallar ve dosya yolları kullanıcıya özel bir dosyada saklanır. Ek şifreleme uygulanmaz. Özel anahtar tercih dosyasına kopyalanmaz. IPv6 yönlendirilmez. Tünel kesildiğinde trafiği engellemez. Kaldırmadan önce bağlantıyı kesin ve panelden çıkın.

## Build

From the Linux branch, use Ubuntu 24.04, a recent stable rustc, python3, python3-pyqt5 and dpkg. Run `cd linux && sh packaging/build.sh`. The generated package is in linux/dist. The source depends on the public src/client_hello.rs at the same revision. See tests/integration.py for the isolated Linux test. Run privileged integration tests only inside a throwaway Ubuntu VM.

[AGPL-3.0-only](../LICENSE)
