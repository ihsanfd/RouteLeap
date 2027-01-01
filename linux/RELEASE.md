## RouteLeap Linux 0.4.3 Preview 1

[Download for Ubuntu Desktop 24.04 x86-64](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.4.3-preview.1/routeleap_0.4.3-preview.1_amd64.deb) · [Setup and recovery](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.4.3-preview.1/linux/README.md)

Disconnect and quit the previous version. In the download folder run `sudo apt install ./routeleap_0.4.3-preview.1_amd64.deb` and start `routeleap` as your regular user. The attached provenance bundle and checksums cover the Linux preview.

- Compare IPv4 and IPv6 in Connection Doctor. A change of network clears the previous comparison.
- Keep unrelated pending site checks during rule edits. Apply direct exclusions to known addresses promptly.
- Retry transient local DNS failures once with a bounded TCP request to the same resolver.
- Wait for a previously selected external profile during login. Discord still requires a current route and an authorized session.
- The upgrade test uses the 0.4.0 Preview 1 updater and includes forced rollback.

### Türkçe

Bu ön sürüm Ubuntu 24.04 x64 içindir. Bağlantıyı kesin ve uygulamadan çıkın. İndirme klasöründe yukarıdaki kurulum komutunu çalıştırın. Önceki paketi kaldırmanız gerekmez. Bağlantı Doktoru IPv4 ve IPv6 sonuçlarını ayırır. DNS denemeleri sınırlıdır. İlgisiz kural değişikliklerinde bekleyen sorgular korunur. Geciken harici profil ve Discord başlangıcı ortak bir süreye tabidir.

### Limits

The Linux peer endpoint requires IPv4. Client applications may use independent DNS. Sign-in, voice, game latency and any particular ISP remain outside the controlled tests.
