## RouteLeap Linux 0.4.3 Preview 1 candidate

Ubuntu Desktop 24.04 x86-64. This is a test build. Leave installed public releases on their existing update channel until publication.

- Compare IPv4 and IPv6 in Connection Doctor. A change of network clears the previous comparison.
- Keep unrelated pending site checks during rule edits. Apply direct exclusions to known addresses promptly.
- Retry transient local DNS failures once with a bounded TCP request to the same resolver.
- Wait for a previously selected external profile during login. Discord still requires a current route and an authorized session.
- The upgrade test uses the 0.4.0 Preview 1 updater and includes forced rollback.

### Türkçe

Bu paket Ubuntu 24.04 x64 için test adayıdır. Bağlantı Doktoru IPv4 ve IPv6 sonuçlarını ayırır. DNS denemeleri sınırlıdır. İlgisiz kural değişikliklerinde bekleyen sorgular korunur. Geciken harici profil ve Discord başlangıcı ortak bir süreye tabidir.

### Limits

The Linux peer endpoint requires IPv4. Client applications may use independent DNS. Sign-in, voice, game latency and any particular ISP remain outside the controlled tests. No release or automatic installation is requested by this build.
