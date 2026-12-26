![RouteLeap](docs/routeleap.png)

# RouteLeap

**Windows x64 için seçici WireGuard yönlendirmesi** · `0.3.0-beta.2` · [English](README.md) · [AGPL-3.0-only](LICENSE)

Normal çalışan bağlantılarınız kendi ağınızdan devam eder. RouteLeap, farklı bir bağlantı yoluna ihtiyaç duyan site ve uygulamaları WireGuard tünelinize yönlendirir.

Akıllı öğrenme, yeni bir yol eklemeden önce doğrudan bağlantıyla tüneli karşılaştırır. İki yol da başarısızsa yalnızca bu hataya dayanarak kural oluşturmaz. Nelerin yönlendirildiğini görebilir, kendiniz site veya uygulama ekleyebilir ve istediğiniz hedefi doğrudan bağlantıda tutabilirsiniz.

RouteLeap ücretsiz bir VPN hizmeti değil, açık kaynaklı bir seçici yönlendirme aracıdır; hazır sunucu veya hesap içermez, telemetri toplamaz ve garanti verilmeksizin **olduğu gibi** sunulur.

## Kurulum

1. **Dosyayı doğrulayın.** `RouteLeap-0.3.0-beta.2-Setup.exe` dosyasının SHA-256 değerini güvenilir bir kaynaktan aldığınız `SHA256SUMS` ile karşılaştırın. Bu beta imzasızdır. SmartScreen uyarı verebilir; özetin eşleşmesi tek başına yayıncının kimliğini kanıtlamaz.
2. **Kurucuyu açın.** Windows yönetici onayını verip **Kur**’a basın. Kurucu, uygulamayı Program Files altında korumalı bir klasöre yükler ve `RouteLeapService` hizmetini kurar. Panel normal kullanıcı olarak çalışır; her bağlantıda yeniden yönetici onayı istemez.
3. **Profil seçin.** Kullanma yetkiniz olan WireGuard `.conf` dosyasını içe aktarın veya Cloudflare koşullarını inceleyerek deneysel WARP kaydını seçin. Bu entegrasyon resmî değildir; sağlayıcı kaydı reddedebilir.
4. **Bağlan**’a basın. **Tünel hazır** yazısı, WireGuard el sıkışmasının yanı sıra tünel üzerinden güvenli bir TLS bağlantısının da doğrulandığını gösterir.

**Kurucu SHA-256** · `F7845D7B8E1CE612D73E710E22EF8BCF33286191570DE870521B9F0106F43B99`

```powershell
Get-FileHash .\RouteLeap-0.3.0-beta.2-Setup.exe -Algorithm SHA256
```

Panel 12 saatte bir veya isteğiniz üzerine GitHub’daki sürümleri kontrol eder. Ön sürümleri görmek için Ayarlar’da beta sürümlerini etkinleştirin. İndirme yalnızca **Güncelle**’ye bastığınızda başlar. RouteLeap yönetici onayı istemeden önce `SHA256SUMS` dosyasının Ed25519 imzasını ve kurucunun özetini doğrular. Bu, Windows yayıncı imzasından farklıdır.

## Günlük kullanım

| Ne yapmak istiyorsunuz? | Nasıl yapılır? |
| --- | --- |
| Yeni yolların öğrenilmesini durdurmak | **Akıllı öğrenme**’yi kapatın. Kayıtlı yollar ve istisnalar çalışmaya devam eder. |
| Bir siteyi veya uygulamayı doğrudan bırakmak | **Etkin yollar**’dan kaldırın. Siz yeniden izin verene kadar **İstisnalar**’da kalır. |
| Bağlantıyı kontrol etmek | Tek bir hedef için **Tanıla ve Onar**’ı, tünel için **Bağlantı Doktoru**’nu kullanın. |
| Oturumu bitirmek | Sistem tepsisindeki simgeye sağ tıklayıp **Çıkış**’ı seçin. Pencereyi kapatmak yalnızca paneli gizler. |

Hizmet Windows ile başlar. Bağlantı kesildiğinde paket sürücüsü ve geçici DNS kuralları kaldırılır, hizmet boşta bekler. Kurulum, güncelleme ve kaldırma yönetici onayı gerektirir. Kaldırıcı, silme kutusunu işaretlemediğiniz sürece verilerinizi korur.

**Sınırlar:** RouteLeap IPv4 odaklıdır. Tüm cihazı bir VPN’den geçirmez, tünel kesildiğinde trafiği durdurmaz. Tarayıcının kendi DNS’i, şifrelenmiş sunucu adları ve paylaşılan IP adresleri yönlendirmeyi etkileyebilir. İlk kez öğrenilen bir siteyi yenilemeniz gerekebilir. Profiller ve kayıtlı kurallar Windows DPAPI ile yerel olarak şifrelenir. RouteLeap kullanım istatistiği toplamaz. [Gizlilik](PRIVACY.md) · [Güvenlik](SECURITY.md) · [Antivirüs](ANTIVIRUS.md)

**Saha testi bekleyenler:** Site güvenlik duvarının (WAF) çıkış adresini engellediği veya profilin bozuk olduğu durumda onarım, temiz Windows sanal makinesinde kurulum, ikinci bir ISS, uzun süreli çift yönlü ses ve 24/72 saatlik kesintisiz çalışma.

**Bağımlılık notu:** [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html), `boringtun` → `x25519-dalek` üzerinden gelen `curve25519-dalek` 4.1.3 ile eşleşir. Bu sürümde etkilenen AVX-512 kodu yalnızca Nightly derlemelerde kullanılabilir. Bu paket Rust Stable ile derlendi; X25519 etkilenmiyor.

## Kaynaktan derleme

Windows x64, Rust 1.101 Stable ve GNU/MinGW ile `cargo build --release --locked` komutunu çalıştırın. Bu komut ikilileri derler, hizmet kurmaz. Tam kurulum paketi için [araçları ve WinDivert arşivlerini](README.md#build-from-source) hazırlayın ve PowerShell 7.6 LTS ile `./scripts/package-windows.ps1 -Desktop` komutunu çalıştırın.

Herkese açık kaynak paketi dahili testleri içermez. Kaynaktan derlemede depo ve **açık** doğrulama anahtarı belirtilmezse güncelleme kanalı kapalıdır. Özel anahtarınızı Cargo’ya vermeyin.

[Lisans](LICENSE) · [Üçüncü taraf bildirimleri](docs/THIRD_PARTY_NOTICES.txt) · [BoringTun](scripts/boringtun-LICENSE.txt) · [WinDivert](scripts/WinDivert-LICENSE.txt)
