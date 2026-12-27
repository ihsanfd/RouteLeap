<p align="center">
  <img src="docs/routeleap.png" width="420" alt="RouteLeap">
</p>

# RouteLeap 0.3.6

**Hangi uygulama ve sitelerin WireGuard kullanacağını seçin. Diğer bağlantılarınız kendi hattınızdan devam etsin.**

Windows x64 için Rust ile geliştirildi · Kullanım istatistiği toplamaz · [English](README.md) · [AGPL-3.0](LICENSE)

**[Windows x64 için indir](https://github.com/ihsanfd/RouteLeap/releases/download/v0.3.6/RouteLeap-0.3.6-Setup.exe)** · 5,89 MB · [v0.3.6](https://github.com/ihsanfd/RouteLeap/releases/tag/v0.3.6) · [İndirmeyi doğrula](#dogrulama)

Oyun oynarken yalnızca bir site için tünele ihtiyaç duyduğunuzu düşünün. RouteLeap’te siteyi tünele yönlendirip oyunu doğrudan bağlantıda tutabilirsiniz. Bu iki tercihi birbirinden bağımsız değiştirebilirsiniz.

## RouteLeap bağlantı yolunu nasıl seçer?

- **Akıllı öğrenme** doğrudan bağlantıyı tünelle karşılaştırır. İkisi de başarısız olursa yalnızca bu hataya dayanarak kural oluşturmaz.
- **Etkin yollar** tüneli kullanan site ve uygulamaları gösterir. Kendiniz kural ekleyebilir veya bir hedefi istisnalara alabilirsiniz.
- **Bağlantı Doktoru** tüneli denetler. Bir site için **Tanıla ve Onar**’ı, seçtiğiniz uygulamanın trafiğini en çok 60 saniye izlemek için **Uygulamayı gözlemle**’yi kullanın. Çift yönlü trafik ses kalitesini doğrulamaz.

## Kurulum

Bir WireGuard profiline ihtiyacınız var. RouteLeap hazır VPN sunucusu veya hesap sunmaz.

1. [Kurucuyu doğrulayın](#dogrulama), ardından açıp **Kur**’u seçin. Kurulum, `RouteLeapService` hizmetini yüklemek için yönetici onayı ister. Panel normal Windows hesabınızla çalışır.
2. Kullanma yetkiniz olan WireGuard `.conf` dosyasını içe aktarın. Cloudflare koşullarını inceleyerek deneysel WARP kaydını da deneyebilirsiniz. Bu entegrasyon resmî değildir. Sağlayıcı kaydı reddedebilir.
3. **Bağlan**’ı seçin. **Tünel hazır** yazısı, RouteLeap’in tünel üzerinden bir TLS bağlantısını doğruladığını gösterir. Bazı site veya uygulamalarda bağlantı sorunu devam edebilir.

## Günlük kullanım

| Ne yapmak istiyorsunuz? | Nasıl yapılır? |
| --- | --- |
| Yeni yolların öğrenilmesini durdurmak | **Akıllı öğrenme**’yi kapatın. Kayıtlı kurallar ve istisnalar çalışmaya devam eder. |
| Bir siteyi veya uygulamayı doğrudan bağlantıda tutmak | **Etkin yollar**’da **Her zaman doğrudan bağlan**’ı seçin. Aynı adlı uygulamaların tümünü ayrıca seçmedikçe tercih yalnızca seçili kurulum için geçerlidir. |
| Bir kuralı istisna oluşturmadan silmek | **Yalnız bu kaydı kaldır**’ı seçin. Akıllı öğrenme bu kaydı tekrar ekleyebilir. |
| Öğrenilen yolları sıfırlamak | Onaylamadan önce sayıları kontrol edin. Elle eklediğiniz siteler, uygulamalar, alt alan tercihleri ve istisnalar korunur. |
| Oturumu bitirmek | Sistem tepsisindeki simgeye sağ tıklayıp **Çıkış**’ı seçin. Pencereyi kapatmak yalnızca paneli gizler. |

Hizmet Windows ile başlar. Bağlantı kesildiğinde paket sürücüsü ve geçici DNS kuralları kaldırılır, hizmet boşta bekler. Güncelleme ve kaldırma yönetici onayı gerektirir. Kaldırıcı, silme kutusunu işaretlemediğiniz sürece verilerinizi korur.

## Yönlendirme sınırları

Seçici IPv6 yönlendirmesi için uyumlu bir profil ve ağ gerekir. Tünel kesilirse RouteLeap trafiği durdurmaz. Tarayıcının kendi DNS ayarları, şifrelenmiş sunucu adları ve paylaşılan IP adresleri yönlendirmeyi etkileyebilir. Yeni öğrenilen bir siteyi yenilemeniz gerekebilir.

Profiller ve kayıtlı kurallar Windows DPAPI ile yerel olarak şifrelenir. RouteLeap kullanım istatistiği toplamaz ve garanti verilmeksizin olduğu gibi sunulur. [Gizlilik](PRIVACY.md) · [Güvenlik](SECURITY.md)

<a id="dogrulama"></a>

## İndirmeyi doğrulama

Kurucunun dosya özetini [0.3.6 sürümünün SHA256SUMS dosyasıyla](https://github.com/ihsanfd/RouteLeap/releases/download/v0.3.6/SHA256SUMS) karşılaştırın. Eski bir sürüm için o sürümle yayımlanan dosyayı kullanın.

Kurucu ve RouteLeapService, Windows yayıncı imzası taşımıyor. SmartScreen uyarı verebilir, kuruluşunuzun politikaları kurulumu engelleyebilir. [Windows indirme rehberi](ANTIVIRUS.md)

<details>
<summary>PowerShell komutu ve güncelleme kontrolleri</summary>

```powershell
Get-FileHash .\RouteLeap-0.3.6-Setup.exe -Algorithm SHA256
```

Panel 12 saatte bir veya isteğiniz üzerine GitHub’daki sürümleri kontrol eder. Ön sürümleri görmek için Ayarlar’da beta sürümlerini etkinleştirin. İndirme yalnızca **Güncelle**’ye bastığınızda başlar. RouteLeap yönetici onayı istemeden önce `SHA256SUMS` dosyasının Ed25519 imzasını ve kurucunun özetini doğrular. Bu kontroller Windows yayıncısının kimliğini kanıtlamaz.

</details>

<details>
<summary>Saha testleri ve bağımlılık notları</summary>

Saha testi bekleyen konular arasında yarım kalan güncellemeden sonra hizmetin kurtarılması, site güvenlik duvarının (WAF) çıkış adresini engellediği veya profilin bozuk olduğu durumda onarım, temiz Windows sanal makinesinde kurulum, ikinci bir ISS, uzun süreli çift yönlü ses ve 24/72 saatlik kesintisiz çalışma yer alıyor.

[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html), `boringtun` → `x25519-dalek` üzerinden gelen `curve25519-dalek` 4.1.3 ile eşleşir. Bu sürümde etkilenen AVX-512 kodu yalnızca Nightly derlemelerde kullanılabilir. Bu paket Rust Stable ile derlendi; X25519 etkilenmiyor.

</details>

## Kaynaktan derleme

Windows x64, Rust 1.101 Stable ve GNU/MinGW ile `cargo build --release --locked` komutunu çalıştırın. Bu komut ikilileri derler, hizmet kurmaz. Tam kurulum paketi için [araçları ve WinDivert arşivlerini](README.md#build-from-source) hazırlayın ve PowerShell 7.6 LTS ile `./scripts/package-windows.ps1 -Desktop` komutunu çalıştırın.

Herkese açık kaynak paketi dahili testleri içermez. Kaynaktan derlemede depo ve **açık** doğrulama anahtarı belirtilmezse güncelleme kanalı kapalıdır. Özel anahtarınızı Cargo’ya vermeyin.

[Lisans](LICENSE) · [Üçüncü taraf bildirimleri](docs/THIRD_PARTY_NOTICES.txt) · [BoringTun](scripts/boringtun-LICENSE.txt) · [WinDivert](scripts/WinDivert-LICENSE.txt)
