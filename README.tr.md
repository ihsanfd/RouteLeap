<p align="center">
  <img src="docs/routeleap.png" width="420" alt="RouteLeap">
</p>

# RouteLeap 0.4.4

**Hangi uygulama ve sitelerin WireGuard kullanacağını seçin. Diğer bağlantılarınız kendi hattınızdan devam etsin.**

Windows x64 için Rust ile geliştirildi · Kullanım istatistiği toplamaz · [English](README.md) · [AGPL-3.0](LICENSE)

**[Windows x64 için indir](https://github.com/ihsanfd/RouteLeap/releases/download/v0.4.4/RouteLeap-0.4.4-Setup.exe)** · 7,96 MB · [v0.4.4](https://github.com/ihsanfd/RouteLeap/releases/tag/v0.4.4) · [İndirmeyi doğrula](#dogrulama) · [Hata kodları ve çözümleri](docs/errors.md)

[Ubuntu Desktop 24.04 x64 için Linux ön sürümü](https://github.com/ihsanfd/RouteLeap/releases/tag/linux-v0.4.3-preview.1) · [Linux kurulumu ve kurtarma](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.4.3-preview.1/linux/README.md#türkçe)

Oyun oynarken yalnızca bir site için tünele ihtiyaç duyduğunuzu düşünün. RouteLeap’te siteyi tünele yönlendirip oyunu doğrudan bağlantıda tutabilirsiniz. Bu iki tercihi birbirinden bağımsız değiştirebilirsiniz.

## RouteLeap bağlantı yolunu nasıl seçer?

- **Akıllı öğrenme** doğrudan bağlantıyı tünelle karşılaştırır. İkisi de başarısız olursa yalnızca bu hataya dayanarak kural oluşturmaz.
- **Etkin yollar** tüneli kullanan site ve uygulamaları gösterir. Kendiniz kural ekleyebilir veya bir hedefi istisnalara alabilirsiniz.
- **Yollar** ekranında **Ctrl+F** ile site veya uygulama arayın. **Enter** ile sonuçlara geçin. Seçtiğiniz kaydın ayrıntıları listenin altında görünür. Arama kutusunda **Esc** aramayı temizler.
- **Bağlantı Doktoru** çevrimdışı çalışır. Hizmet, oturum, yerel ve etkin DNS kuralları ile UDP ve TCP yanıtlarını ayrı gösterir. Temizliğin bitmesi internetin çalıştığı anlamına gelmez. İsteğe bağlı ağ testi, iki hedefte Windows DNS ve HTTPS sonuçlarını etkinleştirmeden önce, sonra ve bağlantı kesilince karşılaştırır. İzin yalnız o panel çalışırken geçerlidir; ağ testi sorusunda **Hayır** ile iptal edilir. Bir sitenin hatası genel kesinti kanıtı değildir. Açtığınızda yerel denetim başlar. Hazır bir tünel varsa ayrıca çerezsiz bir HTTPS isteği yapılır; yönlendirmeler izlenmez ve içerik saklanmaz. Uygulama trafiğini gözlemlemek ayrıca onay ister.
- Bağlanmadan önce WireSock’u kapatın. Aynı dosya bile iki istemcide aynı sonucu vermez: RouteLeap profildeki `DNS`, `AllowedApps`, `DisallowedApps` ve `#@ws:` talimatlarını uygulamaz. Uç nokta, etkin yollar ve DNS kapsamı ayrı karşılaştırılmalıdır.

## Kurulum

Bir WireGuard profiline ihtiyacınız var. RouteLeap hazır VPN sunucusu veya hesap sunmaz.

1. [Kurucuyu doğrulayın](#dogrulama), ardından açıp **Kur**’u seçin. Kurulum, `RouteLeapService` hizmetini yüklemek için yönetici onayı ister. Panel normal Windows hesabınızla çalışır.
2. **Bağlan**’ı seçin. **Profil oluştur (Önerilen)** koşulları kabul ettiğinizde Cloudflare WARP’a cihaz kaydı yapar. Bu deneysel entegrasyon resmî değildir ve sağlayıcı kaydı reddedebilir. **Kendi profilini kullan** ile kullanma yetkiniz olan bir WireGuard `.conf` dosyasını seçebilirsiniz. Dosyayı panele bırakırsanız **Kaydet** bağlanmadan seçer, **Kaydet ve bağlan** bağlantıyı başlatır, **İptal** yuvayı değiştirmez.
3. Gerekirse **Bağlan**’ı seçin. Oturum raporunda son tünel doğrulamasını, Windows DNS sonucunu ve normal internet kontrolünü ayrı inceleyebilirsiniz.

**Discord** isteğe bağlıdır ve başlangıçta kapalıdır. Desteklenen masaüstü kurulumu varsa **Ayarlar → Windows ile başlat** altında açabilirsiniz. Discord’un kendi başlangıcını önce Discord’dan kapatın. Son kararınız Bağlan ise RouteLeap yalnızca Windows oturumu açıldığında en çok beş dakika bekler. Tünel, DNS ve ilgili yol doğrulanınca bir açılış isteği gönderir. Bu, Discord erişimi veya ses testi değildir. Kapatınca Discord’un bağımsız başlangıcını Discord → Kullanıcı Ayarları → Windows Ayarları’ndan tekrar açabilirsiniz.

### Bağlantıyı sürdürme

**Bağlan** sonrasında ağ kesilirse RouteLeap panel gizliyken de yeniden dener. Ağ geri geldiğinde, kullanılabilir DNS sunucuları değiştiğinde veya bilgisayar uyandığında bekleyen deneme öne alınabilir. **Bağlantıyı kes**, **Çıkış** veya **İnternetimi geri getir** bu isteği sonraki oturumlar için de iptal eder. Pencereyi gizlemek, uyku, güncelleme ve Windows’u kapatmak iptal değildir. Yönetici tarafından durdurulmuş hizmeti uygulama açmaz.

RouteLeap üzerinden yönlendirilen Discord sohbet bağlantısı ilk yanıtı alamazsa veya başta kesilirse, RouteLeap bir sonraki bağlantıda `discord.com` ya da `gateway.discord.gg` için doğrulanmış başka bir adresi deneyebilir. Sesli görüşmenin ve açık sohbet bağlantılarının yolu değişmez. Discord kesintileri veya kanal izinleri bu yolla düzeltilemez.

Kurucu ve **Bağlantı Doktoru**, hata koduyla birlikte çevrimdışı uygulayabileceğiniz bir adım gösterir. Önce güncel uyarıyı izleyin. Geçmişteki bir kod sorunun sürdüğü anlamına gelmez.

Erişim kesilirse panelden veya tepsi menüsünden **İnternetimi geri getir**’i seçin. **Ctrl+Alt+F10** yalnızca panel çalışırken ve Windows kısayolu kaydettiyse kullanılabilir. Kurtarma, geçici RouteLeap kurallarının kaldırıldığını denetler. Windows ağ ayarlarını sıfırlamaz ve internetin geri geldiğini varsaymaz. Güvenle geri alınmış geçici hazırlık hatalarında yeniden denenir. Etkin kuralın kaldırıldığı doğrulanamazsa önce kurtarma gerekir. Normal erişimi korumak için duraklatıldıysa **Bağlantı Doktoru**’nu inceleyin.

**Windows ile başlat** açıksa aynı hesapla oturum açtığınızda son isteğiniz Bağlan ise aynı profille devam edilir. Bağlantıyı elle kestiyseniz yalnız panel başlar. Eski `auto-login` kaydı etkinse ve henüz bir karar kaydedilmemişse ilk geçişte seçili profil kullanılır. Windows’un devre dışı bıraktığı başlangıç aşılmaz; silinen veya değiştirilen profilin yerine başkası kullanılmaz.

## Günlük kullanım

| Ne yapmak istiyorsunuz? | Nasıl yapılır? |
| --- | --- |
| Yeni yolların öğrenilmesini durdurmak | **Akıllı öğrenme**’yi kapatın. Kayıtlı kurallar ve istisnalar çalışmaya devam eder. |
| Bir siteyi veya uygulamayı doğrudan bağlantıda tutmak | **Etkin yollar**’da **Her zaman doğrudan bağlan**’ı seçin. Aynı adlı uygulamaların tümünü ayrıca seçmedikçe tercih yalnızca seçili kurulum için geçerlidir. |
| Bir kuralı istisna oluşturmadan silmek | **Yalnız bu kaydı kaldır**’ı seçin. Kural üst alan adından geliyorsa üst kaydı düzenleyin. Akıllı öğrenme silinen kaydı tekrar ekleyebilir. |
| Öğrenilen yolları sıfırlamak | Onaylamadan önce sayıları kontrol edin. Elle eklediğiniz siteler, uygulamalar, alt alan tercihleri ve istisnalar korunur. |
| Oturumu bitirmek | Sistem tepsisindeki simgeye sağ tıklayıp **Çıkış**’ı seçin. Pencereyi kapatmak yalnızca paneli gizler. |

Hizmet Windows ile başlar. Bağlantı kesildiğinde paket sürücüsü ve geçici DNS kuralları kaldırılır, hizmet boşta bekler. Güncelleme ve kaldırma yönetici onayı gerektirir.

Güncelleme, açık bağlantıyı **Windows ile başlat** kapalıyken de aynı profille sürdürür. Elle durdurulan bağlantıyı açmaz. Güncelleme başarısız olursa **Tekrar kontrol et** sürüm listesini yeniler. İndirmek için sürümü yeniden onaylayın.

**Çevrimdışı bakım:** Kurulum klasöründeki `Uninstall.exe`, **Ayarlar → Onar / kaldır**, Windows **Yüklü uygulamalar** ve **Programlar ve Özellikler** aynı korumalı bakım aracını açar. İndirilen kurucuya veya internete gerek yoktur. Panel açılmıyorsa **İnternetimi geri getir**’i seçebilirsiniz. Araç eksikse veya kurulum eskiyse doğrulanmış 0.4.4 kurucusunu açın. Yarım işlem kurtarıldıysa kurucuyu yeniden açıp asıl işleminizi seçin. Yarım kalan bir 0.4.2 işleminde bakım aracının aslı istenirse, doğrulanmış `RouteLeap-0.4.2-Setup.exe` dosyasını 0.4.4 kurucusunun yanına koyun. Bilinmeyen dosyaları silmeyin.

**Kaldır → Tamamen kaldır**, uygulama ve hizmetin yanı sıra bu hesaptaki kayıtlı profilleri, ayarları, yolları ve doğrulanan kurulum yedeklerini de siler. Verilerinizi saklamak için **Profilleri ve ayarları koruyarak kaldır**’ı seçin. İçe aktardığınız özgün dosyalar, diğer hesaplar ve sahipliği doğrulanamayan öğeler silinmez. Son ekranda kalan öğeleri ve varsa yeniden başlatma gereğini kontrol edin.

## Yönlendirme sınırları

Windows’ta IPv6’yı kapatmanız gerekmez. Yapılandırılmış DNS sunucusuna IPv4 veya IPv6 üzerinden ulaşmak ile tünelin IPv6 taşıması farklıdır. Doğrudan uygulamalar Windows’un normal yolunu kullanır. Tünele zorunlu bir hedef için uygun IPv6 yolu yoksa o bağlantı kullanılamayabilir; izinli IPv4 hedefi ayrı değerlendirilir. Bu, sistem genelinde bir trafik engelleme özelliği değildir. Tarayıcının kendi DNS ayarları, şifrelenmiş sunucu adları ve paylaşılan adresler hedefin tanınmasını engelleyebilir. Yeni öğrenilen siteyi yenilemeniz gerekebilir.

Kayıtlı kural tek başına bağlantı kanıtı değildir. RouteLeap’in doğruladığı DNS yanıtı hedefe özel geçici bir adres kullanabilir. Önbellekten yeni bir akış açılırken süresi dolan izin yeniden doğrulanır. Tarayıcının bağımsız DNS’i, önceki oturumdan kalan adres veya belirsiz süreç nedeniyle hedef ayırt edilemiyorsa ortak IP ya da tarayıcının tamamı yönlendirilmez. Son gözlenen yanıt, sayfa içeriğinin doğrulandığı anlamına gelmez.

**Doğrudan TCP sıfırlandı** görürseniz tarayıcı siteye özel adresi kullanmamış olabilir. RouteLeap gerektiğinde yalnız bu adın doğrulamasını yeniler; kurulmuş bir TCP bağlantısını başka yola taşımaz. Firefox’ta **Ayarlar → Gizlilik ve Güvenlik → HTTPS üzerinden DNS → İstisnaları Yönet** bölümünde yalnız etkilenen alan adını ekleyebilirsiniz. Bu ad ve alt alanları sistem DNS’ini kullanır; diğer sitelerin şifreli DNS ayarı değişmez. RouteLeap kapalıyken de istisna geçerlidir. RouteLeap tarayıcı ayarlarını değiştirmez.

Profiller ve kayıtlı kurallar Windows DPAPI ile yerel olarak şifrelenir. RouteLeap kullanım istatistiği toplamaz ve garanti verilmeksizin olduğu gibi sunulur. [Gizlilik](PRIVACY.md) · [Güvenlik](SECURITY.md)

<a id="dogrulama"></a>

## İndirmeyi doğrulama

Kurucunun dosya özetini [0.4.4 sürümünün SHA256SUMS dosyasıyla](https://github.com/ihsanfd/RouteLeap/releases/download/v0.4.4/SHA256SUMS) karşılaştırın. Eski bir sürüm için o sürümle yayımlanan dosyayı kullanın.

Kurucu ve RouteLeapService, Windows yayıncı imzası taşımıyor. SmartScreen uyarı verebilir, kuruluşunuzun politikaları kurulumu engelleyebilir. [Windows indirme rehberi](ANTIVIRUS.md)

<details>
<summary>PowerShell komutu ve güncelleme kontrolleri</summary>

```powershell
Get-FileHash .\RouteLeap-0.4.4-Setup.exe -Algorithm SHA256
```

Panel 12 saatte bir veya isteğiniz üzerine GitHub’daki sürümleri kontrol eder. Ön sürümleri görmek için Ayarlar’da beta sürümlerini etkinleştirin. **Güncelleme var** kurulu ve yeni sürümü gösterir. İndirme yalnız **İndir ve kur**’u seçince başlar. RouteLeap yönetici onayı istemeden önce `SHA256SUMS` dosyasının Ed25519 imzasını ve kurucunun özetini doğrular. Bu kontroller Windows yayıncısının kimliğini kanıtlamaz.

</details>

<details>
<summary>Saha testleri ve bağımlılık notları</summary>

Saha testi bekleyen konular arasında yarım kalan güncellemeden sonra hizmetin kurtarılması, site güvenlik duvarının (WAF) çıkış adresini engellediği veya profilin bozuk olduğu durumda onarım, temiz Windows sanal makinesinde kurulum, ikinci bir ISS, uzun süreli çift yönlü ses ve 24/72 saatlik kesintisiz çalışma yer alıyor.

`RUSTSEC-2026-0620` güvenlik duyurusu, `boringtun` → `x25519-dalek` üzerinden gelen `curve25519-dalek` 4.1.3 ile eşleşir. Bu sürümde etkilenen AVX-512 kodu yalnızca Nightly derlemelerde kullanılabilir. Bu paket Rust Stable ile derlendi; X25519 etkilenmiyor.

</details>

## Kaynaktan derleme

Windows x64, Rust 1.101 Stable ve GNU/MinGW ile `cargo build --release --locked` komutunu çalıştırın. Bu komut ikilileri derler, hizmet kurmaz. Tam kurulum paketi için [araçları ve WinDivert arşivlerini](README.md#build-from-source) hazırlayın ve PowerShell 7.6 LTS ile `./scripts/package-windows.ps1 -Desktop` komutunu çalıştırın.

Herkese açık kaynak paketi dahili testleri içermez. Kaynaktan derlemede depo ve **açık** doğrulama anahtarı belirtilmezse güncelleme kanalı kapalıdır. Özel anahtarınızı Cargo’ya vermeyin.

[Lisans](LICENSE) · [Üçüncü taraf bildirimleri](docs/THIRD_PARTY_NOTICES.txt) · [BoringTun](scripts/boringtun-LICENSE.txt) · [WinDivert](scripts/WinDivert-LICENSE.txt)
