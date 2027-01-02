# RouteLeap Windows hata kodları

**İnternet erişiminiz kesildiyse** önce panelde veya sistem tepsisinde **İnternetimi geri getir** seçeneğini kullanın. Panel açıksa ve Windows kısayolu kaydettiyse **Ctrl+Alt+F10** da kullanılabilir. Panel açılmıyorsa [doğrulanmış Windows kurucusundaki](https://github.com/ihsanfd/RouteLeap/releases) çevrimdışı kurtarmayı kullanın. Temizlik tamamlandıktan sonra normal erişimi ayrıca kontrol edin.

**Kodunuz varsa** önce kurucuda veya Bağlantı Doktoru’nda güncel kodla birlikte gösterilen öneriyi izleyin. Bu adım için internet gerekmez. Geçmişteki bir kod, hatanın hâlâ sürdüğünü göstermez.

Ayrıntılar için Ctrl+F ile örneğin `RL-I114` arayın. **I** kurulum ve bakımı, **C** bağlantıyı gösterir. Kod, işlemin hangi aşamada durduğunu belirtir. Aynı aşamada birden fazla neden olabilir.

[Kurulum](#kurulum) · [Bağlantı](#bağlantı) · [Destek](#destek)

**OS** yalnız Windows’tan sayısal hata alınabildiğinde görünür. Örneğin `PermissionDenied · OS 5` erişimin reddedildiğini belirtir. Koruma geçmişinde bir engelleme görürseniz dosyayı otomatik olarak güvenilir saymayın.

## Kurulum

Önce ekrandaki özel uyarıyı uygulayın. Geri alma sırasında ikinci bir hata oluştuysa iki kodu da saklayın. Çalıştırdığınız dosyanın özetini [aynı sürümün](https://github.com/ihsanfd/RouteLeap/releases) SHA-256 değeriyle karşılaştırın. Kurulum klasörünü veya Windows kayıtlarını elle silmeyin.

### RL-I100

**Kurucunun açılması veya panelin başlatılması** · Setup or panel launch

Kurucunun sürümünü ve dosya özetini kontrol edin. Kurulum bittiyse önce Başlat menüsünden RouteLeap’i açmayı deneyin.

### RL-I101

**Bakım kimliği ve işlem kilidi** · Maintenance identity and lock

Diğer RouteLeap kurulum pencerelerini kapatın. Doğrulanmış kurucuyu yerel bir klasörden bir kez açın.

### RL-I102

**Kurulum envanteri** · Installation inventory

Kurucuyu yeniden açıp durumunu okuyun. Bir değişiklik algılanmışsa dosyaların üzerine yazmayın.

### RL-I103

**Etkin Windows hesabı** · Interactive Windows account

Masaüstünde oturumu açık olan hesaptan kurucuyu açın. Yönetici onayını Windows istediğinde verin.

### RL-I104

**Kurulum klasörü ve mevcut dosyalar** · Installation directory and existing files

Önceki kurulum veya yedek bulunabilir. Dosyaları elle silmeyin. Kurucunun önerdiği kurtarma seçeneğini izleyin.

### RL-I105

**Mevcut hizmetin doğrulanması** · Existing service validation

RouteLeapService için kurucunun gösterdiği durumu kontrol edin. Sahiplik uyuşmazsa başka bir hizmeti silmeyin.

### RL-I106

**Bakım aracı ve kaldırma kaydının hazırlanması** · Maintenance and uninstall preparation

Kurucuyu indirme tamamlandıktan sonra yerel bir klasörden açın. Bakım kaydı uyarısı varsa istenen özgün paketi doğrulayın.

### RL-I107

**Kurulum işlem günlüğü** · Setup transaction journal

Kurucuyu yeniden açın. “Yarım işlem var” görünüyorsa “İşlemi kurtar”ı seçin. İşlem klasörünü elle silmeyin.

### RL-I108

**Başlat menüsü kısayolu** · Start menu shortcut

Başlat menüsünde aynı adlı eski bir kısayol veya kuruluş kısıtlaması olup olmadığını kontrol edin. Sahipliği belirsiz öğeleri koruyun.

### RL-I109

**Korumalı bakım kopyası** · Protected maintenance copy

Sistem diskinde boş alanı ve kurulum saatindeki koruma geçmişini kontrol edin. Doğrulanmış kurucuyu saklayın.

### RL-I110

**Paket dosyalarının yazılması ve doğrulanması** · Package staging and verification

Kurucu özetini sürüm sayfasıyla karşılaştırın. Disk alanını ve karantinaya alınmış bir RouteLeap dosyası olup olmadığını kontrol edin.

### RL-I111

**Önceki sürümün durdurulması ve yedeklenmesi** · Pausing and backing up the previous version

Açık işlerinizi kaydedin. RouteLeap’i tepsi menüsündeki Çıkış ile kapatın. Başka bir kurulumun bitmesini bekleyin.

### RL-I112

**Dosyaların kurulum klasörüne taşınması** · Moving files into place

Dosyaları kullanan RouteLeap pencerelerini kapatın. Kurucuyu yeniden açın ve yarım işlem durumuna bakın.

### RL-I113

**Hizmet kaydı veya yapılandırması** · Service registration or configuration

Hizmet adı çakışması ve yönetici ilkelerini kontrol edin. RouteLeapService kaydını elle silmeyin veya değiştirmeyin.

### RL-I114

**RouteLeapService başlatma ve doğrulama** · RouteLeapService startup and verification

Olay Görüntüleyicisi → Windows Günlükleri → Sistem bölümünde aynı saatteki RouteLeapService olayının kimliğine ve hata koduna bakın. Koruma geçmişini de kontrol edin.

### RL-I115

**Güncelleme sonrası panel doğrulaması** · Post-update panel verification

Güncellenen panelin erken kapanıp kapanmadığını Windows Günlükleri → Uygulama altında kontrol edin. Eski sürüm geri geldiyse tekrar tekrar kurulum başlatmayın.

### RL-I116

**Kurulum sonrası dosya ve ağ denetimi** · Post-install file and network checks

Kurucuyu yeniden açıp geri alma durumunu kontrol edin. Ağ ayarlarını sıfırlamayın. İnternet kesildiyse önce erişim kurtarma adımlarını uygulayın.

### RL-I117

**Windows kaldırma kaydının yayımlanması** · Publishing the Windows uninstall entry

Windows Ayarları → Uygulamalar → Yüklü uygulamalar altında RouteLeap’i arayın. Kayıt eksikse aynı doğrulanmış paketle sunulan onarım yolunu izleyin.

### RL-I118

**Kurulumun son kontrolü** · Completing installation

Kurulumun bir kısmı tamamlanmış olabilir. Aynı kurucuyu açıp “İşlemi kurtar” sunuluyorsa seçin. Çalışan sürümü ayrıca kontrol edin.

### RL-I119

**Masaüstü kısayolu veya otomatik başlangıç** · Desktop shortcut or startup preference

Uygulama kurulmuş olabilir. Başlat menüsünü ve Windows ile başlat seçeneğini kontrol edin. Gerekiyorsa kurucunun sunduğu Onar seçeneğini kullanın.

### RL-I120

**Yarım işlem veya geri alma** · Interrupted transaction or rollback

İlk hata kodunu da kaydedin. Kurulumun yapıldığı aynı paketi açın. Kurucu “İşlemi kurtar” sunuyorsa kullanın. Geri alma yine başarısızsa dosyaları koruyun.

### RL-I121

**Kaldırma ve kalan kayıtlar** · Uninstall and residual items

Açık RouteLeap pencerelerini kapatın. Kaldırmayı Yüklü uygulamalar veya doğrulanmış kurucu üzerinden yineleyin. Kullanıcı verilerini silme seçeneğini ayrıca değerlendirin.

### RL-I122

**Normal erişimi geri getirme** · Restoring ordinary access

Paneldeki “İnternetimi geri getir” sonucunu okuyun. Panel kullanılamıyorsa doğrulanmış çevrimdışı kurucudaki kurtarma seçeneğine bakın. Ağ ilkelerini topluca silmeyin.

## Bağlantı

İlk hatayla kurtarma sonucunu ayrı değerlendirin. Örneğin `RL-C117` sonrasında `RL-C113` görünüyorsa önce geri almanın tamamlandığını doğrulayın. Sorunun nedenini araştırırken ilk kodu da kullanın.

### RL-C000

**Tanınmayan olay** · Unknown event

Günlük farklı bir sürümle yazılmış olabilir. Uygulama sürümünü ve olayın kısa adını belirtin.

### RL-C100

**Bağlantı işlemi** · Connection operation

Ayrıntıdaki hata türüne ve son başarılı olaya bakın. Bu genel kod tek başına nedeni göstermez. Oturum raporundaki ilk hatayı kaydedin.

### RL-C101

**WireSock etkin** · WireSock active

WireSock bağlantısını kendi arayüzünden kesin ve kapandığını doğrulayın. İki istemciyi aynı anda çalıştırmayın.

### RL-C102

**Windows DNS ilkesi** · Windows DNS policy

Bağlantı Doktoru’nda yerel ve etkin DNS kurallarını karşılaştırın. Başka VPN veya kurum kurallarını silmeyin.

### RL-C103

**Kaynak meşgul** · Resource busy

Devam eden kapatma, kurulum veya kurtarma işleminin bitmesini bekleyin. Aynı anda ikinci bir deneme başlatmayın.

### RL-C104

**RouteLeapService erişimi** · Service communication

Bağlantı Doktoru’nda hizmet durumunu okuyun. Hizmet eksikse doğrulanmış kurucudan Onar seçeneğine bakın.

### RL-C105

**Panel ve hizmet sürümü** · Panel and service version

Aynı sürümün panelini ve hizmetini kullanın. Güncelleme yarım kaldıysa önce işlemi kurtarın.

### RL-C106

**WinDivert kullanılamıyor** · WinDivert unavailable

Kurulum saatinde engellenen dosya veya sürücü kaydı arayın. Başka bir uygulamanın sürücüsünü silmeyin. Güvenlik ayarlarını kapatmayın.

### RL-C107

**Geçici kaynakların temizliği** · Temporary resource cleanup

Yeni bağlantı başlatmadan kurtarma sonucunu kontrol edin. Panel açıksa “İnternetimi geri getir”i seçin.

### RL-C108

**Profil okunamadı veya hazır değil** · Profile not ready

Seçili profili ve doğru Windows hesabını kontrol edin. Profil dosyasını veya anahtarlarını kimseyle paylaşmayın.

### RL-C109

**Hizmet durduruldu** · Service stopped

Hizmetin yönetici tarafından durdurulup durdurulmadığını kontrol edin. Kurumsal bir cihazda sistem yöneticinize danışın.

### RL-C110

**Tercih kaydedilemedi** · Preference storage

Kullanıcı hesabını ve disk alanını kontrol edin. Son Bağlan veya Durdur kararının kaydedildiğini varsaymayın.

### RL-C111

**Normal DNS erişiminde gerileme** · Ordinary DNS regression

Oturum raporundaki önce, etkin ve geri alma sonuçlarını karşılaştırın. Erişim dönmediyse kurtarma adımını uygulayın.

### RL-C112

**Normal erişim doğrulanamadı** · Ordinary access unverified

Önce doğrudan erişimi kontrol edin. İsterseniz Bağlantı Doktoru’ndaki ağ testini kullanın. Operatör veya profil hakkında tek başına sonuç çıkarılamaz.

### RL-C113

**Geri alma doğrulanamadı** · Rollback unverified

Yeni bağlantı başlatmayın. İnternetimi geri getir seçeneğini veya kurucudaki çevrimdışı kurtarmayı kullanın. İlk hata ile bu kodu birlikte saklayın.

### RL-C114

**Normal HTTPS erişiminde gerileme** · Ordinary HTTPS regression

Doğrudan erişimi ayrı doğrulayın. Sertifika uyarısını geçmeyin. İzinli karşılaştırmada DNS ve HTTPS sonuçlarını ayrı inceleyin.

### RL-C115

**Windows paket filtreleri doğrulanamadı** · Windows filter inventory

Oturum raporundaki hizmet ve temizlik durumuna bakın. Diğer ürünlerin filtrelerine veya Windows güvenlik duvarına müdahale etmeyin.

### RL-C116

**Yerel DNS hazır değil** · Local DNS not ready

Yerel UDP ve TCP sonuçlarına ayrı bakın. Aynı bilgisayarda çalışan başka bir DNS uygulaması olup olmadığını kontrol edin.

### RL-C117

**Geçici DNS kuralı onaylanmadı** · Temporary DNS policy unconfirmed

Etkin kural ve kurtarma sonucunu kontrol edin. Başarısız onay, kuralın hiç eklenmediğini kanıtlamaz. Erişim kesikse önce kurtarın.

### RL-C118

**Ağın DNS sunucuları yanıt vermedi** · Network DNS unavailable

Tünel kapalıyken normal erişimi kontrol edin. Wi-Fi giriş ekranı varsa tamamlayın. IPv6’yı kapatmayın.

### RL-C119

**IPv4 bağlantısı gerekiyor** · IPv4 connectivity required

Ağın IPv4 erişimi sağlayıp sağlamadığını kontrol edin. Yalnız IPv6 sunan bir ağda farklı bir bağlantı deneyin. Bu kod IPv6 arızasını kanıtlamaz.

### RL-C120

**Tünel uç noktasına erişim** · Tunnel endpoint reachability

Port sırası ile gerçek port numarasını karıştırmayın. Normal interneti ve profilin geçerliliğini kontrol edin. Tek bir zaman aşımı engelleme kanıtı değildir.

### RL-C121

**Ağ değişti** · Network changed

Wi-Fi veya Ethernet bağlantısının kararlı hâle gelmesini bekleyin. Otomatik deneme etkinse ayrıca Bağlan’a basmayın.

## Destek

Sorun sürüyorsa yalnızca paylaşmak istediğiniz bilgileri seçin. Aşağıdaki alanlar yeterli bir başlangıç sağlar.

- RouteLeap sürümü ve Windows derlemesi
- Yaptığınız işlem ve görünen ilk hata kodu
- Varsa OS numarası ve ikinci kurtarma kodu
- Sorun öncesinde ve sonrasında normal internetin çalışıp çalışmadığı

Profil dosyası, anahtar, hesap bilgisi, IP adresi, kişisel klasör yolu veya tam günlük paylaşmayın. Kodlar yerel olarak üretilir. Rehbere kendiniz gidebilirsiniz. Uygulama hata raporunu GitHub’a otomatik olarak göndermez.

[Windows kullanım kılavuzu](../README.tr.md) · [Releases](https://github.com/ihsanfd/RouteLeap/releases)
