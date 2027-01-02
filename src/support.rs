// SPDX-License-Identifier: AGPL-3.0-only
//! Stable public identifiers. Never pass error strings, names, paths, IPs,
//! profile data or journal contents into the documentation URL.
use std::io::ErrorKind;
const GUIDE: &str = "https://github.com/ihsanfd/RouteLeap/blob/main/docs/errors.md";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    #[default]
    Setup,
    Lock,
    Inventory,
    Account,
    Files,
    ServiceCheck,
    Maintenance,
    Transaction,
    Shortcut,
    Cache,
    Payload,
    Pause,
    PublishFiles,
    Service,
    Start,
    Panel,
    Check,
    Register,
    Finalize,
    Preferences,
    Rollback,
    Remove,
    Restore,
}

impl Step {
    pub fn entry(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Setup => ("RL-I100", "Kurucunun açılması veya panelin başlatılması", "Setup or panel launch"),
            Self::Lock => ("RL-I101", "Bakım kimliği ve işlem kilidi", "Maintenance identity and lock"),
            Self::Inventory => ("RL-I102", "Kurulum envanteri", "Installation inventory"),
            Self::Account => ("RL-I103", "Etkin Windows hesabı", "Interactive Windows account"),
            Self::Files => ("RL-I104", "Kurulum klasörü ve mevcut dosyalar", "Installation directory and existing files"),
            Self::ServiceCheck => ("RL-I105", "Mevcut hizmetin doğrulanması", "Existing service validation"),
            Self::Maintenance => ("RL-I106", "Bakım aracı ve kaldırma kaydının hazırlanması", "Maintenance and uninstall preparation"),
            Self::Transaction => ("RL-I107", "Kurulum işlem günlüğü", "Setup transaction journal"),
            Self::Shortcut => ("RL-I108", "Başlat menüsü kısayolu", "Start menu shortcut"),
            Self::Cache => ("RL-I109", "Korumalı bakım kopyası", "Protected maintenance copy"),
            Self::Payload => ("RL-I110", "Paket dosyalarının yazılması ve doğrulanması", "Package staging and verification"),
            Self::Pause => ("RL-I111", "Önceki sürümün durdurulması ve yedeklenmesi", "Pausing and backing up the previous version"),
            Self::PublishFiles => ("RL-I112", "Dosyaların kurulum klasörüne taşınması", "Moving files into place"),
            Self::Service => ("RL-I113", "Hizmet kaydı veya yapılandırması", "Service registration or configuration"),
            Self::Start => ("RL-I114", "RouteLeapService başlatma ve doğrulama", "RouteLeapService startup and verification"),
            Self::Panel => ("RL-I115", "Güncelleme sonrası panel doğrulaması", "Post-update panel verification"),
            Self::Check => ("RL-I116", "Kurulum sonrası dosya ve ağ denetimi", "Post-install file and network checks"),
            Self::Register => ("RL-I117", "Windows kaldırma kaydının yayımlanması", "Publishing the Windows uninstall entry"),
            Self::Finalize => ("RL-I118", "Kurulumun son kontrolü", "Completing installation"),
            Self::Preferences => ("RL-I119", "Masaüstü kısayolu veya otomatik başlangıç", "Desktop shortcut or startup preference"),
            Self::Rollback => ("RL-I120", "Yarım işlem veya geri alma", "Interrupted transaction or rollback"),
            Self::Remove => ("RL-I121", "Kaldırma ve kalan kayıtlar", "Uninstall and residual items"),
            Self::Restore => ("RL-I122", "Normal erişimi geri getirme", "Restoring ordinary access"),
        }
    }

    fn action(self, tr: bool) -> &'static str {
        let (turkish, english) = match self {
            Self::Setup => (
                "Kurucunun sürümünü ve SHA-256 özetini doğrulayın. Kurulum bittiyse RouteLeap’i Başlat menüsünden açın.",
                "Verify the installer version and SHA-256. If installation finished, open RouteLeap from Start.",
            ),
            Self::Lock => (
                "Diğer kurulumların bitmesini bekleyin. Doğrulanmış kurucunun yalnız bir kopyasını yerel diskten açın.",
                "Wait for other installations to finish. Open only one verified installer from a local drive.",
            ),
            Self::Inventory => (
                "Kurucuyu yeniden açıp algılanan sürümü ve durumu inceleyin. Değişmiş dosyaların üzerine yazmayın.",
                "Reopen setup and review the detected version and status. Do not overwrite changed files.",
            ),
            Self::Account => (
                "Kurucuyu masaüstünde oturumu açık hesaptan açın. Yönetici onayını Windows istediğinde verin.",
                "Open setup from the signed-in desktop account. Approve elevation when Windows asks.",
            ),
            Self::Files => (
                "Kurulum klasörünü ve yedekleri koruyun. Kurucuda yarım işlem görünüyorsa İşlemi kurtar’ı seçin.",
                "Keep the installation folder and backups. If setup shows an interrupted operation, select Recover transaction.",
            ),
            Self::ServiceCheck => (
                "Windows Hizmetler’de RouteLeapService’in dosya yolunu kontrol edin. Sahipliği belirsiz hizmeti silmeyin.",
                "Check the RouteLeapService executable path in Windows Services. Do not delete a service of uncertain ownership.",
            ),
            Self::Maintenance => (
                "İndirme tamamlandı mı kontrol edin. Bakım kaydı eksikse uyarıda belirtilen özgün paketi doğrulayın.",
                "Check that the download finished. If the maintenance entry is missing, verify the original package named in the warning.",
            ),
            Self::Transaction => (
                "İşlem klasörünü silmeyin. Aynı kurucuyu açın ve yarım işlem görünüyorsa İşlemi kurtar’ı seçin.",
                "Keep the transaction folder. Reopen the same installer and select Recover transaction if interrupted.",
            ),
            Self::Shortcut => (
                "Başlat menüsünde eski bir RouteLeap kısayolu veya ilke kısıtlaması olup olmadığına bakın. Bilinmeyen kısayolları silmeyin.",
                "Check Start for a conflicting RouteLeap shortcut or policy restriction. Keep unfamiliar shortcuts.",
            ),
            Self::Cache => (
                "Sistem diskindeki boş alanı ve kurulum saatindeki Koruma geçmişini kontrol edin. Doğrulanmış kurucuyu saklayın.",
                "Check free space on the system drive and Protection history at setup time. Keep the verified installer.",
            ),
            Self::Payload => (
                "Kurucunun SHA-256 özetini aynı sürümle karşılaştırın. Disk alanını ve karantinayı kontrol edin; korumayı kapatmayın.",
                "Compare the installer SHA-256 with the same release. Check disk space and quarantine; keep protection enabled.",
            ),
            Self::Pause => (
                "Çalışmanızı kaydedin. Tepsi menüsünden Çıkış’ı seçin ve diğer kurulumların bitmesini bekleyin.",
                "Save your work. Select Exit in the tray menu and wait for other installations to finish.",
            ),
            Self::PublishFiles => (
                "Dosyaları kullanan RouteLeap pencerelerini kapatın. Kurucuyu açıp yarım işlem olup olmadığına bakın.",
                "Close RouteLeap windows using the files. Open setup and check for an interrupted operation.",
            ),
            Self::Service => (
                "Hizmet adı çakışmalarını ve yönetici ilkelerini kontrol edin. RouteLeapService kaydını elle değiştirmeyin.",
                "Check for service name conflicts and administrator policies. Do not edit RouteLeapService manually.",
            ),
            Self::Start => (
                "Olay Görüntüleyicisi → Windows Günlükleri → Sistem’de aynı saatteki RouteLeapService olay kimliğini ve hata kodunu not edin.",
                "In Event Viewer → Windows Logs → System, note the RouteLeapService event ID and error code at setup time.",
            ),
            Self::Panel => (
                "Windows Günlükleri → Uygulama’da panelin erken kapanıp kapanmadığına bakın. Eski sürüm geri geldiyse kurulumu tekrarlamayın.",
                "Check Windows Logs → Application for an early panel exit. If the previous version returned, do not repeat setup.",
            ),
            Self::Check => (
                "Erişim kesildiyse önce İnternetimi geri getir’i seçin. Ağ ayarlarını sıfırlamadan kurucuda geri alma durumuna bakın.",
                "If offline, select Restore my internet first. Review rollback status in setup without resetting network settings.",
            ),
            Self::Register => (
                "Ayarlar → Uygulamalar → Yüklü uygulamalar’da RouteLeap’i arayın. Kayıt eksikse aynı doğrulanmış pakette Onar seçeneğine bakın.",
                "Look for RouteLeap in Settings → Apps → Installed apps. If missing, check for Repair in the same verified installer.",
            ),
            Self::Finalize => (
                "Aynı kurucuda İşlemi kurtar sunuluyorsa seçin. Ardından çalışan panelin sürümünü kontrol edin.",
                "Select Recover transaction if offered by the same installer. Then check the running panel version.",
            ),
            Self::Preferences => (
                "Başlat menüsünde RouteLeap’i ve panelde Windows ile başlat seçeneğini kontrol edin. Kısayol eksikse Onar seçeneğine bakın.",
                "Check RouteLeap in Start and Start with Windows in the panel. For a missing shortcut, check for Repair.",
            ),
            Self::Rollback => (
                "Dosyaları ve hata kodlarını saklayın. Özel uyarıyı uyguladıktan sonra aynı doğrulanmış kurucuda İşlemi kurtar seçeneğine bakın.",
                "Keep the files and error codes. Follow the specific warning first, then check for Recover transaction in the same verified installer.",
            ),
            Self::Remove => (
                "Kalan öğeleri aşağıda inceleyin. RouteLeap pencerelerini kapatın; kullanıcı verilerini silmeden önce seçiminizi kontrol edin.",
                "Review remaining items below. Close RouteLeap windows and check your choice before deleting user data.",
            ),
            Self::Restore => (
                "Bağlanmayın. Durdurma ve temizlik sonuçlarını kontrol edin. Gerekirse doğrulanmış çevrimdışı kurucuda İnternetimi geri getir’i kullanın.",
                "Do not connect. Check the stop and cleanup results. If needed, use Restore my internet in the verified offline installer.",
            ),
        };
        if tr { turkish } else { english }
    }
}

// This key is the original on-disk Failure discriminant. Never renumber it.
fn connection_entry(value: u64) -> (&'static str, &'static str, &'static str) {
    match value {
        0 => ("RL-C100",
            "Oturum raporunda ilk hata türünü ve hemen önceki başarılı olayı not et.",
            "Note the first error type and the preceding successful event in the session report."),
        1 => ("RL-C101",
            "WireSock’u kendi arayüzünden ayır ve kapandığını doğrula. İki istemciyi birlikte çalıştırma.",
            "Disconnect WireSock in its own window and confirm it stopped. Do not run both clients together."),
        2 => ("RL-C102",
            "Doktor’da yerel ve etkin DNS kurallarını karşılaştır. Kurum veya başka VPN kurallarını silme.",
            "Compare local and effective DNS rules in Doctor. Keep organization and other VPN rules intact."),
        3 => ("RL-C103",
            "Kapatma, kurulum veya kurtarma bitene kadar bekle. İkinci bir oturum açma.",
            "Wait for shutdown, setup or recovery to finish. Do not start a second session."),
        4 => ("RL-C104",
            "Doktor’da RouteLeapService durumuna bak. Hizmet eksikse doğrulanmış kurucuda Onar seçeneğini kontrol et.",
            "Check RouteLeapService in Doctor. If missing, look for Repair in the verified installer."),
        5 => ("RL-C105",
            "Yarım güncelleme varsa önce kurucuda İşlemi kurtar’ı seç. Panel ve hizmet aynı sürümde olmalı.",
            "For an interrupted update, select Recover transaction in setup first. Match panel and service versions."),
        6 => ("RL-C106",
            "Koruma geçmişinde WinDivert engeli ara. Korumayı kapatma veya başka bir uygulamanın sürücüsünü silme.",
            "Check Protection history for a blocked WinDivert driver. Keep protection on and other drivers intact."),
        7 => ("RL-C107",
            "Temizlik doğrulanmadıysa İnternetimi geri getir’i seç. Geçici kuralların kaldırıldığını kontrol et.",
            "If cleanup is unverified, select Restore my internet. Check that temporary rules were removed."),
        8 => ("RL-C108",
            "Doğru Windows hesabında Profillerim’den seçili profili kontrol et. Dosyayı ve anahtarları paylaşma.",
            "Check the selected profile in My profiles under the right Windows account. Keep files and keys private."),
        9 => ("RL-C109",
            "Hizmetler’de RouteLeapService’in durumuna bak. Yönetici durdurduysa izin almadan başlatma.",
            "Check RouteLeapService in Services. If an administrator stopped it, ask before starting it."),
        10 => ("RL-C110",
            "Hesap izinlerini ve disk alanını kontrol et. Bağlan veya Durdur kararının kaydedildiğini varsayma.",
            "Check account permissions and free space. Do not assume the Connect or Stop choice was saved."),
        11 => ("RL-C111",
            "Bağlantı öncesi, sırası ve sonrasındaki DNS sonuçlarını karşılaştır. Erişim yoksa İnternetimi geri getir’i seç.",
            "Compare DNS results before, during and after connection. If still offline, select Restore my internet."),
        12 => ("RL-C112",
            "Önce tünel kapalıyken erişimi kontrol et. İstersen Doktor’daki Ağ testi’ni kullan.",
            "Check access with the tunnel off first. You can use Network test in Doctor."),
        13 => ("RL-C113",
            "Bağlanma. İnternetimi geri getir’i seç veya doğrulanmış çevrimdışı kurucudan kurtar. Temizliği doğrula.",
            "Do not connect. Select Restore my internet or use the verified offline installer. Verify cleanup."),
        14 => ("RL-C114",
            "Tünel kapalıyken HTTPS erişimini kontrol et. Sertifika uyarısını geçme; DNS sonucunu ayrı incele.",
            "Check HTTPS with the tunnel off. Do not bypass certificate warnings. Review DNS separately."),
        15 => ("RL-C115",
            "Hizmet ve temizlik durumuna bak. Windows güvenlik duvarını veya başka ürünlerin filtrelerini değiştirme.",
            "Check service and cleanup status. Leave Windows Firewall and other products’ filters unchanged."),
        16 => ("RL-C116",
            "Yerel UDP ve TCP sonuçlarına ayrı bak. Başka bir DNS uygulaması 53 numaralı bağlantı noktasını kullanıyor mu kontrol et.",
            "Check local UDP and TCP separately. Look for another DNS app using port 53."),
        17 => ("RL-C117",
            "Doktor’da etkin DNS kuralını kontrol et. Yanıt alınmaması kuralın eklenmediğini göstermez.",
            "Check the effective DNS rule in Doctor. A missing reply does not mean the rule was never added."),
        18 => ("RL-C118",
            "Tünel kapalıyken ağ erişimini kontrol et. Varsa Wi-Fi girişini tamamla. IPv6’yı kapatma.",
            "Check access with the tunnel off. Complete any Wi-Fi sign-in. Leave IPv6 enabled."),
        19 => ("RL-C119",
            "Ağın IPv4 erişimini kontrol et. Yalnız IPv6 varsa IPv4 de sunan bir ağ kullan; IPv6’yı kapatma.",
            "Check for IPv4 access. On IPv6-only networks, use a network that also offers IPv4. Leave IPv6 enabled."),
        20 => ("RL-C120",
            "Normal interneti ve profilin geçerliliğini kontrol et. Rapordaki port sırası gerçek port numarası değildir.",
            "Check direct access and profile validity. The port index in the report is not a port number."),
        21 => ("RL-C121",
            "Wi-Fi veya Ethernet’in kararlı hâle gelmesini bekle. Otomatik deneme planlandıysa ayrıca Bağlan’a basma.",
            "Wait for Wi-Fi or Ethernet to stabilize. If a retry is scheduled, do not press Connect again."),
        _ => ("RL-C000",
            "Bu olay başka bir sürümden kalmış olabilir. Panel sürümünü ve olayın kısa adını not et; tam günlüğü paylaşma.",
            "This event may be from another version. Note the panel version and short event name; keep the full log private."),
    }
}

pub fn connection(value: u64) -> &'static str {
    connection_entry(value).0
}

pub fn connection_action(value: u64, tr: bool) -> &'static str {
    let (_, turkish, english) = connection_entry(value);
    if tr { turkish } else { english }
}

fn info(code: &str, kind: ErrorKind, os: Option<i32>) -> String {
    let raw = os.map(|n| format!(" · OS {n}")).unwrap_or_default();
    format!("{code} · v{} · {kind:?}{raw}\n{GUIDE}#{}", env!("CARGO_PKG_VERSION"), code.to_ascii_lowercase())
}

pub fn setup_info(step: Step, kind: ErrorKind, os: Option<i32>, tr: bool) -> String {
    let (code, turkish, english) = step.entry();
    format!("{}\n{}: {}\n{}", if tr { turkish } else { english },
        if tr { "Yapılacaklar" } else { "Next steps" }, step.action(tr), info(code, kind, os))
}

// An unconfirmed recovery has no separate ErrorKind or Windows number.
pub fn connection_reference(value: u64) -> String {
    let code = connection(value);
    format!("{code}\n{GUIDE}#{}", code.to_ascii_lowercase())
}

pub fn connection_info(value: u64, kind: ErrorKind, os: Option<i32>) -> String {
    info(connection(value), kind, os)
}
