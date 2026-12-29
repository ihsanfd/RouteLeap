## RouteLeap Linux 0.4.0 Preview 1

[Download for Ubuntu Desktop 24.04 x64](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.4.0-preview.1/routeleap_0.4.0-preview.1_amd64.deb) · [Setup and recovery](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.4.0-preview.1/linux/README.md) · [Windows 0.4.0 comparison](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.4.0-preview.1/linux/docs/parity.md)

- Drag a local WireGuard profile onto the disconnected panel or choose a separate WARP setup flow.
- Use Ctrl+F to find routes and review individual results for grouped sites.
- Check local DNS and session state while offline. **Restore my internet** checks the removal of temporary rules. Optional comparison uses two sites and requires repeated failures before stopping routing.
- Slow TCP readers no longer occupy DNS workers. UDP and TCP have separate admission limits.
- Opt in to starting native Discord at login after the saved profile and its route are ready. Turn off Discord’s own startup first. The wait is limited to five minutes.
- After quitting, run `sudo /usr/sbin/routeleap-repair` for offline program repair or `sudo apt remove routeleap` to uninstall.

### Install or upgrade

Disconnect and quit before installing manually. Run these commands from your download folder.

```sh
sudo apt install ./routeleap_0.4.0-preview.1_amd64.deb
routeleap
```

Run the panel as a regular user. A graphical Polkit agent and an unlocked Secret Service keyring are recommended. Updates from 0.3.8 Preview 1 use the Linux channel. The attached GitHub provenance bundle belongs to the Debian package. The SHA256SUMS file on this page covers the Linux assets.

### Türkçe

Ubuntu 24.04 x64 için bu sürümde bağlantı kapalıyken tanılama, geçici kuralların kaldırıldığını denetleme ve çevrimdışı onarım var. Yavaş TCP istemcileri DNS işçilerini bekletmez. Profilinizi pencereye bırakabilir ve **Ctrl+F** ile yolları arayabilirsiniz.

Discord’u bağlantı hazır olunca açma seçeneği varsayılan olarak kapalıdır. Standart Discord `.deb` kurulumu gerekir. Discord’un kendi otomatik başlangıcını kapatın, bir Discord tünel kuralı ekleyin, RouteLeap’in iki oturum seçeneğini ve Discord seçeneğini etkinleştirin. Bir kez bağlanın. Sonraki oturumda masaüstü yetki onayı gerekebilir.

Elle güncellemeden önce bağlantıyı kesin ve uygulamadan çıkın. Yukarıdaki komutları indirme klasöründe çalıştırın. Önceki paketi kaldırmanız gerekmez.

### Limits

The Linux build remains a preview. Some sites need a second visit. App matching depends on the kernel and the desktop. Shared destinations can conflict. No kill switch is provided. The checks do not establish live WARP registration, service sign-in, voice quality, game performance or long-session reliability. Windows and Linux have separate installation and update mechanisms.
