## RouteLeap Linux 0.3.8 Preview 1

[Download for Ubuntu Desktop 24.04 x64](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.3.8-preview.1/routeleap_0.3.8-preview.1_amd64.deb) · [Setup and recovery](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.3.8-preview.1/linux/README.md) · [Windows 0.3.8 comparison](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.3.8-preview.1/linux/docs/parity.md)

- Keep retrying after peer DNS failures and lost routes in the authorized session. Use **Try now** to skip the countdown.
- Enable both login options to resume the last requested profile. Manual disconnect, emergency stop and Quit cancel it. Keyring access and Polkit approval can still be required.
- Recheck active saved sites, including names outside the startup list. Routes separates saved policy from recent address-level activity and direct TCP resets.
- Review the last failure, success and next retry in the local session report.

### Install or upgrade

Disconnect and quit before installing manually. Run these commands from your download folder.

```sh
sudo apt install ./routeleap_0.3.8-preview.1_amd64.deb
routeleap
```

Run the panel as a regular user. A graphical Polkit agent and an unlocked Secret Service keyring are recommended. Updates from 0.3.6 Preview 1 use the Linux channel. The attached GitHub provenance bundle belongs to the Debian package. The SHA256SUMS file on this page covers the Linux assets.

### Türkçe

Ubuntu 24.04 x64 için hazırlanan bu sürüm bağlantı kesildiğinde yeniden dener ve kayıtlı hedefleri denetler. Oturum raporundan son hatayı ve sonraki denemeyi görebilirsiniz. **Oturum açınca başlat** ve **Son bağlantı isteğini sürdür** seçeneklerini açıp bir kez bağlanın. Elle durdurursanız kapalı kalır. Oturum açıldığında masaüstü yetki onayı gerekebilir.

Elle güncellemeden önce bağlantıyı kesin ve uygulamadan çıkın. Yukarıdaki komutları indirme klasöründe çalıştırın. Önceki paketi kaldırmanız gerekmez.

### Limits

The Linux build remains a preview. Some sites need a second visit. App matching depends on the kernel and the desktop. Shared destinations can conflict. No kill switch is provided. The checks do not establish live WARP registration, service sign-in, voice quality, game performance or long-session reliability. Windows and Linux have separate installation and update mechanisms.
