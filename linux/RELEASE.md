## RouteLeap Linux 0.3.6 Preview 1

[Download for Ubuntu Desktop 24.04 x64](https://github.com/ihsanfd/RouteLeap/releases/download/linux-v0.3.6-preview.1/routeleap_0.3.6-preview.1_amd64.deb) · [Setup and recovery](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.3.6-preview.1/linux/README.md) · [Windows 0.3.6 comparison](https://github.com/ihsanfd/RouteLeap/blob/linux-v0.3.6-preview.1/linux/docs/parity.md)

- Choose IPv6 sites and applications on compatible dual-stack profiles. WireGuard still needs an IPv4 peer endpoint and an IPv4 profile address.
- Try another address if the first TLS handshake stalls. Revalidate learned destinations when the network changes.
- Keep rules for a site and its www name independent. A shared IP conflict can leave a verified alternative available.
- Check tagged UDP returns when a different application reuses a port. Allow a short grace period for return traffic on normal disconnect. Emergency stop remains immediate.

### Install or upgrade

Disconnect and quit before installing manually. Run these commands from your download folder.

```sh
sudo apt install ./routeleap_0.3.6-preview.1_amd64.deb
routeleap
```

Run the panel as a regular user. A graphical Polkit agent and an unlocked Secret Service keyring are recommended. Updates from 0.1.0 Preview 4 use the Linux channel. The attached GitHub provenance bundle belongs to the Debian package. The SHA256SUMS file on this page covers the Linux assets.

### Türkçe

Ubuntu 24.04 x64 için hazırlanan bu ön sürümde uyumlu profillerle seçici IPv6, yanıt vermeyen adreslere alternatif deneme, ağ değişiminde yeniden doğrulama ve geciken UDP paketleri için uygulama denetimi var. Elle güncellemeden önce bağlantıyı kesin ve uygulamadan çıkın. Yukarıdaki komutları indirme klasöründe çalıştırın. Önceki sürümü kaldırmanız gerekmez.

### Limits

The Linux build remains a preview. Some sites need a second visit. App matching depends on the kernel and the desktop. Shared destinations can conflict. No kill switch is provided. The checks do not establish live WARP registration, service sign-in, voice quality, game performance or long-session reliability. Windows and Linux have separate installation and update mechanisms.
