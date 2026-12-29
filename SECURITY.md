# Security and privacy

**Do not open a public issue or discussion for a vulnerability.** On GitHub, choose **Security → Report a vulnerability**. If this option is unavailable, request a private channel from the maintainer without describing the vulnerability publicly. Include the version, a redacted reproduction and expected versus observed impact. Do not send browsing history, credentials, captures, profiles or full configurations.

**Güvenlik açıklarını herkese açık Issue veya Discussions üzerinden paylaşmayın.** GitHub’da **Security → Report a vulnerability** yolunu kullanın. Seçenek yoksa ayrıntıları yayımlamadan özel iletişim kanalı isteyin. Profil, anahtar ve ham günlük göndermeyin.

## Windows desktop builds

The updater verifies the Ed25519 signature on `SHA256SUMS` and checks the installer against that manifest. Windows Authenticode is a separate publisher check. See [privacy](PRIVACY.md), [routing limits](README.md) and [antivirus guidance](ANTIVIRUS.md).

Setup requires administrator approval and installs the automatically started RouteLeapService under LocalSystem. The panel runs unelevated as the signed-in user; connecting does not require a new elevation prompt. A session uses a constrained worker and guardian in Session 0. Setup stops the service and removes temporary routing during maintenance or removal. More specific enterprise DNS policies must remain effective; a conflicting root policy prevents startup. Do not bypass Windows security or certificate warnings. Hash pinning alone is not publisher authentication; use a trusted build and independently verify its provenance.

Optional first-use WARP registration contacts Cloudflare only after explicit acceptance of its terms. This experimental integration is unofficial and can be refused. It sends a public key, consent time and generic client information over HTTPS; Cloudflare also sees the source IP. The private key is generated locally and protected using user-scoped Windows DPAPI, not exported to a plaintext file. Account tokens are not retained. Refused or interrupted requests are not automatically repeated. Removing a local profile does not revoke remote registration.

Imported profiles and optional custom DNS lists use user-scoped DPAPI in the panel, which does not protect them against other programs running as the same user. The original profile file remains yours; keep it private. Setup retains profiles, custom lists and backups unless you explicitly choose deletion. Local data removal concerns the initiating user, not the account approving elevation. It is not secure erasure. The service handles network and temporary DNS policy changes, not WireGuard private keys.

Configured resolvers, the alternate resolver and tunnel provider may see hostnames or traffic appropriate to their roles. Connection checks verify TLS over the tunnel using [built-in controls](PRIVACY.md). DNS filtering only applies to queries reaching RouteLeap; direct IP access and independent browser resolvers can bypass it. No threat feed is downloaded. Routing by IPv4 may include unrelated services sharing an address; IPv6, other interfaces and independent DNS may bypass selective routing. It is not a kill switch.

Learned domain names, application identities, reasons, timestamps and manual exclusions persist under user-scoped DPAPI. They may include background applications and do not expire. Revalidation can disclose names to resolvers and establish TLS connections without an application request. Saved names do not restore IP addresses or process permissions. **Remove only this entry** allows learning again; **Always connect directly** creates an exclusion. Reset clears learned entries only. Uninstall with data removal to delete both lists. These operations do not erase external DNS caches.

For source releases, review a separate history-free source tree. Removing files at the tip does not remove earlier blobs, messages or author metadata. Exclude private material, local references, toolchains, captures and generated artifacts.
