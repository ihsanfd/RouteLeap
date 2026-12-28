# Privacy

RouteLeap has no telemetry. The controller reports connection statuses; it does not intercept HTTP traffic. Resolver and tunnel providers can observe traffic relevant to their roles. Optional unofficial WARP registration contacts its provider after consent; see [Security](SECURITY.md).

The Windows installer includes an update feed. The panel checks GitHub release metadata automatically at most once every 12 hours, or when you request a check. GitHub can observe the request, IP address and timing under its own privacy policy. Checks do not submit profiles, routing records or keys. Downloading the signed manifest and installer requires an explicit click. Installation requires Windows administrator approval. No separate update service or scheduled task is installed. Builds made without a repository and verification key do not check for updates.

Imported profiles, routing records, exclusions and custom lists are retained locally using Windows user-scoped DPAPI, accessed by the panel under the signed-in user's account, not by the LocalSystem service or the administrator approving setup. DPAPI does not protect against software running as the same user. Records do not automatically expire. Original imported files remain wherever you saved them.

RouteLeap also stores the last connection request (slot and profile fingerprint, not a second key) and up to 192 local diagnostic events under the same protection. The session report includes timestamps, retry and failure codes, network and service state, and short-lived identifiers for correlating flow direction, protocol, address family and permission lifetime. It does not store visited names, IP addresses, URLs, packet data or program paths in this journal. These two records are removed on uninstall even if you keep profiles. Reports are not uploaded.

While a connection is requested, independent TLS checks may contact `www.cloudflare.com`, `www.microsoft.com` and `www.mozilla.org` over the tunnel. If multiple checks fail, a direct connectivity check can contact `example.com`. These checks are separate from the sites you visit.

When learning is enabled, RouteLeap may make a short, bounded direct TLS handshake for a new public IPv4 DNS name before releasing its first answer. It sends no HTTP request or cookies for this handshake. Manual and Doctor checks can send an HTTP HEAD request without cookies. Revalidation can also contact resolvers and destinations. Independent browser DoH or ECH may bypass observation; there is no universal first-click guarantee.

Reset learned routes from the application; exclusions remain until removed separately. Uninstall keeps data by default: select the deletion checkbox to remove local profiles, settings, and recognized backups. It does not remove original imports or remote provider accounts and is not secure erasure. See [Security](SECURITY.md).
