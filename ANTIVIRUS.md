# Antivirus detections and releases

RouteLeap's privileged Windows service, session workers and WinDivert components can attract security software scrutiny. A detection is not proof that a file is safe or malicious. An Ed25519 signature on `SHA256SUMS` is not a Windows publisher signature. Check the release notes for Authenticode status; SmartScreen may warn about an unsigned build. Obtain packages only through a trusted channel and independently verify their provenance and digest. Never disable antivirus, add broad exclusions, bypass warnings or restore a file merely to make the app work.

## If a file is quarantined

1. Stop using the affected package and leave the file in quarantine. Disconnect the session if possible. Follow your organization's incident policy and contact its administrator when applicable.
2. In Windows Security, open **Virus & threat protection → Protection history** and inspect the detection. Record the product, detection name, time, RouteLeap version, affected component and SHA-256 if available, without sharing personal paths, profiles, credentials, network captures or browsing data. Other products provide equivalent quarantine histories.
3. Independently compare the affected artifact's digest and provenance with a trusted release. If they differ, provenance is uncertain, or the detection indicates compromise, treat it as potentially malicious and follow incident response; do not restore it. Even a matching digest does not prove safety.
4. Update security intelligence and request vendor analysis of the exact affected artifact. For Microsoft Defender, submit a suspected false positive through the [Microsoft Security Intelligence submission portal](https://www.microsoft.com/en-us/wdsi/filesubmission), choosing the incorrect-detection option and providing the detection and release information. Submit only an authorized release artifact, not private configuration or user data. Keep it quarantined while the vendor investigates.
5. Restore only after an authorized security administrator has independently established that the exact file is safe and local policy permits it. Follow the vendor's current quarantine instructions; otherwise leave it quarantined or remove it. A vendor response is useful evidence, not a blanket safety guarantee.

For Kaspersky, use its official [Threat Intelligence Portal](https://opentip.kaspersky.com/) or support channel to request a false-positive review. For ESET, use the official [sample submission guidance](https://support.eset.com/en/kb141-submit-a-virus-malware-or-potential-false-positive-sample-to-the-eset-lab). Follow each vendor's current requirements and your organization's data-sharing policy. These references do not imply compatibility testing or vendor approval.

## Release checklist

- Review source, dependencies and provenance; use the project's release gates and obtain explicit authorization. Do not publish an artifact with unresolved security findings.
- Record the version and SHA-256 digests of the exact final installer and distributed components, plus signing identity and verification results where applicable. Signing does not guarantee antivirus acceptance.
- After each authorized release, submit the exact released artifacts to Microsoft Security Intelligence for analysis, following the portal's current submission options. Record submission date, artifact digests and case identifiers without private user data. A submission is not a vendor approval.
- Investigate reported detections with the affected product and definition versions; submit exact artifacts to the relevant vendor where appropriate. Record outcomes and unresolved detections, and update release guidance if needed. Do not claim compatibility or a clean result without evidence.

## Recovery limitation

Use **Quit** in the tray instead of forcibly terminating the service or its recovery worker. If temporary DNS settings remain after an abnormal shutdown, restart RouteLeap. If connectivity is still affected, seek administrator assistance rather than disabling security protections.
