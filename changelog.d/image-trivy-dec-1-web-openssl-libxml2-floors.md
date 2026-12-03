### Security

- **Web image: openssl and libxml2 floors raised past ten HIGH CVEs.** `web/Dockerfile` now requires libcrypto3 and libssl3 3.5.10-r0 or newer (CVE-2026-107494, CVE-2026-124709) and libxml2 2.13.9-r5 or newer (CVE-2026-11979, CVE-2026-86138, CVE-2026-86139, CVE-2026-86140, CVE-2026-86142, CVE-2026-86143), so the nightly keyorix-web image scan passes again.
