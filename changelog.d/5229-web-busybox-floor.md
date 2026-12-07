### Security

- **Web image: busybox, busybox-binsh and ssl_client pinned past a HIGH CVE.** `web/Dockerfile` now requires busybox, busybox-binsh and ssl_client 1.37.0-r32 or newer (CVE-2026-140044, information disclosure via an unconfigured BusyBox HTTP daemon document root), so the keyorix-web image passes the nightly Trivy gate again.
