- **INV-ADMIN-recovery-key-container-never-shows-key** In a container or a Kubernetes pod
  (`ceremonyInContainer`: `runningInContainer`, which reads `/.dockerenv` and
  `/run/.containerenv`, or `KUBERNETES_SERVICE_HOST`, which the kubelet sets in every pod), the
  recovery key ceremony of `admin recovery-key rotate` never writes the key or its QR code to the
  terminal, offers no default sheet path, refuses a relative path and a directory on the
  container's own filesystem (the device of `/`) or in tmpfs, and refuses `c` until a sheet was
  written and read back; the typed check is read from that sheet, and the verifier is written only
  after it passes (INV-ADMIN-recovery-key-verifier-only-after-check). Why: a container's output
  goes to its log driver even with a TTY, and its working directory is deleted with it
  (ADR-108 Amendment 1, finding F2). Guard: `recovery_key_ceremony_container_test.go`
  (`TestRotateCeremony_Container_NoMountedPath_KeyNeverShownStoresNothing`, Docker and pod),
  `recovery_key_ceremony_container_seam_test.go`
  (`TestRotateCeremony_Container_SheetOnMountedDir_ThenCheckFromSheet`,
  `TestContainerSheetPathAllowed_Cases`, `TestCeremonyInContainer_CountsKubernetesPods`).
  Not covered: a volume that is itself deleted with the container or pod (a Kubernetes
  `emptyDir` on disk, an anonymous Docker volume) is another device and is accepted; container
  runtimes that create neither marker file and set no `KUBERNETES_SERVICE_HOST` (LXC, nerdctl,
  systemd-nspawn) are treated as a host; without a terminal `rotate` still prints the key
  (task T4).
