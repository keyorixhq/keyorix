- **INV-ADMIN-recovery-key-container-never-shows-key** In a container or a Kubernetes pod
  (`ceremonyInContainer`: `runningInContainer`, which reads `/.dockerenv` and
  `/run/.containerenv`; `KUBERNETES_SERVICE_HOST`, which the kubelet sets in every pod; or
  `containerFromProc`, which finds a runtime's cgroup in `/proc/1/cgroup` (Docker, containerd
  under the kubelet, CRI-O, Podman, ECS) or a runtime's bind-mount source in the root field of
  `/proc/self/mountinfo`), the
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
  `TestContainerSheetPathAllowed_Cases`, `TestCeremonyInContainer_CountsKubernetesPods`),
  `recovery_key_container_detect_test.go` (`TestContainerFromProc_PerRuntime`,
  `TestCeremonyInContainer_UsesProcMarkersAndKubernetesVariable`).
  Not covered: a volume that is itself deleted with the container or pod (a Kubernetes
  `emptyDir` on disk, an anonymous Docker volume) is another device and is accepted; a runtime
  that creates neither marker file, sets no `KUBERNETES_SERVICE_HOST` and leaves none of the
  `/proc` markers (LXC, nerdctl, systemd-nspawn, or containerd/CRI-O outside Kubernetes with a
  private cgroup namespace and its state directory on its own partition) is treated as a host.
  The unattended rotate (no terminal, or `--recovery-key-file`) is covered by
  INV-ADMIN-recovery-key-rotate-delivers-before-storing and
  INV-ADMIN-recovery-key-unattended-container-destination.
