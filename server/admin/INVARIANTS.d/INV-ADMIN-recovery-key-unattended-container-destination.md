- **INV-ADMIN-recovery-key-unattended-container-destination** In a container or a Kubernetes pod
  (`ceremonyInContainer`, the same detection as INV-ADMIN-recovery-key-container-never-shows-key),
  the unattended `admin recovery-key rotate` refuses the file it would write the key to
  (`--recovery-key-file`, or `--output` with `--recipient`) when that path is relative, its
  directory is missing or cannot be read, or the directory is on the container's own filesystem
  (the device of `/`) or in tmpfs (`refuseContainerLocalDestination`,
  `server/admin/recovery_key_unattended.go`, the ceremony's `containerSheetPathAllowed`). The
  check runs before the config is read, before the database lock and before a key is generated,
  so a refused run changes nothing, and it applies with or without a terminal because
  `--recovery-key-file` always takes the unattended path. The refusal repeats only the operator's
  path and the mount hint. Outside a container the path check is not applied. Why: a key written
  to a container-local path is deleted with the container while its verifier is already stored,
  so the only working recovery key is lost (#5384). Guard: `recovery_key_unattended_container_test.go`
  (`TestRotateUnattended_Container_LocalPath_RefusedBeforeAnyKey`,
  `TestRotateUnattended_Container_MountedPath_Stored`,
  `TestRotateUnattended_NotInContainer_PathCheckNotApplied`). Not covered: `--recipient` without
  `--output` writes the ciphertext to stdout, which goes to the container log driver (it is
  encrypted to the operator's recipient, so only the holder of that identity can read it); a
  volume that is itself deleted with the container (an `emptyDir` on disk, an anonymous Docker
  volume) is another device and is accepted; container runtimes the detection does not recognise
  are treated as a host.
