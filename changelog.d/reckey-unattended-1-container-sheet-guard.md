### Security
- **`admin recovery-key rotate --recovery-key-file` and `--output` with `--recipient` now refuse a container-local path.** In a container or Kubernetes pod the unattended rotate wrote the sheet (or the age-encrypted key) to a path such as tmpfs `/tmp`, stored generation N+1, stopped the old key from working and exited 0; with `docker compose run --rm` the only copy of the new key was deleted with the container (#5384). The path now gets the terminal ceremony's check (absolute, in a directory on another device than `/` and not tmpfs) with the same operator message, before the config is read or a key is generated, on a terminal too. A refused run changes nothing: no generation N+1, the stored record is untouched.
- **The ceremony's final store can no longer be cancelled half way.** A signal between the passed check and the write now cannot fail the store and delete the operator's sheet; both calls use `context.WithoutCancel`, as the unattended path does.
- **Containers without `/.dockerenv` count as containers.** containerd, CRI-O, Podman and ECS containers are recognised from `/proc/1/cgroup` and `/proc/self/mountinfo` (and Kubernetes pods from `KUBERNETES_SERVICE_HOST`, as before), so the sheet rule applies to them. A host that only runs containers is not matched.

### Documentation
- **Pilot install §6 says where the recovery sheet goes in Compose and Kubernetes:** a mounted volume or PVC path, never `/tmp`, and that the unattended path refuses container-local paths.

### Testing
- Native tests pin container mode and a refusing path check and assert that `--recovery-key-file` (with and without a terminal) and `--output` with `--recipient` refuse, generate no key, write no file and leave the stored record identical; a table test covers the `/proc` detection per runtime (Docker, containerd, CRI-O, Podman, ECS, kubelet files) and a plain host; a test cancels the context at the ceremony's store. The Compose layout itself is pending e2e VM.
