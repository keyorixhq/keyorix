### Security

- `admin restore` no longer reads archives in the retired v1 format and refuses them before writing anything; there is no opt-in flag (`--accept-unsigned-v1` was removed with the v1 reader). A v1 archive carries no manifest signature, and restore trusted the archive's own `format_version`, so a signed v2 archive whose database had been edited and relabelled 1 skipped the signature check and was installed (KFZ-2026-186).

### Removed

- The v1 backup-archive reader, `admin restore --accept-unsigned-v1`, the two v1 archive fuzz targets (`FuzzReadBackupArchive`, `FuzzReadBackupArchiveStructured`) and the oracle-health mutants for them.
