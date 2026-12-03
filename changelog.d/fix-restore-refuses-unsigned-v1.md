### Security

- `admin restore` now refuses an archive in the retired v1 format unless `--accept-unsigned-v1` is given. A v1 archive carries no manifest signature, and restore trusted the archive's own `format_version`, so a signed v2 archive whose database had been edited and relabelled 1 skipped the signature check and was installed. With the flag, restore prints a warning that the database file is not authenticated.
