### Fixed
- **`keyorix system init` help names `KEYORIX_ADMIN_PASSWORD_FILE`.** The command already read the admin password from the file named by `KEYORIX_ADMIN_PASSWORD_FILE`, but its help and the "set the password" next step mentioned only `KEYORIX_ADMIN_PASSWORD`. The three texts now name both; `docs/cli-reference.md` and the man page are regenerated. Text only, no behaviour change.
