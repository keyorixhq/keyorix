## `admin init` and `admin migrate` create the first admin recovery key; the key id is shown next to its generation

ADR-108 Amendment 1, T6 and T7.

**What changes for a new install.** Once the database has its schema and no recovery key is configured, `admin init` (SQLite, its database step) and `admin migrate` create the first key, the way `admin recovery-key rotate` does:

- On a terminal (stdin and stdout) they end with the key ceremony: the key screen, `s` to save a recovery sheet, `q` for a QR code, then `c` and a typed check of one group. The key is stored only after the check. Ctrl-C, three wrong groups or 15 minutes without input store nothing and make the command exit non-zero (130 or 1), after the config, database and schema steps are already done; run `keyorix-server admin recovery-key rotate` to create the key then.
- `--recovery-key-file <path>`, or `--recipient <age1pq1...>` with optional `--output <file>`, deliver the key there first and store it after, with rotate's rules: the two are mutually exclusive, and in a container the path must be absolute on a mounted host directory. A refused flag stops the command before it writes anything.
- Without a terminal and without either flag (a script, CI, the compose entrypoint, the Helm hook) no key is generated or printed. The "Next" list names `keyorix-server admin recovery-key rotate` with those flags, and the server keeps warning at every start until a key exists, as before.
- A key that already exists is never replaced. A repeat run prints `Recovery key: configured (generation N, key id RK-XXXXXXXX). To replace it: keyorix-server admin recovery-key rotate`.

`admin init` on PostgreSQL still leaves the database alone; `admin migrate` creates the key after it creates the schema. Upgrading an install that already has a key changes nothing: `admin migrate` prints the status line above.

**Check after upgrading:** a script or wrapper that runs `admin init` or `admin migrate` with a pty (`docker run -t`, `script`, `expect`, a hand-run shell script) now stops at the key screen. Give it `--recovery-key-file <path>`, or run it with stdin not a terminal (`</dev/null`). Do not paste `admin init` together with the commands after it into a terminal: the pasted lines are read as answers to the key screen (nothing is stored without the typed check, but the pasted commands do not run).

**The key id.** `admin diagnose` now prints `[ OK ] recovery key configured (generation N, key id RK-XXXXXXXX)`. `GET /api/v1/system/info` adds `security.recovery_key.key_id` (global admins only, as before). The `admin.recovery_key.generated` and `admin.recovery_key.rotated` audit descriptions read `... the recovery key (now generation N, key id RK-XXXXXXXX)`. An alert or SIEM rule that matched the old description exactly (ending `(now generation N)`) needs the new suffix. The id is `RK-` and the first 8 hex characters of the stored verifier, the same id the recovery sheet prints, so a sheet can be matched to a server without the key.
