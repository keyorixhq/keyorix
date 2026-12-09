## `admin recovery-key rotate` without a terminal needs `--recovery-key-file` or `--recipient`

**Who is affected:** anything that runs `keyorix-server admin recovery-key rotate` without a
terminal and reads the key from its output: an install script, a CI job, a compose or Kubernetes
entrypoint, `ssh host keyorix-server admin recovery-key rotate`, a command with `| tee` or `> file`.

**Before:** without a terminal, `rotate` stored the new key and printed it in plaintext to stdout.
The key ended up in a pipe or a log, and when stdout was closed nobody received it while the
previous key had already stopped working.

**Now:** unless stdin and stdout are both terminals, `rotate` exits 1 and changes nothing:

```
recovery-key rotate: no terminal, so the key would land in a log or a pipe. Run it on a terminal, or add --recovery-key-file <path> (a 0600 file outside the data directory) or --recipient <age1pq1...>.
```

**What to do:** pick one.

- Run it on a terminal (`ssh -t host ...`): the key ceremony shows the key and asks for one group
  back before the key is stored.
- Name a file for the recovery sheet:

  ```bash
  keyorix-server admin recovery-key rotate --config ./keyorix.yaml --recovery-key-file /mnt/usb/keyorix-recovery-sheet.txt
  ```

  The file must not exist, is created with mode 0600 and may not be inside one of the server's data
  directories (the config, database, key, TLS and secret-file directories). Stdout gets only
  `Recovery key stored (key id RK-..., generation N). Recovery sheet: <path>`. The key is on the two
  lines after `Recovery key:` in the sheet; print the sheet or move it to offline storage, then
  delete the file.
- Encrypt the key to an age recipient, as before: `--recipient <age1...> --output <file>`.

`--recovery-key-file` cannot be combined with `--recipient` or `--output`. The line that reports
success changed too: it is `Recovery key stored (key id ..., generation N).` for a first key and
for a rotation (before: `Recovery key generated (generation 1).` / `Recovery key rotated
(generation N).`). A script that matched the old text must be updated.
