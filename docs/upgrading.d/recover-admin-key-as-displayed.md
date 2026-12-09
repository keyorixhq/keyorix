## `recover-admin` and `reset-mfa` read the recovery key as the sheet shows it

`keyorix-server admin recover-admin --recovery-key -` and `admin reset-mfa` used to read exactly one
line of stdin, so the recovery key entered on the two lines the key ceremony and the recovery sheet
show it was refused as `recovery key does not match` and counted as a failed attempt. They now read
until they have all 52 symbols (dashes, spaces, line breaks and case are ignored) or the input
ends. What an operator sees:

- On a terminal the command prompts for the key and does not echo it; after a partial line it says
  how many symbols it has and waits for the next line (Ctrl-D ends the input, Ctrl-C stops without
  changing anything). Do not put the key on the command line: type or paste it at the prompt.
- Piped input (`age -d ... | keyorix-server admin recover-admin ... --recovery-key -`) works as
  before; a key split over several lines now works too.
- Empty stdin (or only blank lines) now fails with `no recovery key read from stdin` instead of
  `read recovery key from stdin: EOF`, and still records no attempt. A script that matched the old
  text must match the new one. A short or wrong key still fails with
  `recovery key does not match` and one audited attempt.
