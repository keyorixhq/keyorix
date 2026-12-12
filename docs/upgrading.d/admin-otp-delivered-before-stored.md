## `admin recover-admin` / `admin reset-mfa`: the one-time password comes first

Both commands now print the one-time password and its `Expires:` line BEFORE they store it,
and only then the report (`Recovered admin account: ...` / `MFA reset for ...`, each now
followed by `The one-time password above is now set.`). The lines themselves are unchanged.
A script that takes the line after `One-time password` and matches the report line works
as before. A script that expects the report above the password must change.

Run with stdout closed (`>&-`) or sent to `/dev/null`, they now stop before reading the
recovery key and change nothing:

    Error: recover-admin: stdout is closed or a device that discards what is written, so the
    one-time password would be lost and the account left locked. Nothing was changed. Run it
    on a terminal, or send stdout to a file or a pipe

(`reset-mfa:` for the other command.) Previously the account was reset and the password
lost. A terminal, a pipe and a regular file are accepted. If a write to them fails, nothing
is stored.
