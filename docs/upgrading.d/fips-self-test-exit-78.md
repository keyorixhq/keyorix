## FIPS 140-only boot self-test refusal exits 78

Under `GODEBUG=fips140=only`, a server whose boot self-test fails now exits with status **78**
(operator action required), like the other refusals only an operator can fix. It exited **1**
before. The log line is unchanged:

    Refusing to start: fips140 self-test failed on <path>: <cause>

and it is now followed by the usual last line on stderr:

    keyorix-server: exit 78 (operator action required): the configuration or key material was refused; read the error above, fix it, then start the service again. Restarting without a fix will fail the same way.

What changes for you:

- The shipped systemd unit (`deploy/edge/keyorix-server.service`, `RestartPreventExitStatus=78`)
  stops after this refusal instead of retrying it every `RestartSec=30`. Retrying never helped:
  the build or the `GODEBUG` setting has to change first.
- A script, health check or supervisor rule that tests for exit status 1 to detect this
  refusal must test for 78 instead. Matching the log text `fips140 self-test failed on` works
  as before.

Nothing changes outside `GODEBUG=fips140=only`: the self-test does not run there.
