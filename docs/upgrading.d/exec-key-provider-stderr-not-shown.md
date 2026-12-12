## exec key provider: the helper's stderr is no longer in the start error

When the `exec` key provider's command exits non-zero, the server's start error used to end
with `(stderr: ...)`, up to 200 bytes of what the helper printed on stderr. A helper can echo
the key or its own credentials there, so the error now names only the command and its exit
status:

```
exec key provider: command "op" failed (exit status 1); its stderr is not shown, as it can echo key material: run the command by hand to see its message
```

The helper's stderr is discarded. To see why it failed, run the configured `exec_command` by
hand as the user the server runs as. Nothing else changes: the accepted output formats (raw 32
bytes, hex, base64), the 30 s timeout and the 1 MiB output cap are as before.
