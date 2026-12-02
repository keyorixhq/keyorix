### Documentation

- Pilot runbook gaps rows 3, 4c and 5b are closed by native runs (SQLite, throwaway instance): a backup taken before `rotate-kek` restores only with the passphrase that was current when it was taken, `admin audit accept-loss` seals a gap and a truncation and the chain then reads `sealed`, and break-glass fails open into a short-lived degraded activation when the audit log refuses writes but fails closed (503, nothing granted) when the owed record cannot be written either. The key-rotation and break-glass runbooks carry the captured output.
