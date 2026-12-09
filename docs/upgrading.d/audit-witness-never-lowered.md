## The rollback witness is never lowered by the server; --allow-rollback resets it

On SQLite installs, the server no longer writes a lower high-water mark over `.audit-highwater-witness`. Suppose the database file is replaced by an older copy while the witness is not. The next checkpoint then records a verification failure (source `witness`): the audit status and `keyorix admin verify-audit` read BROKEN with "older copy".

What to do: a restore you intended goes through `keyorix admin restore --allow-rollback`. It now sets the witness to the restored archive's mark, and keeps the previous witness as `.audit-highwater-witness.pre-restore-<timestamp>` beside it. If you put a database file back by hand, the BROKEN status is the intended signal. Investigate it, then redo the restore with `admin restore --allow-rollback`.
