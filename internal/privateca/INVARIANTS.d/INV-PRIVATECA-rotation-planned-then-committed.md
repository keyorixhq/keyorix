- **INV-PRIVATECA-rotation-planned-then-committed** A CA change (`admin tls rotate-ca`,
  `reissue-issuer`, a private-ca `names` change) is planned in memory first (new keys, the new
  chain checked by a trial leaf for every name, the issuer key sealed) and written only by
  `Plan.Commit`: a new root's export first (read back and checked), then every row change in
  one `RotationStore.Replace` transaction that deletes a row only while its id, root and issuer
  certificates are the ones the plan read (else `ErrRowChanged`, nothing written, the new export
  removed). A staged CA (`PendingID`) is published but never served; a replaced CA's row, and
  its issuer key, is deleted, never kept as a retired row. A staged root is published (in
  `export_ca_file` and the banner) only after its issuer key opens under the DEK with its AAD;
  `Open` refuses otherwise. Guard: `internal/privateca`
  `TestOpen_ForgedPendingRowIsNotPublished`, `TestRotation_StageThenActivate`, `TestRotation_RefusalsChangeNothing`,
  `TestRotation_CompromisedDropsCurrentAndStaged`, `TestRotation_CommitRefusesAChangedRow`,
  `TestGormStore_Replace_AtomicAndCompareAndSwap` (real SQLite); `server/admin`
  `TestAdminTLSRotateCA_*` (audit first, step-up, lock-out flag).
