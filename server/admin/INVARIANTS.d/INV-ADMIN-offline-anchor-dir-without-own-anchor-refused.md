- **INV-ADMIN-offline-anchor-dir-without-own-anchor-refused** `admin restore` and `admin audit
  accept-loss` refuse, before anything is written, a configured `audit.anchor_publication.dir` that
  holds files of which none authenticates under this deployment's checkpoint key (the archive's
  for restore, the database's for accept-loss; a file that only claims the key version, with a
  signature that does not verify, does not count) while the trail shows publication was on (the marker
  event, or its id in the signed retention anchor): the offline form of
  INV-CORE-anchor-dir-without-own-anchor-broken, so neither installs a trail nor publishes into a
  directory the server then reads BROKEN. The restore refusal has no `--allow-rollback` override. The
  server's exceptions are kept: a seal record that fails its MAC leaves the seal's own refusal in
  front (accept-loss's plan; restore's verification before install only when the manifest
  checkpoint is under the archive's key version, otherwise it stays not_proven as on the server), and the replaced-key window
  (newest key transition moved to this key version, the directory holds anchors under the replaced
  one, and neither the `audit_anchor_republished` row nor the `system.audit_anchor_republished` event
  records an anchor under the new key) is not refused. A directory passed only with `--anchor-dir` is
  not subject to it. Why: deep review L2/L3 of #6278 (ADR-127 §5.4 B4 note). Guard: server/admin
  `TestAdminRestore_ConfiguredAnchorDir_NoOwnAnchor_Refused`, `..._Unchanged`, `..._ReplacedKeyWindow`,
  `..._UntrustedSealRecord_SealReasonWins`, `TestAdminRestore_ConfiguredAnchorDir_ForgedOwnKeyFile_Refused`, and the `TestAcceptLoss_ConfiguredAnchorDir_NoOwnAnchor_*`
  set of the same four (SQLite and PostgreSQL).
