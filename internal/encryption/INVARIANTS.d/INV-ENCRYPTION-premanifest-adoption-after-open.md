- **INV-ENCRYPTION-premanifest-adoption-after-open** A key set with no key-set
  manifest (or an unparseable one) is never recorded as generation 1 until
  `Initialize` has opened it (an authenticated DEK unwrap under the on-disk KEK),
  with or without a rotation staging file (`<key file>.pending`) present:
  `ReconcileKeySet` defers the adoption and writes nothing, and `Initialize` adopts
  after it succeeds (`keyfiles.AdoptProvenKeySet`, outside `Service.mu`, with the
  adoption audit event). A start refused at unwrap (a wrong passphrase, a wrong
  `kek.salt` restored, a wrong file/exec KEK) would otherwise record the files that
  did not open, and the right file put back would be refused at the next boot as
  one from another generation. With a staging file the same harm hides an
  interrupted rotate-kek that left the old salt with the new DEK, which looks
  exactly like a harmless leftover: adopting it before opening would make the
  runbook's fix (the staged salt renamed into place) refuse. Why: #2424, #2900
  criterion 4, INFOSEC-KEYS-VERIFY-1 S1. Guard:
  `keyset_premanifest_staging_test.go`
  (`TestPreManifestInterruptedRotateKEK_HarmfulState_FixedSetBoots`,
  `TestPreManifestInterruptedRotateKEK_HarmlessState_AdoptedOnceOpened`),
  `internal/keyfiles/manifest_adopt_staging_test.go`,
  `internal/keyfiles/manifest_adopt_test.go` (`reconcileThenAdopt`),
  `server/keyset_adoption_after_open_test.go`
  (`TestServerStart_RefusedUnwrapOnPreManifestSetAdoptsNothing`).
