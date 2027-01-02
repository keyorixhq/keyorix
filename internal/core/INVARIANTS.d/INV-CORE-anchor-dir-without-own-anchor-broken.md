- **INV-CORE-anchor-dir-without-own-anchor-broken** Once anchor publication has been on (the marker
  row, or its id in the authenticated retention anchor), an anchor directory that holds files but
  none of this deployment's anchors reads BROKEN like an emptied one, and nothing is published into
  it. "This deployment's" means: authenticates under the current key and seal list (valid), under a
  prefix of the seal list (an anchor from before an accepted loss), or is signed under the key
  version the completed key transition to the current key replaced; those, and an untrusted seal
  record, keep `not_proven`. Garbage files never count. The replaced-key exception is what lets the
  first start after a key change re-publish under the new key (a BROKEN read blocks the catch-up),
  and it lasts only until then: the first anchor under the new key is recorded in the
  `audit_anchor_republished` row (MACed under the new key, bound to the transition record's digest)
  and the in-chain `system.audit_anchor_republished` event, and either one ends the exception for
  that transition, so a file planted under the replaced key's public name afterwards reads BROKEN.
  Why: ADR-127 §5.4 B4 note, B4 of FABLE-INFOSEC-AUDIT-1. Guard: internal/auditverify
  `TestAnchorRead_MarkerAndOnlyForeignEpochFile_Broken`, `TestAnchorRead_MarkerAndOnlyGarbageFile_Broken`,
  `TestAnchorRead_AfterKeyChange_CatchUpRepublishes_Valid`, `TestAnchorRead_AfterKeyChange_OnlyReplacedKeyAnchors_NotProven`,
  `TestAnchorRead_AfterKeyChange_OnlyUnrelatedKeyAnchor_Broken`, `TestAnchorRead_OnlyPreSealAnchor_NotBroken`,
  `TestAnchorRead_AfterKeyChange_WindowClosed_PlantedReplacedKeyFile_Broken`,
  `TestAnchorRead_AfterKeyChange_WindowClosed_RecordRowDeleted_Broken`; internal/core
  `TestAuditAnchorRepublished_RecordBinding` (SQLite and PostgreSQL). The untrusted-seal-record exception:
  `TestAnchorRead_MarkerSealedJunkOnly_UntrustedSealRecord_NotB4`, with the intact-seal control
  `TestAnchorRead_MarkerSealedJunkOnly_IntactSealRecord_Broken` (internal/auditverify). Offline
  counterpart: INV-ADMIN-offline-anchor-dir-without-own-anchor-refused.
