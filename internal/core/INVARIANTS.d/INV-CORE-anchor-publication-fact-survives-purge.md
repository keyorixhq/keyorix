- **INV-CORE-anchor-publication-fact-survives-purge** Once `system.audit_anchor_publication_enabled`
  is in the trail, the retention purge signs the marker's id into the retention anchor (layout
  v4p, stored under the `v4` tag, the id inside the signed canonical form) in the purge's own
  transaction, before the rows are deleted; every later purge and every key change carries the id
  forward. The anchor read, `admin restore` (empty configured directory) and
  `admin audit accept-loss` take the publication fact from the marker row or, when it is gone,
  from the authenticated retention anchor, so an emptied anchor directory reads BROKEN after
  the marker is purged as before it. A v4p value with id 0, a half-filled break field or any
  other malformed field does not parse (fail closed, INV-AUDITVERIFY-retention-anchor-fail-closed).
  Why: ADR-127 §5.4, D2 of FABLE-INFOSEC-AUDIT-1. Guard: `TestPublicationFact_SurvivesLaterPurgesAndKeyChange`,
  `TestAuditRetentionAnchorV4P_ParseRoundTripAndMalformed`,
  `TestAuditRetentionAnchorV4P_SignatureCoversThePublicationFact`; internal/auditverify
  `TestAnchorRead_MarkerPurgedThenDirEmptied_Broken`, `TestAnchorRead_MarkerPurgedDirIntact_NotBroken`,
  `TestRetentionAnchorV4P_ExactByteFormat`; server/admin
  `TestAdminRestore_ConfiguredAnchorDirEmpty_MarkerPurged_Refused` (SQLite and PostgreSQL).
