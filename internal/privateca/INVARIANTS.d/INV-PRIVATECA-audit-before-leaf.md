- **INV-PRIVATECA-audit-before-leaf** A leaf is served only after its `tls.leaf_issued` audit
  record is committed (answer audit-before-leaf a): `Source.renew` issues and verifies, calls
  `AuditTLSLeafIssued`, and swaps the served pointer only when that returned nil. At start a
  failed audit write refuses the start (there is no older leaf); on renewal the current leaf
  stays, `tls.leaf_renewal_failed` is attempted, and the next hourly tick retries (the 30-day
  margin turns an audit outage into a delayed renewal). Guard: `internal/privateca`
  `TestSource_AuditBeforeLeaf` (also asserts, from inside the audit write, that the new serial
  is not yet served), `TestSource_RenewsAtThe30DayMark`, `TestSource_SwapIsRaceFree` (-race),
  `TestSource_CheckInterval` (the tick is at most a quarter of renew_before),
  `TestSource_NoReissueAtIssuerExpiry`, `TestSource_PanicInRenewalKeepsLeaf`.
