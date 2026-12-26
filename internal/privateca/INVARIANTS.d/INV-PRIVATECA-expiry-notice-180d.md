- **INV-PRIVATECA-expiry-notice-180d** The CA's end is `CAEnd`, the earlier of its root's and its
  issuer's NotAfter. From `ExpiryNoticeWithin` (180 days) before it, `ExpiryNotice` is non-empty and
  names the date; the source logs it at start and then at most once a day, and `admin validate
  --posture` reports it as a `tls-certificate` deviation (a CA it cannot read is a deviation too,
  never a silent pass). From the end on, the start refusal begins with the dated "the private CA
  expired on" notice, whichever check (`OpenIssuer` or the first `IssueLeaf`) refused first.
  Guard: `internal/privateca` `TestExpiryNotice_Thresholds`, `TestCAEnd_IsTheEarlierOfRootAndIssuer`,
  `TestSource_ExpiryNoticeFrom180Days`, `TestOpen_ExpiryNoticeAtStart`,
  `TestOpen_ExpiredCARefusalNamesTheDate`, `TestExpiryNoticeOf`; `server/admin`
  `TestPrivateCAExpiryPosture`.
