- **INV-AUDITVERIFY-null-column-broken** A NULL in a text column of an audit row on or
  after the row where the hash chain began is BROKEN (exit 1) and the reason names the row
  id; it is never a scan error (exit 3) that hides the verdict. Rows before the chain began
  keep their legacy NULLs and do not change the verdict. Why: a direct DB write of NULL
  must not turn a tamper finding into a tool failure. Guard:
  `TestNullTextColumn_ChainedRowIsBroken`, `TestVerify_NullEntryHashAfterTheChainBeganIsBroken`,
  `TestVerify_NullsOnLegacyRowsBeforeTheChainAreNotBroken`.
