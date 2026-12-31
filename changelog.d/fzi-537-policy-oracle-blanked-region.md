### Testing
- **Policy-scanner fuzz oracle accepts capabilities read across a blanked nested map.**
  `FuzzParsePolicyHCL` no longer reports a capability token as invented when the scanner read
  it from the top-level view of a stanza, where nested-brace content is blanked to spaces
  and the quote pairing spans that region. Every non-space run of the token must still occur
  in the comment-stripped text, in order (`TestCapabilityInScannedTextStillCatchesInvention`,
  `TestPolicyContractOracleToleratesBlankedNestedRegion`).
