### Testing

- FuzzCertChainTrustInvariant gains genuinely signed scenarios (other-message imprint, mismatched declared hash algorithm, wrong content type) and controls that every scenario is accepted or refused as intended and that a nil trust anchor accepts nothing; 7 oracle-health plants, all detected (the verify-at-now plant was dropped: the token library fixes the signing time at creation, so a past-only certificate cannot be built).
