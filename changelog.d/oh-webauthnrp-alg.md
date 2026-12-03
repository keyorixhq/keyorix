### Testing

- FuzzTPMAttestation{Registration,TrustRoot} gain P-384 and RSA AIK seeds with ES256, which exposes the alg/key binding (#4545); 4 oracle-health plants, all detected (tpm-no-alg dropped as equivalent: the library demands the alg first).
