### Testing
- **pkcs7 fuzz targets in `internal/libconformance` carry constructed-scenario oracles.** Extra scenario arguments (0 = old behaviour) drive exact accept/reject, round-trip, DER-structure and signed-attribute expectations, each with a `TestPositiveControl_*` that plants known bugs.
