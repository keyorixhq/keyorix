### Testing
- **Oracle-health planted-defect entries for server/http.** Planted defects for FuzzMultiTenantIsolation (REST and gRPC), FuzzLoginThrottleConcurrency (never reserved, double reserve, limit off by one) and FuzzJSONDecodeBoundedWork (uncapped WebAuthn decode); each entry's MARKERS name the oracle it must trip.
