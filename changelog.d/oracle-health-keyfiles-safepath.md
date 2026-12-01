### Testing
- **Oracle-health planted-defect entries for `FuzzSafePathConfinement`, `FuzzSSRFGuardDifferential` and `FuzzPATValidateLifecycle`.** Each plants the defect its fuzzer was red-proofed against (SafePath accepting "..", NAT64 local-use prefix no longer decoded, revoked PAT accepted), so a fuzzer that goes blind is caught. Test infrastructure only.
