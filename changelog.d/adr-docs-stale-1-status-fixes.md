### Documentation
- **Stale ADR statuses, cross-references and sentences corrected.** 31 `docs/adr-*.md` files: ADR-108 deletion banners on the remote-storage and `/system` proxy ADRs (040, 049, 083, 085-090, 093, 107), ADR-097 amended by ADR-101 (Implemented), ADR-127/129 anchor-publication status after #5256, moved paths and renamed tests in ADR-010/077/098/099, and "name-based" / "not yet built" sentences already superseded in ADR-082, 084, 096 and 045. Only status lines, notes, paths, counts and sentences proven stale were edited; no decision or rationale changed.

### Testing
- No code or test change. `scripts/check-adr-numbers.sh`, `scripts/gen-invariants-index.sh --check`, `scripts/check-adr-conformance.sh` and `scripts/changelog-assemble.sh --check` pass.
