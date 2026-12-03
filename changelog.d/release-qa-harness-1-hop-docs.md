### Documentation
- **The upgrade drill doc says which check proves which hop.** `docs/operator/drill-upgrade.md` now tells operators that `scripts/drills/upgrade.sh` proves the supported v0.96.3 -> v0.97.0 hop, that `make e2e-smoke-upgrade` proves the previous minor's last patch -> HEAD, and that `scripts/airgap-e2e.sh` proves backup and restore, not an upgrade (#4700).
