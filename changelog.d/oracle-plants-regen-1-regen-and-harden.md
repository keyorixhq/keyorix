### Testing

- Oracle-health: re-cut the three planted-defect patches that no longer applied (`rv-sessions-not-deleted`, `crossreplica-ops-session-revoke-lost`, `migrate-vault-response-cap-lifted`); `check-patches.sh` reports 0 stale and each plant is detected by its target. `oracle-health.sh` now refuses a `--workdir` inside a git checkout (exit 2 with a message) instead of reporting a false MISSED, and a new plant `budget-admit-refusal-not-released` checks that a refused login-budget admit hands its reservation back. Test tooling only; no product change.
