- **INV-ADMIN-kek-change-commands-refuse-force** every `server/admin` function that reaches
  `PrepareKEKEpochChange` (`admin encryption rotate-kek`, `admin encryption migrate-provider`) calls
  `refuseForcedKEKChange` before it, so `--force` next to a live PostgreSQL replica is refused and the key
  files stay unchanged; a new KEK-changing command that skips the check fails the guard. SQLite is
  unaffected. The cross-package rule and its reasoning are `INV-ENCRYPTION-kek-change-never-forced-on-postgres`
  in `internal/encryption`. Why: FABLE-INFOSEC-HA-1 F1, INFOSEC-HA-FORCE-1. Guard:
  `server/admin/rotate_force_guard_family_test.go:TestEveryKEKChangingAdminCommandRefusesForce`.
