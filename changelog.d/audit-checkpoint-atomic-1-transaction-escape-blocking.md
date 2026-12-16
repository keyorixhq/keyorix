### Testing
- **The widened transaction-escape guard now blocks pull requests.** The #5334 widening of
  `TestAtomicityGuard_TransactionEscape` (every discovered storage receiver, any receiver
  variable, `internal/core` subpackages and `server/admin`) was report-only on pull requests
  until its first green nightly on main. The scheduled run on main at `ad42f1a` (run
  49700613526, which contains #5533) was green, so its rollout row is removed and new
  findings fail the pull request instead of only being reported.
