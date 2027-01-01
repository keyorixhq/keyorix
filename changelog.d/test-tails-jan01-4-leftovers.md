### Testing
- **Guard-removed controls and a stricter closure check.** The GCP service-account client's redirect and timeout guards each have a negative control (the same client with the guard off follows the redirect / keeps waiting). `scripts/check-closures.sh` now counts a proving test whose every subtest skipped as a skip (a gate-skip for a pg-gated row without a DSN, a failure otherwise) instead of `ok`; `--self-test` covers all-skipped, one-ran and skipped-next-to-failed.

### Documentation
- **ADR-145 Part B** now states what is built (`/setup`, `/sso/complete`, failure limit on `POST /auth/setup/describe`); logger and recovery comments describe the current setup-link masking.
