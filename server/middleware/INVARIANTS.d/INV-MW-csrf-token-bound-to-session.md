- **INV-MW-csrf-token-bound-to-session** The CSRF token is
  `v1.<key id>.<base64url HMAC-SHA256(key, label || kx_session value)>`, keyed by the ring in the
  `system_metadata` row `csrf_hmac_keyring` (current key first, at most one previous key).
  `CSRFProtection.Require` (rule in the leaf `csrfguard.Check`, MAC in `csrfguard/keyring.go`;
  storage I/O only in `csrf_keyring.go`) accepts a cookie-authenticated change only when
  `X-CSRF-Token` verifies for THAT request's session under a key of the ring (constant-time MAC compare), so a
  token chosen by, or minted for, anyone else is refused even when the `csrf_token` cookie
  carries it too (the plain double-submit hole: a party that can plant a cookie for the host).
  The ring is shared through storage, so every replica and every restart mints and verifies the
  same tokens; replicas starting at once settle on one ring by compare-and-set; a stored ring
  that does not parse is an error, never silently replaced, and its error text carries no key
  material. Until the ring loads nothing verifies (fail closed) and no token is handed out.
  `CSRFProtection.IssueCookie` gives every response that sets a new session the token bound to
  it (replacing any `csrf_token` the handler set) and refreshes a request's `csrf_token` that is
  not its bound token under the current key; it leaves a session-clearing response alone. No
  `__Host-` prefix: plain-HTTP installs keep working. Why: INFOSEC-WEB-CSRF-1 (decision D-W4 a,
  2026-12-25), re-landed by INFOSEC-WEB-CSRF-2. Guard: `csrf_test.go` (`TestRequireCSRF_EqualCookieAndHeaderNotBoundRefused`,
  `_TokenOfAnotherSessionRefused`, `_TokenUnderAnotherKeyRefused`, `_NoKeyringRefuses`);
  `csrf_keyring_test.go` (`TestLoadCSRFKeyring_CreatesOnceAndReloadsSameKey`,
  `_LosesRaceAdoptsWinner`, `_StoreErrorFailsClosed`, `_MalformedRowRefusedWithoutKeyMaterial`,
  `TestRotateCSRFKeyring_OldTokensVerifyNewOnesUseNewKey`,
  `TestCSRFProtection_LoadsRingLazilyAndFailsClosed`, `TestIssueCookie_*`);
  `server/admin/csrf_rotate_keyring_test.go` (`admin csrf rotate-keyring`: audit first, ring capped at two keys,
  previous-key token refreshed, no key bytes in output or audit);
  `csrfguard/csrfguard_fuzz_test.go:FuzzRequireCSRFDecision` (plant
  `scripts/fuzzing/oracle-health/entries.d/csrf-mac-not-compared`); production router
  `server/http/csrf_session_binding_test.go` (`TestCSRF_TokenFromAnotherSessionRefused`,
  `TestCSRF_SessionBoundLegitimateFlows`, `TestCSRF_TokenStableAcrossRestartAndReplicas`,
  `TestCSRF_PreUpgradeCookieRefreshedOnNextRequest`).
<!-- section: CSRF / cookies -->
