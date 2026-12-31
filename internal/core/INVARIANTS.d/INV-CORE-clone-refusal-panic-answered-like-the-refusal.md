- **INV-CORE-clone-refusal-panic-answered-like-the-refusal** A panic in a storage call of the
  passkey clone refusal (`rejectIfCloned`: the credential lookup, the disable's transaction (begin, commit) and the
  disable inside `markWebAuthnCredentialClonedDisabled`, the owed-audit record and claim, the
  owner's notification) is answered like the clone
  refusal itself: the rejection error (the wrong-assertion 401 on login), no session, the
  `webauthn.clone_detected` row written or owed to the backfill. Why: `rejectIfCloned` runs only after the assertion
  verified, so a Recovery 500 there (LOGIN-PANIC-TAILS-1) answered "was the signature valid?",
  the oracle #2880 and #3277 closed for the other post-verdict calls. Guard: faultops
  `TestWebAuthnCloneSignalPanic_AnsweredLikeTheCloneRefusal` (one row per call, through the real
  router and `middleware.Recovery`, red before the fix). The rows are derived, not listed: every
  storage call the unfaulted clone refusal makes beyond a wrong assertion's, so a call added to the
  refusal later gets a row by itself. Not covered: a call of a method the wrong assertion makes
  equally often (the shared pre-verdict prefix), which the faultops registry sweep covers.
