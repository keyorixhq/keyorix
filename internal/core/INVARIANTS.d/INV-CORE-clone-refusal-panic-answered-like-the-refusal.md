- **INV-CORE-clone-refusal-panic-answered-like-the-refusal** A panic in a storage call of the
  passkey clone refusal (`rejectIfCloned`: the credential lookup, the disable inside
  `markWebAuthnCredentialClonedDisabled`, the owner's notification) is answered like the clone
  refusal itself: the rejection error (the wrong-assertion 401 on login), no session, the
  `webauthn.clone_detected` row written. Why: `rejectIfCloned` runs only after the assertion
  verified, so a Recovery 500 there (LOGIN-PANIC-TAILS-1) answered "was the signature valid?",
  the oracle #2880 and #3277 closed for the other post-verdict calls. Guard: faultops
  `TestWebAuthnCloneSignalPanic_AnsweredLikeTheCloneRefusal` (one row per call, through the real
  router and `middleware.Recovery`, red before the fix). Not covered: a storage call added to the
  clone refusal later is caught only if a row is added for it.
