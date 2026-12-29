- **INV-WEBAUTHNRP-strict-origin-match** Every ceremony that verifies a response
  (`FinishRegistration`, `ValidateLogin`, `ValidatePasskeyLogin`) ends with `checkOrigin`: the
  client data origin must equal one of the configured origins byte for byte, with only the
  ASCII letters A-Z compared without case (WebAuthn L3 §7.1 step 9, §7.2 step 13). Nothing in
  the received value is normalized, so a path (even "/"), user info, query, fragment, trailing
  dot, the default port, another port or scheme, or any non-ASCII character is refused. The
  configured `rp_origins` are normalized once in `New` (lower-case scheme and host, one
  trailing "/" and the default port dropped, IPv6 in RFC 5952 text); a value that cannot be an
  origin refuses start. A refusal is an ordinary verification error, returned before core
  writes a credential, a signature counter, a session or a step-up grant, after core has
  consumed the ceremony row; the refusal text carries the length and a quoted, cut, ASCII-only
  form of the received value, never the value itself. Why: the origin check is the binding of a
  ceremony to the site the user is on; it must not be wider than the configuration says.
  Guard: `TestEveryVerifyingCeremonyChecksTheOrigin` (a library ceremony call without a later
  `checkOrigin` fails), `TestStrictOrigin_Registration`, `TestStrictOrigin_SecondFactorLogin`,
  `TestStrictOrigin_Reauth`, `TestStrictOrigin_PasswordlessLogin`,
  `TestStrictOrigin_ConfiguredFormsKeepWorking`, `TestStrictOrigin_RefusalIsLikeAnyFailedCeremony`,
  `TestCheckOrigin_ExactMatchOnly`, `TestNormalizeConfiguredOrigin`, and the oracle of
  `FuzzWebAuthnRegistrationCeremony` / `FuzzWebAuthnAssertionCeremony`
  (`server/http/handlers/webauthnparse`).
<!-- section: Ceremony verification -->
