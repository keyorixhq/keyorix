- **INV-CORE-free-charset-names-refuse-control-text** A new secret, folder, rotation
  policy, notification channel, dynamic-secret config, secret template, rejection reason
  template or personal access token name never holds a control character, a bidirectional formatting character or
  invalid UTF-8: `checkNameText` (`pkg/textsafety.CheckName`) runs on the raw name, before
  any normalisation, on every create path and on every rename or update that changes the
  name. The name is refused with the path's own validation error (field named, name not
  repeated), never rewritten; a stored row whose name predates the rule stays readable and
  editable while the name is unchanged. Secret VALUES are not inspected and round-trip byte
  for byte. Why: such names were stored as sent and shown to other users in the CLI, web UI
  and email. Guard: `name_text_registry_test.go:TestEveryNameEntryPointChecksNameText`
  (registered entry points reach `checkNameText`; every function building one of these
  records with a `Name` is registered or called only from one; self-test
  `TestNameTextGuard_SeesAnUncheckedPath`), `name_text_test.go` (`TestNameText_*`,
  `TestSecretValue_RoundTripsEveryByte`). **Not covered**: a name stored by assigning the
  field of a loaded record or by a storage call without one of these literals is not seen
  by the scan (the registered rows cover the known ones); names with their own stricter
  charset (project, environment, group, role, username) are not routed through here.
