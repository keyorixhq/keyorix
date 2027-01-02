- **INV-STORAGE-gorm-hooks-registered** Every GORM lifecycle hook a model in
  `internal/storage/models` implements (the `BeforeSave` UTC normalization, `Role.BeforeCreate`) is
  registered by GORM's schema parser, also in a binary built with the release flags
  (`CGO_ENABLED=0 -trimpath -ldflags "-s -w"`), where the linker drops methods it cannot see used.
  GORM finds hooks by reflection, so a change in its lookup or a dropped method loses the hook with no
  compile error while the hooks' own unit tests, which call them directly, keep passing. Why: the
  in-repo GORM copy (`third_party/gorm`) changes that lookup so the linker can drop unused methods.
  Guard: `internal/storage/models/hook_registration_test.go:TestHookRegistration_EveryHookedModelIsRegistered`
  (hook methods read from the package source, checked against the parsed schema; a hooked type
  missing from `AllTestModels` fails), `TestHookRegistration_ReleaseBuild` (the same check in a
  release-flag build of `hookcheck/cmd`) and
  `internal/storage/hook_utc_roundtrip_test.go:TestBeforeSaveHook_LocalTimeStoredAsUTC_SQLite`
  (a local time saved through `CreateStorage` is stored and read back as UTC). **Not covered**: hook
  methods declared outside `internal/storage/models`, and PostgreSQL, where `timestamptz` stores the
  instant so the hook has no visible effect.
