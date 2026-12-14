### Testing
- `TestAdminExecute_DisablesCoreDumps` (`server/admin`) now runs in a full package run instead of
  skipping. Any earlier test that ran `admin.Execute` had lowered the RLIMIT_CORE hard limit of the
  whole test binary to 0, and a child process inherits that. The test body now runs in a child
  process that the package's TestMain starts before the first test, and it also asserts that the
  hard limit is 0 after `Execute`.
