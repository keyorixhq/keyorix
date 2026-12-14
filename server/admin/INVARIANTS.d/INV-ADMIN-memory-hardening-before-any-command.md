- **INV-ADMIN-memory-hardening-before-any-command** Every `keyorix-server admin` command runs with
  core dumps disabled (`hardening.ApplyMemoryHardening`: RLIMIT_CORE=0, plus PR_SET_DUMPABLE=0 on
  Linux), applied in `admin.Execute` before cobra runs the subcommand; a failure exits 1 and runs
  nothing. `server/main.go` dispatches `admin` before its own call, so the server's call never covered
  it. No mlock: the server does none either (ADR-100). Why: keys audit F3 (rotate, rotate-kek,
  migrate-provider, backup and restore hold the passphrase, the KEK and the DEK, and a crash could
  write them to a core file). Guard: `server/admin/memory_hardening_test.go`
  (`TestAdminExecute_DisablesCoreDumps`; its body runs in a child process that TestMain starts before
  any test lowers the hard limit, so it runs in any package order and skips only on an environment
  hard limit of 0), `server/admin/memory_hardening_seam_test.go`
  (`TestAdminExecute_AppliesMemoryHardeningBeforeTheCommand`,
  `TestAdminExecute_HardeningSeamIsTheServerHelper`).
