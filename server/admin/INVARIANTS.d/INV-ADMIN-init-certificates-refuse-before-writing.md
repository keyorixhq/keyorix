- **INV-ADMIN-init-certificates-refuse-before-writing** `admin init` decides its certificate
  choice (`resolveCertChoice`) before it writes anything: a refused choice (a wildcard or
  unparsable name, `acme`, a `byo` pair the server would not serve, a relative passphrase file,
  `--certificates` with `--dev`, `--secure-files` or an existing config, a question left
  unanswered) leaves no file behind. A root-key passphrase is never a command-line argument:
  init has no flag for it, only a passphrase file (absolute path) or the environment. Why:
  ADR-126 PR-7 (TLS-BOOTSTRAP-7); an argument is visible in the process list and shell history.
  Guard: `server/admin_init_certificates_test.go`
  (`TestAdminInitCertificates_RefusalsWriteNothing`, which also checks that
  `--root-key-passphrase` is an unknown flag) and `server/admin/init_certificates_test.go`
  (`TestChoiceFromFlags_Refusals`, `TestResolveCertChoice`, `TestAsk_RefusalsAndFailClosedOnEOF`).
<!-- section: Init -->
