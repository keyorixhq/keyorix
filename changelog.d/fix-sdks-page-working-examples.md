### Fixed
- **The console's SDKs & CLI page now teaches only commands and code that work.** The SDK
  examples (Go, Python, Node.js and, new, Java) read a machine identity token from
  `KEYORIX_TOKEN` instead of signing in with a password, call `GetSecretIn` (project,
  environment, name), and the Go example checks every error. The page says where to create
  the token (your project → Members → Machine identities, role `project_viewer` for the
  environment) and links the keyorix-sdks repository and `docs/sdks.md`. Install commands
  are the ones that work today: `go get github.com/keyorixhq/keyorix-sdks/go`,
  `pip install keyorix` (PyPI, 0.4.0), and Node.js and Java from source, because the npm and
  Maven Central packages are not published yet. The CLI example used `keyorix run --env
  production` after a `secret create` that stores into development, so `run` found nothing;
  it now reads development. The server URL is https; plain http only for localhost.

### Documentation
- **`docs/sdks.md` and the README's SDK section match what installs.** Python installs from
  PyPI; npm and Maven are marked unpublished with the from-source steps (each run in a clean
  directory); every example uses `GetSecretIn` and a token from the environment; the machine
  identity section names the console path, the minimal role and the 403 without it.

### Testing
- **Guards for the SDKs & CLI page.** `sdksPageGuard.test.tsx` checks the page against
  `docs/sdks.md` and against one table of which packages are published, and refuses
  passwords, `--password`, `--value` and plain-http URLs in it; `TestSdksPageCommandsExist`
  (`cli/cmd`) resolves every `keyorix` command and flag on the page against the CLI;
  `TestSdksPageGoSnippetCompilesAndChecksErrors` (`internal/docsdrift`) type-checks the Go
  example against the keyorix-sdks/go version in `go.mod` and refuses a discarded error.
