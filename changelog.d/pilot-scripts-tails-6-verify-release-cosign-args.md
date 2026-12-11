### Fixed
- **`verify-release.sh --cosign-args` without a value is now a usage error.** As the last argument it used to loop forever (the option parser's `shift 2` failed silently); it now prints the usage text and `--cosign-args needs a value (pass "" for none)` and exits 3 (#5327). `--self-test` covers it.
