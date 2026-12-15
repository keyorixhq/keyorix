### Documentation
- **The startup-refusals page now matches what a built server and `admin` command print.**
  `docs/operator/startup-refusals.md` says the cross-host SSO redirect is not a boot refusal (the
  provider is skipped, the server keeps running and `/health` answers 200; a test pins it), gives the
  exit status and printed text of the start-up step rows, marks the rows that need a VM or a failing
  dependency to trigger, and adds the `admin backup` and `admin restore` refusals met during the
  documented restore (legacy notification URL, `--require-valid-chain`, stale `dek.key` or finished
  DEK rotation on PostgreSQL, restore over a database that holds data, a newer rotation protocol).
  `docs/operations/pilot-install.md` and `docs/SELF_HOSTING.md` section 5 link each refusal they
  mention to its row, and `internal/refusaldocs` keeps those rows on the page.
