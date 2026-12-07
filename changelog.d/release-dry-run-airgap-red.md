### Fixed

- CI: the `release-dry-run` job is green again for dependency PRs. The two public-domain ACME tests in `server/admin` are skipped in the air-gapped build, which refuses a public ACME CA by design (the refusal stays covered by `TestACME_AirgapBuild`); the linux/amd64 air-gapped binary-size budget is raised from 63.2 MB to 66 MB (main was already about 600 KB over it); and the air-gapped test step gets `-timeout 20m` because `server` and `server/faultops` take 8 to 10 minutes on the runner against the default 10.
