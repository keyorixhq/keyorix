### Internal

- `scripts/docs/fold-fragments.sh` now repoints `changelog.d/` citations of a folded `docs/*.d/<slug>.md` note to the flat file's section anchor, so folding no longer leaves a changelog fragment citing a deleted file. `--dry-run` lists the citations it would repoint, and `--help` documents the behaviour.
