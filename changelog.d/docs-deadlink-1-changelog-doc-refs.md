### Testing

- `TestChangelogCitedDocsExist` (`internal/docsdrift`) reads every `changelog.d/*.md` fragment and fails on a cited `docs/` file that does not exist, the sibling of `TestDocsCitedRepoPathsExist` and `TestCommentCitedDocsExist`. It started report-only; its rollout row was deleted after a green nightly on main, so it blocks on every run.

### Documentation

- Ten changelog fragments sent the reader to upgrade notes that `docs/UPGRADING.md` had folded in and deleted; each now names the `docs/UPGRADING.md` section that holds the note.
