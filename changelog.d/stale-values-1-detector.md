### Testing
- **A script finds the "stale old value" defect.** `scripts/ci/stale-values.py --base origin/main` lists lines in files a PR did not touch that still state a number the PR changed (for example a ceiling bumped in a script and left behind in a README). Report-only, local use; the unit tests build throwaway git repos for the flagged, the fully updated and the coincidental case.
