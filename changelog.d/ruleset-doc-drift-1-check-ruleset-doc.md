### Documentation
- **`docs/security/SDLC.md` points at a script that compares its ruleset figures with the live ruleset.** The new section says what the script covers, what it does not cover, and that no workflow runs it yet.

### Testing
- **`scripts/docs/check-ruleset-doc.sh` fails when `docs/security/SDLC.md` disagrees with the main-branch ruleset.** It reads the ruleset (`gh api`, or a recorded JSON with `--fixture`) and compares the number and names of the required status-check contexts and the merge-queue method with the document. Exit 1 on drift, exit 2 when the document or ruleset cannot be read. Pinned by `scripts/docs/check_ruleset_doc_test.go`, which runs it offline against a recorded ruleset: a document that says 18 contexts and SQUASH against a ruleset with 27 and MERGE fails; a renamed context with an unchanged count fails; a document the script cannot parse is an error, not a pass.
