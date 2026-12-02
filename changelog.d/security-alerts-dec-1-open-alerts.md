### Security
- **Web dev dependency `cross-spawn` bumped to 7.1.2.** Dependabot #48 (GHSA-ghv9-86vm-4v8m, command injection when spawning batch files on Windows). Pulled in by eslint only, so it never ships in the production bundle; pinned with a pnpm override in `web/pnpm-workspace.yaml`.
- **Duplicate keys removed from the audit event label table.** CodeQL `js/duplicate-property` and `js/overwritten-property` (#1495-#1499) in `web/src/utils/eventLabels.ts`. The labels the audit page shows do not change; `eventLabels.duplicates.test.ts` now fails on any repeated key.
