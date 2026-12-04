### Added
- **`keyorix version` prints the commit.** A second line, `commit: <short sha>` (with `-dirty` for a modified tree, `none` when the binary carries no VCS information), lets a tester state exactly which binary they run, as `keyorix-server --version` does. The first line is unchanged.

### Testing
- **Pinned: access-review and sod print response emails verbatim.** A server-sent quoted local part (`"a b"@x.io`) is shown as sent; the CLI's response DTOs use plain strings, and the remaining `openapi_types.Email` fields in the generated client are request bodies only (#4797).
