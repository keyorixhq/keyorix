### Security
- **`keyorix-migrate` AWS Secrets Manager import no longer follows a hostile pagination chain forever.** `List` stops after 5000 `ListSecrets` pages or when the server repeats a `NextToken`, with an error that names the source and the limit and never repeats the token. Guarded by `TestList_HostilePaginationIsBounded` (`migrate/internal/awssource`).
