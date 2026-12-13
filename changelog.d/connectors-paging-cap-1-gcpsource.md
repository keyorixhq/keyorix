### Security
- **`keyorix-migrate` GCP Secret Manager import no longer follows a hostile page-token chain forever.** `List` stops after 500,000 listed secrets or when the server repeats a page token, with an error that names the source and the limit and never repeats the token. Guarded by `TestList_HostilePaginationIsBounded` (`migrate/internal/gcpsource`).
