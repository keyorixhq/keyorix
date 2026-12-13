### Security
- **`keyorix-migrate` Azure Key Vault import no longer follows a hostile next-page chain forever.** `List` stops after 5000 pages or when the server repeats a next-page link, with an error that names the source and the limit and never repeats the link. Guarded by `TestList_HostilePaginationIsBounded` (`migrate/internal/azuresource`).
