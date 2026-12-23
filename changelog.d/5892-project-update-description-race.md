### Fixed
- **`PUT /api/v1/projects/{id}` without a description no longer overwrites a description edited at the same moment.** The server read the stored description and wrote it back in a later transaction, so a concurrent edit was lost; an omitted description is now left out of the update itself. An explicit empty description still clears it.
