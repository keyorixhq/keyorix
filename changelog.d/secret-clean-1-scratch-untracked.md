### Testing

- **Session scratch files are no longer tracked.** The 37 files that had been committed under `.scratch/` (fuzz run logs, session reports, a helper script) are removed from the tree. `.scratch/` was already in `.gitignore`. Repository content only: no product code changed.
