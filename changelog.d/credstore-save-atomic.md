### Fixed
- `keyorix login` and other credential saves now write `credentials.yaml` atomically (temp file, sync, rename), so an interrupted save no longer leaves an empty or torn file that logs the operator out (#5632).
