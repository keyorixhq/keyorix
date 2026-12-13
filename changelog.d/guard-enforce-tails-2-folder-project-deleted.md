### Fixed
- **Creating a folder or environment while its project is being deleted now answers 404, not 500.** `POST /api/v1/folders` and the environment create returned an untyped error when the project was deleted between the insert and the live-project re-check; both now return the same typed not-found error as secret create.
