### Fixed
- **A personal access token name that holds a control character, a bidirectional formatting character or invalid UTF-8 is now refused.** `POST /api/v1/auth/tokens` and `keyorix pat create` answer 400 with the same generic message as the other names and create no token; ordinary names, including ones with spaces or non-Latin letters, are unaffected.

### Changed
- **The API description now declares the 422 response of `POST /api/v1/rotation-policies` and `PUT /api/v1/rotation-policies/{id}`, and describes `PUT /api/v1/secret-templates/{id}`.** The server behaviour is unchanged; the generated CLI client is regenerated from the description.
