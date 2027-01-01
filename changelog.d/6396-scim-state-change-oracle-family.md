### Testing
- **The SCIM Users write surface (POST/PUT/PATCH/DELETE `/scim/v2/Users[/{id}]`) is now a counted oracle family in `docs/fuzzing/handler-oracle-coverage.md`.** The new `scim-state-change` family moves four REST ops out of the "no oracle family" count (44 to 40), and a test binds the doc section to the routes of the fuzz harness so the claim fails if the harness loses a route.
