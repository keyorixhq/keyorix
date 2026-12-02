### Security

- Tests only: secret ownership transfer is now pinned over REST for both refusal branches (non-owner on a live-owned secret, no `roles.assign` on an orphaned one), with identical status, body and audit rows for an existing, missing or current-owner target (#3794). The current-password lockout on `POST /auth/change-password` and `PUT /auth/profile` is now tested on Postgres as well as SQLite, and shown not to touch other accounts.
