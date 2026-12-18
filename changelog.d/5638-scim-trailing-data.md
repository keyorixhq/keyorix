### Fixed
- **A SCIM Users or Groups write whose body has bytes after the JSON value is now refused.** `POST`, `PUT` and `PATCH` on `/scim/v2/Users` and `/scim/v2/Groups` ignored everything after the first JSON value, so `{"Operations":[...]}x` still deactivated the account; they now answer 400 `invalidSyntax` and apply nothing. Bodies that were valid before are unaffected.
