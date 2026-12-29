### Fixed
- **Share create and update answer with a sentence, not the translation key (#6125).** `POST /api/v1/secrets/{id}/share` returned `"message":"SuccessSecretShared"` and `PUT /api/v1/shares/{id}` returned `"message":"SuccessShareUpdated"` because neither key existed in `internal/i18n/locales/en.json`. Both now return the sentences `docs/SECRET_SHARING_API.md` documents ("Secret shared successfully", "Share permission updated successfully"). The same missing-key defect is closed for `ErrorGroupNotFound`, `ErrorInternal`, `ErrorNotAuthorized` and `ErrorDatabaseOperation`, which prefixed error text in core and storage with the raw key. All six keys are in en, de, es, fr and ru.

### Testing
- **Missing-key guard.** `TestEveryI18nKeyLiteralExistsInEnglish` (`internal/i18n`) parses the non-test Go sources under `server/` and `internal/` and fails with `file:line` and the key when an `i18n.T("<literal>")` / `i18n.MustT` call names a key absent from `en.json`.
