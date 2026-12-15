### Documentation
- **The share routes' OpenAPI entries and the sharing user guide now match the handlers.** `GET /api/v1/shares` has a 200 body schema (shared with `/shares/owned`) and states what its filters do with a bad value and why it answers 403; `GET /api/v1/secrets/{id}/shares`, `POST /api/v1/secrets/{id}/share`, `PUT` and `DELETE /api/v1/shares/{id}` say who may call them and which refusals they return (including `clear_expiry` winning over `expires_at`, and re-sharing updating the existing grant instead of answering 409). `docs/SECRET_SHARING_USER_GUIDE.md` shows the real response bodies and corrects the "Share Already Exists" troubleshooting entry. No behaviour change.

### Testing
- **`listShares` is now an enforced contract operation.** `TestContractSharesTruth_ListShares` validates the live `GET /api/v1/shares` response against the spec and the operation leaves the registry's pending list.
