### Fixed
- **`DELETE /api/v1/secrets/{id}/dependencies/{depId}` is documented as 200.** `openapi.yaml` declared 204 while the server has always answered 200 with an envelope `{data: {removed: true}}`. The spec now matches the shipped behaviour; the server response is unchanged. Pinned by `TestContractRemoveSecretDependency_SuccessStatusMatchesSpec` (`server/http/handlers`).
