### Security
- **MFA reset approver count matches the approval.** A request is refused when the only other global administrator is restricted (pending first login or password reset required), because the approval refuses a restricted approver; such a request used to be created and could never be approved. A restricted administrator can no longer request an MFA reset either.
- **Reading a notification channel's retry policy requires `alerts.write`.** `GET /api/v1/notification-channels/{id}/retry-policy` was readable with `system.read`, which every account holds; it now needs the same permission as every other notification-channel route.

### Fixed
- **gRPC: a storage fault while loading the caller's identity answers `Unavailable`.** The auth interceptor answered `Internal` ("failed to resolve user identity"); a storage fault now answers `Unavailable` with "authorization temporarily unavailable, please retry", so clients retry. The request is refused either way (#6003).
