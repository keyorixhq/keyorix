### Documentation
- **OpenAPI: `AuthorizeUnavailable` lists the audit-write cause.** A 503 from these routes can also mean the operation's audit row could not be written (`error` `audit_unavailable`, nothing changed, retry after `Retry-After`). The threat models (HA-1, HA-6, SCIM-5) now state that SCIM last-admin deactivation is also serialized on the database grant rows, not only in process.
