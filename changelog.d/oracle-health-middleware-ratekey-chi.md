### Testing

- **Oracle-health entries for the rate-limit key and PAT write refusal.** Added oracle-health planted-defect entries for the per-source rate-limit key (CanonicalIP) and the restricted-PAT ungated-write refusal (DELETE, API prefix). Single-node auth-cache stale-hit plants were evaluated and dropped: revoke and suspend flush the cache on the same node, so only the two-replica track can observe them.
