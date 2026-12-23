### Changed

- Auth-cache differential fuzzer: the seed corpus now includes a machine-identity suspend/reactivate sequence, a machine-generation roll, a fleet-wide machine flush and a per-user eviction, so replaying the seeds exercises the cache-invalidation and clearing paths instead of only executing them. The fuzzer wires the fleet-level evictors the server wires. Two planted-defect oracle-health entries cover the invalidator/clearer and the machine-generation check. Test tooling only; no product change.
