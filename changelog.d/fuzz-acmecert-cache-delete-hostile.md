### Testing

- New fuzz target `FuzzACMECacheDeleteHostile` (internal/acmecert): the real autocert manager of source `acme` against the fake CA while an authorization fails, with a counting wrapper around the ACME cache and a fault program on its database reads. It asserts that `Cache.Delete` is only called for challenge tokens autocert itself stored, that certificate and account-key entries survive the failed order, and that `ErrCacheMiss` is returned only for a genuine miss (never for a failed read or an undecryptable entry).
