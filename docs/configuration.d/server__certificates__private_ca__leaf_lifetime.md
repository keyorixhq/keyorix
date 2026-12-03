### `server.certificates.private_ca.leaf_lifetime`

Duration, default `90d`. How long each server certificate issued by the private CA is valid.
Accepts Go durations (`720h`, `2m`) and the forms `90d` (days) and `5y` (365-day years); at most
100 years. Must be longer than zero, longer than `renew_before` and shorter than `ca_lifetime`,
or the server refuses to start. Short values such as `2m` exist for testing renewal.
Only valid with `source: private-ca`.
