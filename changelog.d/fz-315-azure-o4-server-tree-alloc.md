### Fixed

- test(fuzz): the hostile-backend harness's oversized-list mutation now stops building JSON trees past 500k nodes, so the in-process fake server's own allocation (a tree under the 32 MB body cap but ~100-200 bytes per node, replayed at 720 MB) is no longer charged to the connector by the O4 allocation oracle. Fixes the `FuzzAzureSourceHostileEndpoint` false positive (KFZ-2026-205 family). Harness only; no product code changed.
