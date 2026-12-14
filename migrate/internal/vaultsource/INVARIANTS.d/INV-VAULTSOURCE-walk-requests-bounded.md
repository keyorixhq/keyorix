- **INV-VAULTSOURCE-walk-requests-bounded** One `vaultsource.Client.Walk` issues at most
  `maxWalkRequests` (200,000) requests in total, folder LISTs and leaf READs together; past it
  `Walk` returns an error that names the limit and carries no server-supplied path. Why:
  [[INV-VAULTSOURCE-walk-lists-bounded]] bounds folders but not leaves, so one LIST that names a
  very large number of keys, or many leaves under each permitted folder, makes `Walk` issue a READ
  per key without limit. The shared counter is incremented before each LIST and each READ. Guard:
  `TestWalk_TotalRequestsCapped` (vault_requests_test.go) answers one LIST with more leaf keys than
  the ceiling and asserts `Walk` stops with the request-limit error after at most `maxWalkRequests`
  reads.
