- **INV-FUZZUTIL-hostform-corpus-red-on-planted-validators** `internal/fuzzutil/egressref`
  `CheckHTTPSOrLoopbackHTTP` and the seeds of the shared fuzz helper in `hostforms.go` state the verdict
  on each hostile URL spelling (userinfo, fragment, query, backslash, label suffix,
  decimal/hex/octal/short IPv4, trailing dot, mixed-case scheme, IPv4-mapped IPv6) from the
  URL text by RFC 3986 alone and never call the validator under test. The corpus is only
  evidence while it turns red on the validators one is tempted to write (accept-all,
  refuse-all, raw-text prefix, raw-text substring, text before the first slash). Why:
  DSNSSRF2 follow-up to docs/security/egress-inventory.md S06/S11/S25/S28, which had
  scheme-only guards with no URL-form test. Guard:
  `TestCheckHTTPSOrLoopbackHTTP_RedProof` (`internal/fuzzutil/egressref`).
