### Testing
- Table-driven tests and fuzz seeds for URL/host spelling forms (userinfo, fragment, backslash, numeric IPv4 spellings, trailing dot, mixed-case scheme, resolver answers in every IPv6 encoding) at the notary, MCP, k8s-sync, JWKS, Azure KMS, Connect and SIEM outbound guards; `docs/fuzzing/dsn-ssrf.md` maps each outbound site to its guard and tests. Test code only.
