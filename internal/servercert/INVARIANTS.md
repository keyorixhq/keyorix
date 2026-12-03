# internal/servercert invariants

Read this before changing anything in `internal/servercert`. This package decides
whether the server may present a TLS certificate it does not issue itself (ADR-126
`byo`, section 2.5) and reports the served certificate to posture and diagnose. Its core
property is that one rule judges a pair everywhere: a pair refused at start is refused on
reload and reported as refused by `admin validate --posture` and `admin diagnose`.

Format: `INV-SERVERCERT-NN <rule>. Guard: <test> | UNGUARDED (#issue)`.

New invariants go in `INVARIANTS.d/INV-SERVERCERT-<slug>.md`, one per file.
