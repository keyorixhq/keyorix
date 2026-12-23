# Private CA: verifier matrix (ADR-126 section 3)

Result of the verifier matrix that ADR-126 section 3 requires before `private-ca` may
become the default of `admin init`. Rerunnable with
[`scripts/tls-matrix/run.sh`](../../scripts/tls-matrix/run.sh).

## Verdict (2026-12-22): MATRIX INCOMPLETE, no FAIL

84 rows ran (6 verifiers, 13 cases plus a closing control each: Go, OpenSSL 3.5, OpenSSL
4.1, curl, Java, Python `ssl`). All 60 rows that decide the verdict (real server and
layout A) passed. Of the 24 informational layout-B rows, 22 matched the expectation; the
two that did not are the finding below (Java accepts a DNS or IP name constraint that sits
only on the trust anchor). Chrome,
Firefox, Safari, Windows CryptoAPI, Python `requests` and macOS `security verify-cert`
did **not run** (reasons below), so the matrix does not yet allow the default to change.
The default of `admin init` is therefore unchanged in this change.

Run on a Mac (Darwin 25.6, arm64), native server (SQLite, loopback). The planned run on
the e2e VM did not happen: the VM did not answer on port 22 at the start of the session.

## What was exercised

- **Real server.** `admin init --certificates private-ca --name keyorix.matrix.test
  --name 192.0.2.10 --root-key discard`, `admin encryption init`, `admin migrate`, then
  the server. The CA file is `admin tls status --ca-pem`. The verifiers connect to the
  server's loopback port and check the chain against that CA file and the name given.
  Cases: `real-dns` (right DNS name), `real-ip` (right IP name), `real-other-name`
  (`other.example.com`), `real-unknown-ca` (an unrelated root as the only trust anchor).
- **Generated chains** (`scripts/tls-matrix/chains.go`), built from the product's own
  `internal/localca` templates and served on loopback, in two layouts:
  - **A, as shipped:** root (critical name constraints, `MaxPathLen 1`) to issuer (the
    same constraints, `MaxPathLen 0`) to leaf.
  - **B, root-only:** the same root; the issuer carries no name constraints.
  - Per layout: `control` (leaf for the configured names, must verify), `outside` (leaf
    for `other.example.com`, signed by the issuer, name checked as `other.example.com`:
    only the constraints can stop it), `outside-ip` (leaf for the IP `198.51.100.7`,
    signed by the issuer, name checked as that IP: only the `iPAddress` constraint can stop
    it), `extra` (leaf under an unconstrained intermediate that the issuer key signed).
    Layout A also has `A-unknown` (a chain from an unrelated CA with the same names,
    checked against layout A's root).
- A reject only counts when the verifier's output shows that certificate or name
  verification itself failed (for example Go `x509:`, OpenSSL `verify error`, curl exit 60,
  a Java `CertificateException`/`CertPathValidatorException`, Python
  `SSLCertVerificationError`). Any other failure (connection refused, timeout, address
  not available, a server that died, a wrong argument) is a harness error: the row is
  INVALID and the verdict is MATRIX FAIL.
- A row only counts as PASS for a verifier whose own positive controls (`real-dns`,
  `real-ip`, `A-control`, `B-control`) were accepted; otherwise a rejection is reported as
  INVALID, since it could be a harness error. The `A-control` case is run once more after
  the verifier's last case (`A-control-post`); if that fails, every row of that verifier is
  INVALID. (The first run of this matrix showed why: curl went through the sandbox proxy
  and "rejected" everything; the script now passes `--noproxy '*'`.)
- `TLS_MATRIX_SELFTEST=1` adds `selftest-closed-port`, a reject row aimed at a port nothing
  listens on. It must come out INVALID for every verifier and the verdict must be MATRIX
  FAIL; it proves a harness error cannot be counted as a rejection.

Limit of the generated cases: the real server's issuer key is sealed in its database, so
the `outside` and `extra` cases use a freshly generated CA with the same templates, not
the key of the server that is running. They prove what each verifier does with that
certificate shape, not that this server's key was misused.

## Results

Expected and actual agree in every cell below except the one in bold. `accept` means the
verifier trusted the chain for the name, `reject` that it refused.

| Verifier (version) | real-dns | real-ip | real-other-name | real-unknown-ca | A-control | A-outside | A-outside-ip | A-extra | A-unknown | B-control | B-outside | B-outside-ip | B-extra |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Go crypto/tls (go1.27.5) | accept | accept | reject | reject | accept | reject | reject | reject | reject | accept | reject | reject | reject |
| OpenSSL 3.5.10 `s_client` | accept | accept | reject | reject | accept | reject | reject | reject | reject | accept | reject | reject | reject |
| OpenSSL 4.1.1 `s_client` | accept | accept | reject | reject | accept | reject | reject | reject | reject | accept | reject | reject | reject |
| curl 8.7.1 (Apple build) | accept | accept | reject | reject | accept | reject | reject | reject | reject | accept | reject | reject | reject |
| Java 27.0.1.1 (JSSE, HTTPS endpoint identification) | accept | accept | reject | reject | accept | reject | reject | reject | reject | accept | **accept** | **accept** | reject |
| Python 3.15.3 `ssl` (OpenSSL 4.1.1) | accept | accept | reject | reject | accept | reject | reject | reject | reject | accept | reject | reject | reject |

Expected: accept on `real-dns`, `real-ip` and the two controls; reject everywhere else.
The only deviations are Java on `B-outside` and `B-outside-ip`.

The exact command, version and output of each row (the 84 that ran and the 6 NOT RUN
rows) is in `results.tsv` written by the script. The curl on this Mac reported OpenSSL-style errors ("permitted subtree
violation") although its banner lists SecureTransport: with `--cacert` its verification ran
in the LibreSSL path, so this row says nothing about Security.framework.

### Is the two-level design needed and sufficient?

- **Needed.** With the constraints on the root only (layout B), Java accepted a leaf for a
  DNS name (`B-outside`) and for an IP (`B-outside-ip`) outside them. JSSE does not apply
  name constraints that exist only in a trust anchor (RFC 5280 does not require it). Go,
  OpenSSL (3.5 and 4.1), curl (LibreSSL path) and Python `ssl` rejected both. With the
  constraints also on the issuer (layout A), every verifier that ran rejected both.
- **Sufficient for the verifiers that ran, for DNS and IP names.** In layout A no verifier
  accepted a leaf outside the constraints (DNS name `A-outside`, IP `A-outside-ip`), an
  extra unconstrained intermediate under the issuer (`MaxPathLen 0`), or a chain from an
  unknown CA. The extra-intermediate case is refused in both layouts by path length, not
  by name constraints. The browsers, Safari and Windows CryptoAPI did not run, so this
  says nothing about them.

## NOT RUN

| Verifier | Reason | What runs it |
|---|---|---|
| Chrome | browser run is not automated in the script; no Playwright browsers on the Mac, the e2e VM was unreachable | Playwright on the e2e VM, CA imported into a throwaway profile |
| Firefox | same | same |
| Safari | Safari's UI cannot be driven from a session | by hand on a Mac, or accept macOS `security verify-cert` as its trust-evaluation proxy (same Security.framework) |
| Windows CryptoAPI | no Windows host | by hand: `certutil -verify` / `certutil -urlfetch`, or a Windows VM |
| macOS `security verify-cert` | the session's permission policy refused the call; the script runs it only with `TLS_MATRIX_MACOS=1` | `TLS_MATRIX_MACOS=1 scripts/tls-matrix/run.sh` on a Mac (read-only: the CA is a command argument, no keychain or trust store is changed) |
| Python `requests` | the package is not installed on the machine that ran this | `pip install requests`, rerun (the row is in the script, untested until then) |

## Rerun

```
scripts/tls-matrix/run.sh [output-dir]       # needs bash, Go, openssl; java, python3, curl optional
```

Exit 0 = MATRIX PASS, 1 = MATRIX FAIL (a layout-A or real-server row failed), 3 = MATRIX
INCOMPLETE (everything that ran passed, something did not run). Layout-B rows never decide
the verdict: they document which verifiers rely on the issuer's constraints. A verifier that
cannot run is a `NOT RUN` row with the reason, never a PASS. The browsers and Windows stay
`NOT RUN` in the script until someone adds an automated run for them; update this page with
their results when they exist.
