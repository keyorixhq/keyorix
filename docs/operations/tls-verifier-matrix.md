# Private CA: verifier matrix (ADR-126 section 3)

Result of the verifier matrix that ADR-126 section 3 requires before `private-ca` may
become the default of `admin init`. Rerunnable with
[`scripts/tls-matrix/run.sh`](../../scripts/tls-matrix/run.sh).

## Verdict (2026-12-23): MATRIX INCOMPLETE, no FAIL

Two runs, both without a single FAIL on a row that decides the verdict (real server and
layout A):

- **Mac, 2026-12-22** (Darwin 25.6, arm64): 84 rows, 6 verifiers (Go, OpenSSL 3.5, OpenSSL
  4.1, curl, Java, Python `ssl`). 60 deciding rows passed. Of the 24 informational layout-B
  rows, 22 matched; the two that did not are the Java finding below.
- **e2e VM, 2026-12-23** (Debian 13, Linux 6.12, x86_64): 100 rows PASS, 0 FAIL/INVALID,
  4 NOT RUN. Verifiers: Go go1.27.2, OpenSSL 3.5.10, curl 8.14.1, Python `ssl` 3.13.5,
  **Python `requests` 2.34.2**, **Chromium 159.0.8154.6**, **Firefox 159.0** (the last
  three are new). The same run with `TLS_MATRIX_SELFTEST=1` gave 100 PASS and exactly seven
  INVALID rows, the `selftest-closed-port` row of each verifier, and MATRIX FAIL: a
  connection failure is never counted as a rejection, in the browsers either. Java and
  OpenSSL 4.1 are not installed on the VM; their rows are the Mac run's.

Still **not run**: Safari, Windows CryptoAPI and macOS `security verify-cert` (reasons and
manual steps below), so the matrix does not yet allow the default to change. This describes
the matrix at the time it was written: the default of `admin init` has since changed to
private-ca for localhost (ADR-126 amendment of 2027-01-02; upgrade note
[upgrading.d/admin-init-default-private-ca.md](../upgrading.d/admin-init-default-private-ca.md)),
and the "Recommendation: do not flip yet" section below is superseded by it.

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
| Python `requests` 2.34.2 (3.13.5, OpenSSL 3.5.10), VM | accept | accept | reject | reject | accept | reject | reject | reject | reject | accept | reject | reject | reject |
| **Chromium 159.0.8154.6** (Playwright 1.65.1, NSS, headless), VM | accept | accept | reject | reject | accept | reject | reject | reject | reject | accept | reject | reject | reject |
| **Firefox 159.0** (Playwright 1.65.1, NSS, headless), VM | accept | accept | reject | reject | accept | reject | reject | reject | reject | accept | reject | reject | reject |

Expected: accept on `real-dns`, `real-ip` and the two controls; reject everywhere else.
The only deviations are Java on `B-outside` and `B-outside-ip`.

### Chromium and Firefox: how the rows were made, and what a "reject" means

[`scripts/tls-matrix/browser/verify-browser.mjs`](../../scripts/tls-matrix/browser/verify-browser.mjs)
opens `https://<name>:<port>/` in a fresh browser per case. The CA goes into an NSS
database inside that case's throwaway profile (`HOME` is the profile for Chromium;
`cert9.db` in the profile for Firefox); the profile is deleted afterwards. No system trust
store, no `ignoreHTTPSErrors`, no ignore-certificate flag. A row is `accept` only when the
page loaded with HTTP 200 and the expected body.

Names resolve without touching `/etc/hosts`: Chromium uses `--host-resolver-rules=MAP
<name> 127.0.0.1` (it works for the IP-literal case too); Firefox uses a CONNECT proxy
inside the harness that dials loopback for exactly that host and port.

A browser row is `reject` only when the browser reported a certificate error; a timeout, a
refused connection or a reset is a harness error (INVALID). Beyond that:

- **Chromium** reports a name-constraint or path-length refusal as the generic
  `ERR_CERT_INVALID`, so the harness reads the verifier's own reason from Chromium's net
  log and requires it: `Not permitted by name constraints` for `outside` and `outside-ip`
  (layouts A and B), `max_path_length reached` for `extra`. `other-name` must be
  `ERR_CERT_COMMON_NAME_INVALID`, unknown or un-imported CA `ERR_CERT_AUTHORITY_INVALID`.
- **Firefox** (through Playwright) names only two NSS errors: `SSL_ERROR_BAD_CERT_DOMAIN`
  (required for `other-name`) and `SEC_ERROR_UNKNOWN_ISSUER` (required for the no-import
  control). The name-constraint, path-length and different-CA-same-DN refusals all arrive as
  `SEC_ERROR_UNKNOWN`. For those rows the check is "an NSS certificate error", and what ties
  the refusal to the case is the control: `A-control` and `B-control` use the same issuer,
  the same trust and the same server, differ from `outside`/`extra` only in the leaf's names
  or the extra intermediate, and load. This is weaker than Chromium's check, and is the one
  place where a Firefox reject is not tied to the specific constraint by its own text.
- **Control that the harness can fail:** `A-control-noimport` (the right chain, CA not
  imported) is refused with `ERR_CERT_AUTHORITY_INVALID` / `SEC_ERROR_UNKNOWN_ISSUER`, and
  the same chain loads when the CA is imported (`A-control`, and `A-control-post` after the
  last case). Both are in both browsers' rows above.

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
| Safari | no Mac session that can drive Safari | manual steps below (Mac, ten minutes) |
| Windows CryptoAPI (Edge and Chrome on Windows use it) | no Windows host | manual steps below (one Windows machine, ten minutes) |
| macOS `security verify-cert` | the VM is not a Mac; on the Mac the session's permission policy refused the call; the script runs it only with `TLS_MATRIX_MACOS=1` | `TLS_MATRIX_MACOS=1 scripts/tls-matrix/run.sh` on a Mac (read-only: the CA is a command argument, no keychain or trust store is changed) |

Chromium and Firefox here are Linux builds that use NSS for the imported CA. Chrome on
Windows and macOS verifies with CryptoAPI / Security.framework, so those two are only
covered by the Windows and Safari steps, not by the Chromium row.

### Manual steps: Windows (CryptoAPI), about ten minutes

Edge, Chrome and `Invoke-WebRequest` on Windows verify through CryptoAPI. One Windows
machine, an administrator PowerShell, the repo checked out on any machine that has Go.

1. On the Go machine: `GOOS=windows GOARCH=amd64 go build -o tlsmatrix.exe scripts/tls-matrix/chains.go`;
   copy `tlsmatrix.exe` to `C:\tlsm` on the Windows machine.
2. On Windows, in `C:\tlsm`: `.\tlsmatrix.exe gen ch keyorix.matrix.test 192.0.2.10`, then
   `Start-Process .\tlsmatrix.exe 'serve ch 18930'` (loopback; case N of
   `ch\manifest.tsv` is on port 18930+N: A-control 18930, A-outside 18931, A-extra 18933,
   A-unknown 18934).
3. Add `127.0.0.1 keyorix.matrix.test other.example.com` to
   `C:\Windows\System32\drivers\etc\hosts`, and trust the CA for this user only:
   `certutil -user -addstore Root ch\A-control\root.pem`.
4. For each row run `Invoke-WebRequest -UseBasicParsing https://<name>:<port>/`:
   `keyorix.matrix.test:18930` must load; `other.example.com:18931`,
   `keyorix.matrix.test:18933` and `keyorix.matrix.test:18934` must throw "Could not
   establish trust relationship" (PowerShell does not name the CryptoAPI status; for the
   status open the same URL in Edge and read the error code on the page). Control: after
   step 5 the 18930 URL must throw too.
5. Clean up: `certutil -user -delstore Root "Keyorix Private CA Root"`, delete the hosts
   line, stop `tlsmatrix.exe`, delete `C:\tlsm`.

The IP-name constraint case (`198.51.100.7`) is not reachable this way (the helper listens
on loopback); the DNS-name and extra-intermediate cases are. Record the Windows build, the
Edge version and what each URL did, and add them to the table above.

### Manual steps: Safari (Mac), about ten minutes

Same helper, built on the Mac (`go build -o tlsmatrix scripts/tls-matrix/chains.go`). It
verifies through Security.framework, which Safari uses.

1. `./tlsmatrix gen ch keyorix.matrix.test 192.0.2.10`, then `./tlsmatrix serve ch 18930 &`.
2. `sudo sh -c 'echo "127.0.0.1 keyorix.matrix.test other.example.com" >> /etc/hosts'`, and
   trust the CA in the login keychain:
   `security add-trusted-cert -r trustRoot -p ssl -k ~/Library/Keychains/login.keychain-db ch/A-control/root.pem`
   (the system asks for approval).
3. In Safari open `https://keyorix.matrix.test:18930/` (must load a page),
   `https://other.example.com:18931/`, `https://keyorix.matrix.test:18933/` and
   `https://keyorix.matrix.test:18934/` (each must show "This Connection Is Not Private";
   "Show Details" gives the reason). Control: after step 4 the 18930 page must show the
   warning too.
4. Clean up: `security remove-trusted-cert ch/A-control/root.pem`, delete the hosts line,
   `kill %1`, delete `ch`.

The `security verify-cert` rows of the script (`TLS_MATRIX_MACOS=1`) cover the same engine
without a browser. Record the macOS and Safari versions and what each page showed.

## Rerun

```
scripts/tls-matrix/run.sh [output-dir]       # needs bash, Go, openssl; java, python3, curl optional
scripts/tls-matrix/browser/setup.sh          # once: rootless Chromium + Firefox + NSS certutil toolchain
TLS_MATRIX_TOOLS=<dir> PATH=<venv with requests>:$PATH scripts/tls-matrix/run.sh
```

`setup.sh` needs node/npm and `apt-get download` (no root); it pins playwright-core 1.65.1
(`browser/package-lock.json`) and prints the exact browser versions. Without
`TLS_MATRIX_TOOLS` the browser rows are `NOT RUN`; `requests` is `NOT RUN` when the
`python3` on `PATH` lacks it (a `python3 -m venv` without ensurepip works with the `pip`
wheel from `apt-get download python3-pip-whl`). A browser run takes about 20 minutes on a
loaded VM; the server lifetime in the script is 60 minutes.

Exit 0 = MATRIX PASS, 1 = MATRIX FAIL (a layout-A or real-server row failed), 3 = MATRIX
INCOMPLETE (everything that ran passed, something did not run). Layout-B rows never decide
the verdict: they document which verifiers rely on the issuer's constraints. A verifier that
cannot run is a `NOT RUN` row with the reason, never a PASS. Safari and Windows stay
`NOT RUN` until someone runs the manual steps above; update this page with their results.

## Between here and the flip

What `admin init` would change: with neither `--certificates` nor a terminal it writes the
legacy self-signed certificate (`server/admin/init_certificates.go`, "private-ca is opt-in
until the verifier matrix passes"). The flip makes `private-ca` the answer in that case.

**Recommendation: do not flip yet; flip when the two manual rows pass.** The 100 automated
rows do not argue against it: every verifier that ran, including Chromium and Firefox,
refuses a leaf outside the name constraints, an extra intermediate and an unknown CA, and
accepts the right chain. What is missing is the CryptoAPI and Security.framework browsers,
which are the clients an operator on Windows or a Mac actually uses. Remaining, in order:

1. Run the Windows and Safari steps above (about 20 minutes of one person's time) and
   paste the results here. Any FAIL on a layout-A row stops the flip.
2. The flip PR itself, with the file list below.
3. Java accepts a name constraint that sits only on the trust anchor (layout B); layout A
   (as shipped) is not affected, so this is not a blocker, but the issuer must keep its
   constraints.

### Files the flip must change

Found with `git grep -l 'admin init'` (212 files, 580 lines), then by what each line does.
Most hits are prose or comments; the executable ones are:

**Must change (run bare `admin init` and then rely on the self-signed `certs/server.crt`
or the legacy names):**

- `server/admin/init_certificates.go` (default branch, comment at the top, the `0) Keep the
  self-signed certificate (the default in this release)` prompt line) and `server/admin/init.go`
  (the help text, "the default in this release").
- `scripts/drills/lib.sh` (line 176, bare init for every drill instance),
  `scripts/metrics/complexity.sh` (line 262, `run_admin init`), `scripts/ci/footprint_rss.py`
  (line 63, `init`): pass `--dev` or
  `--certificates private-ca --name localhost --root-key discard`, whichever their client
  expects.
- Docs that describe the default: `docs/edge-deployment.md`, `examples/README.md`,
  `examples/system_init/main.go`, the quick-start and install pages (62 doc files have a
  mention without a flag; a pass of `git grep -n 'admin init'` over `docs/` decides each).

**Already passes flags, no change:** `scripts/smoke.sh` and `scripts/pentest/standup.sh`
(`--certificates private-ca`), `scripts/demo/native-up.sh`, `scripts/demo/scenario-install-60s.sh`,
`scripts/e2e/harness/harness.go`, `scripts/e2e/web-real-smoke.sh`, `scripts/start-server.sh`,
`scripts/docker-webui-embedded-check.sh`, `deploy/demo-lan/install.sh` (all `--dev` or
`private-ca`), `server/entrypoint.sh` (`--certificates` when `KEYORIX_CERT_SOURCE` is set,
`--secure-files` otherwise, which only fills in files of an existing config).

**Must NOT change:** `scripts/release-qa/scenario_restore_compat.sh`,
`backup_inplace_upgrade_check.sh` and `scenario_version_skip_postgres.sh` run the OLD
release's binary (`$OLD_SERVER_BIN admin init`): that binary has no `--certificates`.

**Tests:** 34 Go test files read `certs/server.crt` (for example
`server/admin_init_secure_baseline_test.go`, `server/admin_init_certificates_test.go`,
`server/admin/init_certificates_test.go`, `deploy/demo-lan/demo_lan_test.go`,
`scripts/e2e/journeys/journey24_release_binary_golden_path_test.go`,
`internal/docsdrift/install_with_ai_test.go`); the ones that call init without a flag need
`--dev` or an explicit mode, and `scripts/e2e/lib/release-qa-args_test.sh` pins the literal
`admin init --dev --config` argument of `scenario1.sh`. The list is by file; which tests
break is not measured: that needs the flip applied in a scratch clone and `go test ./server/... ./deploy/... ./internal/docsdrift/...` run, which is the flip PR's own work.
