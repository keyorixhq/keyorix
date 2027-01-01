# security.txt: source, hosting, renewal

[`security.txt`](security.txt) in this directory is the source of truth for the
RFC 9116 file Keyorix publishes. The policy it points at is
[`SECURITY.md`](../../SECURITY.md).

## Where it must be served

RFC 9116 binds the file to the host it is served from:
`https://keyorix.com/.well-known/security.txt`. That host is the marketing site,
which is not part of this repository, so **publishing is a hosting change that
this repository cannot make**. Copy the file unchanged to that path (and
`/security.txt`), over HTTPS, `Content-Type: text/plain; charset=utf-8`.

### Decision and product behaviour

Decided by Andrei on 2026-11-28 (ask `pilot-securitytxt-serve-from-product`, option a): the
file stays **off the product server** and is published on keyorix.com only. The product
answers a clean **404** for both paths, so a scanner pointed at a customer's instance gets a
"no security.txt here" answer rather than the dashboard's `index.html` (the single-page-app
fallback, which was a `200 text/html` and is not a valid security.txt).

The 404 is in place in each way the product serves its web build, for these two exact paths only:

- Native server and single-binary build: `registerWebUI` in `server/http/router.go` checks
  `isSecurityTxtPath` before the SPA fallback (any method, JSON 404 body, never `text/html`).
  Tests: `server/http/webui_security_txt_test.go`.
- Docker image: `location = /.well-known/security.txt` and `location = /security.txt` in
  `web/nginx.conf` (`return 404`). An exact-match location outranks the `location ~ /\.`
  dot-path deny, so these two paths move from 403 to 404 and every other dot path stays 403.
- Helm chart: the same two locations in `deploy/helm/keyorix/templates/web-config.yaml`.
  Tests for both nginx configs: `deploy/security_txt_nginx_test.go`.

Publishing is therefore the website task below (the `keyorixhq/keyorix-landing` repository).
As of 2026-12-01 the file is not deployed from this repository, and whether the live site
carries a copy is outside what this repository can show.

To publish it on the website:

1. Copy `docs/security/security.txt` byte for byte to `/.well-known/security.txt`
   in the site's static root, and to `/security.txt` as RFC 9116 allows.
2. Serve both over HTTPS as `text/plain; charset=utf-8`, with no redirect to
   another host (the `Canonical` line must match the URL it is fetched from).
3. Check it from outside, from a checkout of this repository:
   `scripts/check-security-txt-live.sh` (the URL defaults to the one in this
   document; pass another as the only argument, for example the `/security.txt`
   path). It fails with one line per failed check: HTTP 200, no redirect,
   `Content-Type: text/plain; charset=utf-8`, body byte-identical to
   `security.txt` here, and `Expires` more than 30 days ahead (`MIN_DAYS`). Its
   offline test is `scripts/check-security-txt-live-test.sh`.
4. Put the renewal date (see Renewal) in whoever's calendar owns the site, since
   the repository test cannot see the deployed copy.

### Why it is not in the product web build

`web/` is the dashboard that customers run on their own hosts. Serving the file
there was considered and rejected:

- A customer's instance is not Keyorix's host. A `Canonical` line naming
  `keyorix.com` would be served from a different origin, which RFC 9116 treats
  as not authoritative, and a researcher would be pointed at us about a
  deployment we do not operate.
- The file carries an `Expires` date. A file baked into a versioned image goes
  stale in every image already deployed, and an expired file must be ignored by
  clients.
- Serving it from the product would need a per-deployment `Canonical` and an `Expires` the
  operator renews; neither exists, and the decision above is not to build them.

## Renewal

`Expires` is set just under one year out (RFC 9116: less than a year). Renew it
at least 30 days before it lapses: bump `Expires` (never more than one year
ahead), republish the file, and note the new date in the commit message.
`deploy/security_txt_test.go` fails when the date is in the past or more than 366
days ahead and logs a warning from 60 days out. `scripts/check-security-txt-expiry.sh`
fails when `Expires` has passed or is less than 30 days away (`MIN_DAYS`). It is
meant for a scheduled job, not every PR: a calendar-dependent check on every PR
would turn the whole merge queue red on one day
(`docs/guard-rollout-contract.md`). It reads the repository file only; the same rule
applied to the deployed copy is the `Expires` check of `scripts/check-security-txt-live.sh`.

## Not included, on purpose

- `Encryption`: no PGP key or other report-encryption key is published. GitHub
  private vulnerability reporting is the encrypted-in-transit alternative. Add the
  field only when a key exists and is monitored.
- `Acknowledgments`: no researcher has been credited yet (see SECURITY.md,
  Hall of Fame). Add the field when the first advisory credits one.
- `Hiring`: not applicable.
