# SDKs

Four client SDKs — Go, Python, Node.js, and Java — let an application fetch
secrets directly at startup instead of hardcoding them. All four live together
in [keyorixhq/keyorix-sdks](https://github.com/keyorixhq/keyorix-sdks)
(Apache-2.0, independent of this server's own AGPL-3.0 license — see that
repo's ADR-072 for why). `github.com/keyorixhq/keyorix-go` is **archived**:
it predates this consolidation and is superseded entirely by the `go/`
directory in `keyorix-sdks` — don't `go get` it for new code.

Two SDKs install from a registry: the Go module (tag `go/v0.3.0`; `go get`
resolves it) and the Python package `keyorix` on PyPI (0.4.0, built from the
tag `python/v0.4.0`). The SDK manifests on `keyorix-sdks` main declare `0.4.0`;
see that repo's `COMPATIBILITY.md` for the exact server commit each version was
last verified against, and each SDK's own `CHANGELOG.md` for what changed.

## Installing

**The npm and Maven Central packages are not published yet.**
`npm install @keyorixhq/sdk` and the `com.keyorix:keyorix-sdk` Maven
dependency do not resolve from a registry today. Don't install those names
from a registry: until they are published, anyone could claim them. Node.js
and Java install from the `keyorix-sdks` repository instead. Each command
below was run in a clean directory and the snippet on the console's SDKs & CLI
page then read a secret with it.

**Go:**

```bash
go get github.com/keyorixhq/keyorix-sdks/go
```

**Python:**

```bash
pip install keyorix
```

**Node.js:**

```bash
git clone https://github.com/keyorixhq/keyorix-sdks.git
npm pack ./keyorix-sdks/node
npm install ./keyorixhq-sdk-*.tgz
```

npm cannot install a subdirectory of a git repository directly, hence the
`npm pack` step; the tarball is named after the version on `keyorix-sdks` main.

**Java** (installs the SDK into your local Maven repository, then add the
dependency to your `pom.xml`; its version is the one `keyorix-sdks/java/pom.xml`
declares, `0.4.0` on main today):

```bash
git clone https://github.com/keyorixhq/keyorix-sdks.git
mvn -f keyorix-sdks/java install -DskipTests
```

```xml
<dependency>
    <groupId>com.keyorix</groupId>
    <artifactId>keyorix-sdk</artifactId>
    <version>0.4.0</version>
</dependency>
```

## Authentication

All three token types the server issues present identically over the wire
(`Authorization: Bearer <token>`, dispatched by prefix) — every SDK's client
constructor accepts any of them with no code difference:

- **Machine identity token** (recommended for an app running unattended).
  Create the identity, grant it a role and issue the token in the web
  console (your project → Members → Machine identities) or with
  `keyorix machine create`, `keyorix machine grant-role` and
  `keyorix machine token issue <name|id> --name <label>`. The
  `project_viewer` role granted for one environment is enough to read that
  environment's secret values; without a role the server answers 403. Load
  the token from your app's own secret store or environment — never
  hardcode it.
- **Personal access token (PAT)** — `keyorix pat create`. Scoped to the
  creating user's own permissions.
- **Session token** — obtained via each SDK's `login`/`Login` function
  (username + password). Intended for interactive use (a developer at a
  terminal, the CLI's own login flow), not for an application's
  long-running credential.

```go
// Go
client, err := keyorix.New("https://your-server:8443", os.Getenv("KEYORIX_TOKEN"))
```
```python
# Python
client = keyorix.Client("https://your-server:8443", os.environ["KEYORIX_TOKEN"])
```
```javascript
// Node.js
const client = new keyorix.Client("https://your-server:8443", process.env.KEYORIX_TOKEN);
```
```java
// Java
KeyorixClient client = Keyorix.newClient("https://your-server:8443", System.getenv("KEYORIX_TOKEN"));
```

Use an `https://` server URL. All four SDKs refuse plain `http://` except
for `localhost` and loopback addresses, which is for a local test only.

MFA is not currently handled by any of the four SDKs: if the authenticating
account has TOTP/passkey enrolled, `login`/`Login` will fail rather than
prompt for a second factor. Use a machine identity token or a PAT for
automated/unattended access instead (neither triggers an MFA check).

## Fetching a secret

Scoped to a project + environment — an environment name is only unique
within one project, not globally, so every SDK requires both. When you know
the project and environment names, read the value in one request (the token
needs only read access to that environment, not the right to list projects):

```go
dbPassword, err := client.GetSecretIn(ctx, "my-project", "production", "db-password")
```
```python
db_password = client.get_secret_in("my-project", "production", "db-password")
```
```javascript
const dbPassword = await client.getSecretIn("my-project", "production", "db-password");
```
```java
String dbPassword = client.getSecretIn("my-project", "production", "db-password");
```

The scoped methods also accept numeric IDs:

```go
dbPassword, err := client.GetSecretScoped(ctx, "db-password",
    keyorix.ProjectByName("my-project"), keyorix.EnvironmentByName("production"))
```
```python
db_password = client.get_secret_scoped("db-password", "my-project", "production")
```
```javascript
const dbPassword = await client.getSecretScoped("db-password", "my-project", "production");
```
```java
String dbPassword = client.getSecretScoped("db-password", "my-project", "production");
```

`project`/`environment` each accept either a name (resolved to an ID via the
server and cached on the client for its lifetime) or a numeric ID (no
resolution round trip). A name match that's ambiguous or missing raises a
typed error/exception (`SecretNotFoundError`/`AmbiguousSecretError` and
per-language equivalents) rather than guessing.

The older environment-only `GetSecret`/`getSecret` methods (no project
argument) were removed in each SDK's `v0.3.0` — an environment name alone
could silently resolve to a different project's same-named secret. If you
find sample code using them, it predates this change; use the scoped method
shown above instead.

## Error handling

Every request path returns/throws a typed error for the three statuses an
application most commonly needs to branch on, instead of one generic error
for everything:

| HTTP status | Go | Node | Python | Java |
|---|---|---|---|---|
| 401 | `*AuthError` | `AuthError` | `AuthError` | `AuthException` |
| 403 | `*ForbiddenError` | `ForbiddenError` | `ForbiddenError` | `ForbiddenException` |
| 404 | `*NotFoundError` | `NotFoundError` | `NotFoundError` | `NotFoundException` |
| anything else | `*APIError` | `KeyorixError` | `KeyorixError` | `KeyorixException` |

Every error/exception's default message omits the raw server response body
(it's server-controlled content some sample code passes straight to a log
call); the raw body remains available to callers who explicitly opt in
(`.Body`/`.responseBody`/`.response_body`/`.getResponseBody()`).

## TLS with a private CA

For a server whose certificate isn't signed by a CA in your OS/JVM's default
trust store:

- **Go**: pass a custom `*http.Client` via `keyorix.WithHTTPClient(...)`,
  built with your own `tls.Config`/`x509.CertPool`.
- **Node.js**: `new keyorix.Client(url, token, { ca: caCertPem })`.
- **Python**: `keyorix.Client(url, token, ca_file="/path/to/ca.pem")`.
- **Java**: `new KeyorixClient(url, token, timeout, "/path/to/ca.pem")`.

TLS certificate verification is never silently disabled by any of the four —
each has a test that spins up a real TLS server with a throwaway self-signed
cert and confirms the connection is rejected by default, then succeeds only
once the matching CA is supplied.

## Timeouts

All four default to a 30-second request timeout, configurable per client
(`keyorix.WithTimeout(d)` in Go; a `timeout`/`ca_file` constructor
option/parameter in Node/Python; a `Duration` constructor argument in Java).

## Full API reference

Each SDK's own README in
[keyorix-sdks](https://github.com/keyorixhq/keyorix-sdks) documents its
exact method signatures, and `COMPATIBILITY.md` there tracks per-endpoint
coverage against this server's API — verified by that repo's own CI against
a real, freshly-built `keyorix-server`, not asserted by hand.
