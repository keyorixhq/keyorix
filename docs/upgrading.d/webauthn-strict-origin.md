## Passkeys: the origin must match a configured `rp_origins` entry exactly

**What changed.** Every passkey ceremony (registration, second-factor login, step-up
re-authentication, passwordless login) now accepts the origin in the browser's client data
only when it is exactly one of `webauthn.rp_origins`, as WebAuthn asks (§7.1 step 9, §7.2
step 13). Only the ASCII letters of scheme and host compare without case. A ceremony whose
origin differs in any other way (a path, user info, a query or fragment, a trailing dot, an
explicit default port such as `:443`, another port or scheme, a non-ASCII character) is
refused like any failed ceremony: the same answer to the browser, a `webauthn.failed` audit
row, no passkey written and no session created. A browser never sends any of these forms for
a page it shows, so passkey users are not affected.

**Configured origins are normalised at start.** Each `rp_origins` entry is brought into the
form a browser sends: scheme and host lower-cased, one trailing `/` removed, the default port
(`:443` for https, `:80` for http) removed, an IPv6 host written in its short form. So
`https://Keyorix.Example.com/` and `https://keyorix.example.com:443` keep working as
`https://keyorix.example.com`.

**A value that is not an origin now refuses start.** An `rp_origins` entry with a path
(`https://keyorix.example.com/app`), user info, a query or fragment, a trailing dot in the
host, a non-ASCII character (write an internationalised name in its `xn--` form), an empty or
out-of-range port, or a scheme other than http or https stops the server at start with:

```
failed to init WebAuthn: webauthn rp_origin "https://keyorix.example.com/app" is not an origin: must hold only scheme://host[:port], found "/app" after the host (expected scheme://host[:port], e.g. https://app.example.com)
```

Before the upgrade, check the list and remove any path from it: an origin is only
`scheme://host[:port]`, also when Keyorix is served under a path prefix.
