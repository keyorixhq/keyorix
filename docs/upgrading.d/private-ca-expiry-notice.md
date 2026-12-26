## Private CA: posture deviation and daily warning from 180 days before the CA's end

With `server.certificates.source: private-ca`, `keyorix-server admin validate --posture` now
reports a `tls-certificate` deviation (and exits non-zero) from 180 days before the private CA's
end, and the server logs `WARNING: the private CA expires on <date> (<n> days left)` once a day.
The CA's end is the earlier of its root's and its issuer's end; `admin tls status` shows the
fingerprints, posture prints the date. A CA created by this release's defaults lasts 5 years, so
no install sees the deviation before 180 days ahead of that.

To clear it, rotate the CA before its end: `keyorix-server admin tls rotate-ca --confirm`, install
the new root (`admin tls status --ca-pem`) on every client, then
`keyorix-server admin tls rotate-ca --activate --confirm` and re-pin each CLI with the printed
`keyorix login --ca-fingerprint` command.

A server that refuses to start because its CA has ended now says
`the private CA expired on <date>` in its refusal. Nothing else about start-up changed: it refused before too.
