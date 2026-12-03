### `server.certificates.acme.directory_url`

URL, default empty (Let's Encrypt). The ACME directory to request certificates from; set it to
use an internal ACME CA such as step-ca or an enterprise endpoint. It must be an `https` URL
without a user name or password. Only valid with `source: acme`.
