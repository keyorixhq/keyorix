### Changed
- **The web proxy access log now shows `/auth/setup/describe` as it is.** Since the setup token moved into the POST body, `POST /auth/setup/describe` carries nothing secret, yet the log mask rewrote it to `/auth/setup/[MASKED]`. The Docker image's `web/nginx.conf` and the Helm chart's `keyorix.web.logMasking` helper now leave it unchanged, like `/auth/setup/consume`; an old setup link such as `/auth/setup/<token>/auth/setup/describe` is still masked. Operators who copied the old rules into their own proxy can add the same exemption (`docs/operator/proxy-access-logs.md`).

### Fixed
- **A rejected setup (for example a password the policy refuses) no longer logs an unhandled promise rejection in the browser console.** The setup page already showed the server message and let the user retry; the form now also ends the rejected submit instead of re-throwing it.
