# Proxy access logs: what the web nginx masks

Two URL shapes carry a bearer value that must not end up in an access log:

- a credential-delivery setup link sent before the upgrade that moved the token to the
  URL fragment: `/auth/setup/<token>`. Such a link answers 404 now, but a user may still
  open it until it expires (`credential_delivery.setup_token_ttl`, 24 h by default), and the
  request line carries the token. Current links are `<base_url>/setup#<token>`: a browser
  never sends the fragment, so no proxy sees the token, and the setup page sends it only in
  the body of `POST /auth/setup/describe` and `POST /auth/setup/consume`;
- the OIDC callback: `/auth/sso/<provider>/callback?code=...&state=...`. The `code` is
  single-use and short-lived, but a log reader who gets it before the server does could
  try to redeem it.

## What the shipped configs do

The web nginx in the Docker image (`web/nginx.conf`) and in the Helm chart (the
`<release>-web-config` ConfigMap, helper `keyorix.web.logMasking`) write the access log
with the `keyorix_masked` format. It logs the method, a masked URI and protocol instead
of `$request`, and a masked Referer instead of `$http_referer`. The rules, first match
wins:

| Request URI or Referer | Logged as |
| --- | --- |
| `/auth/setup/consume` (the token is in the POST body) | unchanged |
| anything after the first `/auth/setup/`: an old setup link, and also `/auth/setup/describe` | `/auth/setup/[MASKED]` (the query is dropped too) |
| the query of any `/auth/sso/...` or `/auth/saml/...` URL | `<path>?[MASKED]` |
| the query of any URL with a `code`, `state` or `*token` parameter | `<path>?[MASKED]` |
| everything else | unchanged |

Example, OIDC callback:

```
203.0.113.7 - - [26/Dec/2026:10:00:00 +0000] "GET /auth/sso/okta/callback?[MASKED] HTTP/1.1" 302 0 "-" "Mozilla/5.0" "198.51.100.9"
```

`/setup` and `/sso/complete` (the current setup and SSO completion pages) carry nothing
in the path or query, and their fragment never reaches the proxy; they are logged unchanged.

Matching ignores case. Over-masking is deliberate: an unrelated `?postcode=` query is
masked as well, and `POST /auth/setup/describe` is logged as `/auth/setup/[MASKED]` although
its token is in the body. That loses only the endpoint name in the log line.

Proof: `TestWebNginxConfAccessLogMasked` and `TestHelmWebNginxAccessLogMasked`
(`deploy/nginx_access_log_mask_test.go`) read the maps and the log format from both
configs, apply them to sample requests (old setup link, callback, Referer carrying the
callback, duplicated `code`, ordinary API calls) and assert the rendered line;
`TestAccessLogMaskChecker_CatchesWeakConfigs` shows the check fails on weaker configs.
`TestWebNginxAccessLogMasked_RealNginx` runs a real nginx with both configs and reads
its access log. It needs docker and skips without it.

## The Helm Ingress

With `ingress.enabled=true` there is a second proxy in front of the web pod: the ingress
controller. ingress-nginx's access log format is a controller-wide setting
(`log-format-upstream` in the controller's ConfigMap) and logs the full request URI. A
single Ingress cannot mask it, only switch it off. So by default
(`ingress.controllerAccessLog: false`) the chart adds:

```yaml
nginx.ingress.kubernetes.io/enable-access-log: "false"
```

The web pod behind it still logs every request (masked, with the client address in the
`X-Forwarded-For` field). An `enable-access-log` entry you set in `ingress.annotations`
always wins.

To keep the controller's access log for this host, set
`ingress.controllerAccessLog=true` and mask it in the controller. In the ingress-nginx
controller ConfigMap, log `$request_method $keyorix_log_uri $server_protocol` in
`log-format-upstream` instead of `$request`, and define the same map in `http-snippet`.
The rules are in `keyorix.web.logMasking` in `deploy/helm/keyorix/templates/_helpers.tpl`.

Other controllers (Traefik, HAProxy, cloud load balancers) ignore the annotation. If
they log request URIs, drop or mask the query and the `/auth/setup/` path at that layer.

## What is not covered

- **nginx error log.** nginx writes the raw request line (`request: "GET ..."`) into
  error-level entries, for example the 502 when the backend is unreachable. No log
  format applies there. Treat the web container's error log as sensitive and keep its
  retention short. In the Helm chart, the error log and the access log are files on
  the pod's `nginx-log` emptyDir.
- **Layers outside the chart and image:** a CDN, WAF or load balancer in front of the
  web nginx. Each one needs its own masking or URI logging switched off.
- **The Keyorix server's own request log** is a separate component, outside these
  proxy configs.
