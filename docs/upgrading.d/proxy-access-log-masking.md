## Web nginx access log masks setup tokens and OIDC code/state; ingress-nginx access log off by default

- **Docker image and Helm web pod:** the access log format changes from `main` (Docker
  image) or nginx's built-in `combined` (Helm) to `keyorix_masked`. The fields are those
  of `main`; for the Helm pod that adds a trailing `"$http_x_forwarded_for"` field to
  `combined`. The request field now shows `/auth/setup/[MASKED]` for old setup links and
  `<path>?[MASKED]` for SSO/SAML URLs and for any query with a `code`, `state` or
  `*token` parameter. The Referer field is masked the same way. Log parsers that read
  the old fields keep working. Anything that matched on the raw query of those URLs
  sees `[MASKED]` now.
- **Helm Ingress (`ingress.enabled=true`):** the chart now adds
  `nginx.ingress.kubernetes.io/enable-access-log: "false"`, so ingress-nginx stops
  logging requests for this Ingress. Its log format cannot be masked per Ingress. To
  keep the controller log, set `ingress.controllerAccessLog=true` and mask it in the
  controller's `log-format-upstream`, or set the annotation yourself in
  `ingress.annotations` (your value wins).

Details and the masking rules: [proxy access logs](../operator/proxy-access-logs.md).
