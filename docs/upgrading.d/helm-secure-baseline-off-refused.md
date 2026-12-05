## Helm: `secureBaseline.enabled=false` is refused by a server image from v0.98.0

**What changes.** With `secureBaseline.enabled=false` the chart renders the server listener on
`0.0.0.0` without TLS. Since the cleartext rule (ADR-126, §6zz) a server from v0.98.0 refuses to
start with that: the pod exits 78 and crash-loops, with `transport security: the HTTP listener on
0.0.0.0 serves cleartext (no TLS) on an address other machines can reach ...` in its log. A fresh
install is refused from its first start. A release whose database already has users is only
warned on every start, until v0.100.0, which refuses it too.

**The chart does not offer a way around it, on purpose.** There is no value that sets a certificate
source or allows cleartext. Keep `secureBaseline.enabled=true` (the default since chart 0.96.0).
`false` stays right for one case: an `image.tag` of v0.95.3 or older, whose server has neither the
baseline nor the rule. Moving such a release to a newer image means removing the `false` in the
same upgrade.

**Check before upgrading the image:** `helm get values <release> -a | grep -A1 secureBaseline`. See
`deploy/helm/keyorix/README.md` and `deploy/helm/keyorix/values.yaml`.
