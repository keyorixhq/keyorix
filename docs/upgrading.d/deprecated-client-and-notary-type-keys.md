## Four more config keys no code reads are deprecated

On every start the server now also prints `WARNING: deprecated config key: "<key>" is
deprecated and ignored ...` for each of these keys present in `keyorix.yaml`. No Keyorix
feature reads them, so nothing changes while they stay. Remove them before the next minor
release, which rejects them. None has a replacement: the setting never took effect.

| Key | Why it does nothing | What to do |
|---|---|---|
| `client.endpoint` | the server-side copy of the old thick CLI's setting; today's `keyorix` CLI keeps its server URL in its own config | delete the line |
| `client.timeout` | same | delete the line |
| `client.auth.type` | same | delete the line; keep `client.auth.api_key` if you set it (still read) |
| `audit.checkpoint_notary.type` | RFC 3161 is the only notary kind, so nothing reads the selector | delete the `type:` line under `checkpoint_notary:`; keep `enabled`, `url` and the rest |

No template or sample config written by `admin init` sets any of them. To check a file:
`grep -n -E '^client:|endpoint:|timeout:|type:' keyorix.yaml`, then look at the matches under
`client:` and `audit.checkpoint_notary`. Take a copy first (`cp keyorix.yaml keyorix.yaml.bak`),
edit with the server stopped, and confirm the warnings are gone from the next start's log.
