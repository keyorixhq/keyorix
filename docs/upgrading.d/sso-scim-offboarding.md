## SCIM can offboard SSO / JIT accounts (opt-in, `sso.providers[].scim_offboarding`)

**What changes.** Nothing unless you set the new provider key
`sso.providers[].scim_offboarding: true`. With it on, a SCIM `active=false` or `DELETE`
for one of that provider's `sso:` accounts (JIT-provisioned or SSO-claimed) deactivates
it and revokes its sessions and PATs, instead of being refused. Every other SCIM change
to those accounts stays refused.

**What to do.** If your IdP pushes SCIM deactivations, consider turning the key on for
it. "Offboarding an SSO / JIT account" in CONFIGURATION.md still describes the default
(key off); with the key on, the manual administrator steps there are needed only for
providers without it and for IdP disables that are not pushed over SCIM.
