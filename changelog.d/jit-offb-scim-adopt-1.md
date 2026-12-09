### Security

- New opt-in provider key `sso.providers[].scim_offboarding` (default off). With it on, a SCIM `active=false` or `DELETE` for that provider's SSO/JIT (`sso:`) accounts deactivates or deprovisions them and revokes their sessions and PATs, closing the SCIM half of the SSO/JIT offboarding gap (threat model SCIM-7). Email, displayName, reactivation and group changes to those accounts stay refused, and the last-administrator guard applies.
