## `keyorix-migrate vault plan-access` reports more policies as unmappable: re-run it

If you made a plan with `keyorix-migrate vault plan-access` from v0.97.0 or earlier and have not
applied it yet, make a new one. The planner now refuses to turn an allow into a Keyorix grant when
the Vault policy cuts it back or restricts it in a way Keyorix cannot express: a `deny` written with
the `+` segment wildcard, a `deny` in the built-in `default` policy or on an identity-templated
path, a deny in a policy the token cannot read (403) or in a JSON-format policy, the legacy
`policy = "deny"` shorthand, a `deny` listed next to `sudo`, and stanzas restricted by
`allowed_parameters`, `denied_parameters`, `required_parameters` or a wrapping TTL. Each is listed as
unmappable, category `deny-overlap` or `sentinel-or-templated`, instead of a create. Stanzas that
exist only inside `#`, `//` or `/* */` comments are no longer read. A Kubernetes auth role bound
only by a namespace selector is reported as `wildcard-identity` instead of being dropped.

What to do:

1. Re-run `plan-access`; `apply-access` re-derives the plan with the new rules and does not apply a
   grant from an older plan file that is now unmappable (it warns to re-run `plan-access`).
2. Decide each unmappable line by hand: grant what you intend in Keyorix, or leave it out.
3. If you already applied a plan made with v0.96.x or v0.97.0, run `keyorix-migrate vault
   audit-access`: it now lists the grants that release created because it did not see a deny, or
   read a commented-out stanza, as widened. Review and narrow them.
