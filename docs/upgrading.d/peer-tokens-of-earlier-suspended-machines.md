## Peer tokens of machines suspended or revoked before the lineage sweep

Suspending or revoking a machine identity now revokes every token its credentials issued for a
peer machine, and so does the suspension a project delete cascades to (AUTHN-LINEAGE-TAILS-1 and
-2). The sweep runs when the transition happens. Upgrading does not run it for transitions that
already happened, so a peer token issued by a machine that was suspended or revoked on an earlier
build stays valid, and reactivating the issuer or restoring its project does not change that. Tokens
issued on v0.97.0 carry no link to their issuer at all and cannot be found by any sweep.

If you suspended or revoked a machine identity that had issued tokens for other machines, list its
issuances with `keyorix audit search --action machine_identity.token_issued --actor <machine name>`
and revoke the tokens of each peer it names with `keyorix machine token list <peer> --project
<project>` and `keyorix machine token revoke <peer> <token-id> --project <project>`. The full
entry, with what each command shows, is in
[known-limitations.md](../operator/known-limitations.md#machine-identities).
