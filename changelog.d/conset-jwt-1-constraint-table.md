### Testing

- JWT/OIDC id_token constraint table (`docs/fuzzing/constraints/jwt-oidc-idtoken.tsv`) with a single-constraint-violation generator for both the SSO id_token verifier and the federation verifier: `TestJWTConstraintTable` replays every row, near-miss variant and boundary deterministically, `FuzzJWTConstraintTable` fuzzes the valid baseline and the violation magnitude, and `TestJWTConstraintTableMatchesTSV` keeps the table and the generator in step. Four oracle-health plants (`core-ct-*`) cover normalised issuer, prefix audience, case-folded nonce and cross-issuer audience checks.
