# Triangulation of the expected auth and session behaviour (TRIANGLE1)

Four descriptions of what the auth and session machinery should do exist in
this tree. This note lists every place two of them differ, with a class and a
next action. It is generated from `scripts/fuzzing/triangulate` and held in
place by `TestTriangulate_NoUnlistedDisagreement`: a new disagreement without a
row in `docs/fuzzing/triangulation-allow.d/` fails that test, and so does a row
whose disagreement is gone.

| # | source | machine-readable form | loaded by |
|---|---|---|---|
| 1 | ADR text, ADR-TEMPORAL-1 claim table | `docs/fuzzing/adr-temporal-claims.tsv` (49 rows, 12 expressible in the learner alphabet) | `triangulate.LoadClaims` |
| 2 | intended model, plain and reviewed | `server/http/auth_fsm_intended_test.go` (about 120 states, built from rules) | the test in `server/http` |
| 3 | formal models | `docs/formal/owed-audit` (TLA+ spec and TLC configurations), `docs/formal/smt-decisions/SPEC.md`; `rd-aat-smt` and `smt` are about AAT rules and vault policy | `triangulate.LoadFormal`, `LoadMap` |
| 4 | learned automaton, reviewed properties | `server/http/testdata/auth_fsm_snapshot.json`, `auth_fsm_properties.json` (committed output of AUTH-FSM-LEARN-1; not relearned here) | `mealy.ParseSnapshot`, `ParsePropertyFile` |

## What was already built

ADR vs intended model (`TestADRTemporal_CrosscheckIntendedModel`, 0 contradictions),
learned vs intended (`TestAuthFSM_Learn`, on demand, live), learned vs properties
(`TestAuthFSM_Properties`). None compares the learned snapshot with the ADR table,
the plain and the reviewed model side by side, the properties across machines, or
the formal models with anything. That is what this adds. It does not replace them.

## Result

40 disagreements. By class: **LEARNER-ARTEFACT 15, MODEL-WRONG 13, UNCLEAR 10,
ADR-STALE 2, CODE-WRONG 0**. By pair: intended~learned 15, adr~learned 7,
reviewed~learned 6, adr~intended 6, adr~formal 6. Pairs with no overlap, and so no
rows: formal vs the auth machines (the TLA+ model is about audit commit ordering, the
SMT models about AAT rules and vault policy; neither has a session, login, MFA or PAT
state), adr~reviewed (0 differences, 12 claims agree), and the `account-states`
properties (a separate machine).

Rows that need a human decision: **10**, every UNCLEAR row: 2 about the profile-read rule in restricted
states (rows `prop:*:restricted-session-no-data`; decided 2026-12-22, #5907, rows 18 and 21), 4 time
bounds no machine or replay checks (`default_1m`, `default_24h`, two machines each), 2 audit
read-path sentences no model covers (`AT-112-04`, `AT-112-05`), 1 liveness property not run on
the larger pending-fault population, 1 formal-only coverage statement. No row was classified
CODE-WRONG.

Conventions: "left" is the learned snapshot in every machine pair. In the property rows
the sides are named. Counts of "state pairs" are how many reachable pairs show the same
difference. Replays were run with `TestAuthFSM_Replay` (twice each, same result, fixed
clock); `cache-expire` stands for real time passing the 10 s negative-cache TTL.

## Classes

- **ADR-STALE**: the written decision no longer says what the other sources say.
- **MODEL-WRONG**: the hand-written model or the property list is out of date.
- **CODE-WRONG**: the code differs from a source that is right (needs an owner decision; none found).
- **LEARNER-ARTEFACT**: the difference comes from how the learner observes (fixed clock, no clock symbol), not from a rule.
- **UNCLEAR**: no source settles it. Counted, not hidden.

## Table

| # | pair | subject | side A says (file:line) | side B says (file:line) | class | evidence | next action |
|---|---|---|---|---|---|---|---|
| 1 | adr~learned | AT-027-05 a leaked PAT is as powerful as the owner's session. | docs/fuzzing/adr-temporal-claims.tsv:23 expects allow,as=admin+setup | server/http/testdata/auth_fsm_snapshot.json (committed learned machine) | LEARNER-ARTEFACT | replay x2: `login-ok mfa-ok pat-create forced-reset use-pat` -> `4xx=anon`; with `cache-expire` before use-pat -> `2xx=admin+setup` | none: stays until #5780 (as cited in repo) is fixed; row is `test-wrong` in the ADR table; **closed by #5780 (AUTH-CACHE-RESTRICT-1): the cache clears instead of tombstoning, the relearned snapshot gives `2xx=admin+setup`, the ADR row is `enforced`, the allow-list row is removed** |
| 2 | intended~learned | different-output on forced-reset (intended says 2xx, learned says 2xx); 224 state pairs, shortest witness "login-ok mfa-ok forced-reset" | server/http/auth_fsm_intended_test.go:192 forced reset leaves a restricted (`admin+setup`) session | server/http/testdata/auth_fsm_snapshot.json: after forced-reset the probe reads `anon` | LEARNER-ARTEFACT | replay x2: `login-ok mfa-ok forced-reset` -> `anon`, then `cache-expire` -> `admin+setup`; `auth_fsm_path_oracle_test.go:125` pins the window | remove when #5780 is fixed (the test it names then goes red); **closed by #5780 (AUTH-CACHE-RESTRICT-1) for the own session; the row that remains is the impersonation session (`login-ok mfa-ok impersonate forced-reset` -> `anon+stash`), MODEL-WRONG, #5906**; **closed by #5906 (AUTH-CACHE-TAILS-1): the model ends the impersonation session on the admin's forced reset (`anon+stash`), allow-list row removed** |
| 3 | intended~learned | missing-transition on login-ok (intended says 2xx, learned says 4xx); 78 state pairs, shortest witness "login-ok login-bad mfa-fail login-ok" | server/http/auth_fsm_intended_test.go: plain rules (before D3/D4) | server/http/auth_fsm_intended_test.go:50-51 reviewed amendment D3/D4 cites the code | MODEL-WRONG | row absent from reviewed~learned (test run at this tree: 6 reviewed~learned rows, none of this kind) | none; the amendment already exists |
| 4 | intended~learned | missing-transition on refresh (intended says 2xx, learned says 4xx); 52 state pairs, shortest witness "login-ok mfa-ok impersonate refresh" | server/http/auth_fsm_intended_test.go: plain rules (before D5) | server/http/auth_fsm_intended_test.go:52 reviewed amendment D5 cites the code | MODEL-WRONG | row absent from reviewed~learned (test run at this tree: 6 reviewed~learned rows, none of this kind) | none; the amendment already exists |
| 5 | intended~learned | missing-transition on mfa-ok (intended says 2xx, learned says 4xx); 26 state pairs, shortest witness "login-bad login-ok login-bad mfa-ok" | server/http/auth_fsm_intended_test.go: plain rules (before D3/D4) | server/http/auth_fsm_intended_test.go:50-51 reviewed amendment D3/D4 cites the code | MODEL-WRONG | row absent from reviewed~learned (test run at this tree: 6 reviewed~learned rows, none of this kind) | none; the amendment already exists |
| 6 | intended~learned | extra-transition on login-ok (intended says 4xx, learned says 2xx); 32 state pairs, shortest witness "login-ok login-bad mfa-ok login-bad login-ok" | server/http/auth_fsm_intended_test.go: plain rules (before D3/D4) | server/http/auth_fsm_intended_test.go:50-51 reviewed amendment D3/D4 cites the code | MODEL-WRONG | row absent from reviewed~learned (test run at this tree: 6 reviewed~learned rows, none of this kind) | none; the amendment already exists |
| 7 | intended~learned | extra-transition on change-password (intended says 4xx, learned says 2xx); 14 state pairs, shortest witness "login-ok login-bad mfa-ok login-bad change-password" | server/http/auth_fsm_intended_test.go: plain rules (before D8) | server/http/auth_fsm_intended_test.go:55 reviewed amendment D8 cites the code | MODEL-WRONG | row absent from reviewed~learned (test run at this tree: 6 reviewed~learned rows, none of this kind) | none; the amendment already exists |
| 8 | intended~learned | missing-transition on use-pat (intended says 2xx=admin, learned says 4xx=anon); 65 state pairs, shortest witness "login-ok mfa-ok pat-create change-password use-pat" | server/http/auth_fsm_intended_test.go: plain rules (before D6) | server/http/auth_fsm_intended_test.go:53 reviewed amendment D6 cites the code | MODEL-WRONG | row absent from reviewed~learned (test run at this tree: 6 reviewed~learned rows, none of this kind) | none; the amendment already exists |
| 9 | intended~learned | extra-transition on pat-revoke (intended says 4xx, learned says 2xx); 26 state pairs, shortest witness "login-ok mfa-ok pat-create pat-revoke pat-revoke" | server/http/auth_fsm_intended_test.go: plain rules (before D7) | server/http/auth_fsm_intended_test.go:54 reviewed amendment D7 cites the code | MODEL-WRONG | row absent from reviewed~learned (test run at this tree: 6 reviewed~learned rows, none of this kind) | none; the amendment already exists |
| 10 | intended~learned | missing-transition on change-password (intended says 2xx, learned says 4xx); 36 state pairs, shortest witness "login-ok mfa-ok login-ok login-bad mfa-fail change-password" | server/http/auth_fsm_intended_test.go: plain rules (before D8) | server/http/auth_fsm_intended_test.go:55 reviewed amendment D8 cites the code | MODEL-WRONG | row absent from reviewed~learned (test run at this tree: 6 reviewed~learned rows, none of this kind) | none; the amendment already exists |
| 11 | intended~learned | missing-transition on use-pat (intended says 2xx=admin+setup, learned says 4xx=anon); 52 state pairs, shortest witness "login-ok mfa-ok pat-create logout forced-reset use-pat" | server/http/auth_fsm_intended_test.go:192 forced reset leaves a restricted (`admin+setup`) session | server/http/testdata/auth_fsm_snapshot.json: after forced-reset the probe reads `anon` | LEARNER-ARTEFACT | replay x2: `login-ok mfa-ok forced-reset` -> `anon`, then `cache-expire` -> `admin+setup`; `auth_fsm_path_oracle_test.go:125` pins the window | remove when #5780 is fixed (the test it names then goes red); **closed by #5780 (AUTH-CACHE-RESTRICT-1); the row that remains has witness `... pat-create change-password forced-reset use-pat` (a PAT the password change revoked, D6), MODEL-WRONG** |
| 12 | intended~learned | 132 reachable states of learned that no intended state is equivalent to (first witness "login-ok mfa-ok login-bad forced-reset login-ok") | plain intended model state count | server/http/testdata/auth_fsm_snapshot.json state count | MODEL-WRONG | derived from the transition rows of this pair; the reviewed pair keeps only the forced-reset part | none (plain model is kept as the record of the pre-review intent) |
| 13 | intended~learned | 112 reachable states of intended that no learned state is equivalent to (first witness "login-ok mfa-ok forced-reset") | plain intended model state count | server/http/testdata/auth_fsm_snapshot.json state count | MODEL-WRONG | derived from the transition rows of this pair; the reviewed pair keeps only the forced-reset part | none (plain model is kept as the record of the pre-review intent) |
| 14 | reviewed~learned | different-output on forced-reset (reviewed says 2xx, learned says 2xx); 90 state pairs, shortest witness "login-ok mfa-ok forced-reset" | server/http/auth_fsm_intended_test.go:192 forced reset leaves a restricted (`admin+setup`) session | server/http/testdata/auth_fsm_snapshot.json: after forced-reset the probe reads `anon` | LEARNER-ARTEFACT | replay x2: `login-ok mfa-ok forced-reset` -> `anon`, then `cache-expire` -> `admin+setup`; `auth_fsm_path_oracle_test.go:125` pins the window | remove when #5780 is fixed (the test it names then goes red); **closed by #5780 (AUTH-CACHE-RESTRICT-1) for the own session; the row that remains is the impersonation session, MODEL-WRONG, #5906**; **closed by #5906 (AUTH-CACHE-TAILS-1), as row 2** |
| 15 | reviewed~learned | missing-transition on use-pat (reviewed says 2xx=admin+setup, learned says 4xx=anon); 24 state pairs, shortest witness "login-ok mfa-ok pat-create logout forced-reset use-pat" | server/http/auth_fsm_intended_test.go:192 forced reset leaves a restricted (`admin+setup`) session | server/http/testdata/auth_fsm_snapshot.json: after forced-reset the probe reads `anon` | LEARNER-ARTEFACT | replay x2: `login-ok mfa-ok forced-reset` -> `anon`, then `cache-expire` -> `admin+setup`; `auth_fsm_path_oracle_test.go:125` pins the window | remove when #5780 is fixed (the test it names then goes red); **closed by #5780 (AUTH-CACHE-RESTRICT-1): no reviewed~learned row any more** |
| 16 | reviewed~learned | 132 reachable states of learned that no reviewed state is equivalent to (first witness "login-ok mfa-ok login-bad forced-reset login-ok") | reviewed model state count | server/http/testdata/auth_fsm_snapshot.json state count | LEARNER-ARTEFACT | `TestTriangulate_ReviewedVsLearnedAgreeWithoutForcedReset`: zero differences once forced-reset is neutralised on both sides (red when only one side is) | follows the forced-reset row; **closed by #5906 (AUTH-CACHE-TAILS-1): the reviewed model and the learned machine have no difference left, `TestTriangulate_ReviewedVsLearnedAgree`; allow-list row removed** |
| 17 | reviewed~learned | 164 reachable states of reviewed that no learned state is equivalent to (first witness "login-ok mfa-ok forced-reset") | reviewed model state count | server/http/testdata/auth_fsm_snapshot.json state count | LEARNER-ARTEFACT | `TestTriangulate_ReviewedVsLearnedAgreeWithoutForcedReset`: zero differences once forced-reset is neutralised on both sides (red when only one side is) | follows the forced-reset row; **closed by #5906 (AUTH-CACHE-TAILS-1), as row 16** |
| 18 | intended~learned | property restricted-session-no-data: A restricted session (password reset pending) reads no data and mints no credential: it cannot create or use a token or start an impersonation until the password is changed. | server/http/testdata/auth_fsm_properties.json:6 restricted session cannot use a token | server/http/testdata/auth_fsm_snapshot.json: holds only through the tombstone; code with `cache-expire`: `use-pat` -> `2xx=admin+setup` | UNCLEAR | replay x2: `login-ok mfa-ok pat-create forced-reset cache-expire use-pat` | owner decision: may a PAT read the profile of a restricted account? Then fix property or code (**needs owner decision**); **since #5780 (AUTH-CACHE-RESTRICT-1) the snapshot violates the property too (no machine disagreement, allow-list row removed); the PAT profile read is now the separate property `restricted-pat-profile-read`, `known_open` #5907, which asks the owner decision; `restricted-session-no-data` keeps every other forbid checked**; **closed by #5907 (AUTH-CACHE-TAILS-1), owner decision 2026-12-22: a restricted account's PAT may read its own profile; `restricted-pat-profile-read` and its `known_open` removed, `restricted-session-no-data` accepts only `use-pat 2xx=admin+setup` and still forbids pat-create, pat-revoke, impersonate and every other token read (red proof `TestAuthFSM_RestrictedPATPropertiesCatchPlantedDefect`)** |
| 19 | intended~learned | property forced-reset-blocks-until-change: Once an admin forces a password reset, no full or impersonation session, token use, token creation or impersonation succeeds until the password is changed. | server/http/testdata/auth_fsm_properties.json:53 no imp-bob label after a forced reset | server/http/auth_fsm_intended_test.go: impersonation session stays `imp-bob` | MODEL-WRONG | replay x2: `login-ok mfa-ok impersonate forced-reset cache-expire` -> `anon+stash` | model: end the impersonation session on forced-reset (test file only); **since #5780 (AUTH-CACHE-RESTRICT-1) the PAT profile read is split off into `restricted-pat-profile-read` (#5907) and the property no longer forbids it; the impersonation part stays as a `prop:` allow-list row and the forced-reset row, #5906**; **closed by #5906 (AUTH-CACHE-TAILS-1): the property holds on both models, `prop:` allow-list row removed**; the token part follows row 18 (#5907): only `use-pat 2xx=admin+setup` is accepted |
| 20 | intended~learned | property revoked-token-stays-dead: A personal access token that was revoked, or that a password change revoked, is refused from then on; only a newly created token works. | server/http/testdata/auth_fsm_properties.json:71 property says a revoked token stays dead | server/http/auth_fsm_intended_test.go:53 D6 password change revokes PATs | MODEL-WRONG | property holds on the reviewed model | none |
| 21 | reviewed~learned | property restricted-session-no-data: A restricted session (password reset pending) reads no data and mints no credential: it cannot create or use a token or start an impersonation until the password is changed. | server/http/testdata/auth_fsm_properties.json:6 restricted session cannot use a token | server/http/testdata/auth_fsm_snapshot.json: holds only through the tombstone; code with `cache-expire`: `use-pat` -> `2xx=admin+setup` | UNCLEAR | replay x2: `login-ok mfa-ok pat-create forced-reset cache-expire use-pat` | owner decision: may a PAT read the profile of a restricted account? Then fix property or code (**needs owner decision**); **as row 18: `restricted-pat-profile-read`, `known_open` #5907**; **closed by #5907 (AUTH-CACHE-TAILS-1), as row 18** |
| 22 | reviewed~learned | property forced-reset-blocks-until-change: Once an admin forces a password reset, no full or impersonation session, token use, token creation or impersonation succeeds until the password is changed. | server/http/testdata/auth_fsm_properties.json:53 no imp-bob label after a forced reset | server/http/auth_fsm_intended_test.go: impersonation session stays `imp-bob` | MODEL-WRONG | replay x2: `login-ok mfa-ok impersonate forced-reset cache-expire` -> `anon+stash` | model: end the impersonation session on forced-reset (test file only); **as row 19: #5906 (the PAT part is `restricted-pat-profile-read`, #5907)**; **closed by #5906 (AUTH-CACHE-TAILS-1), as row 19**; the token part follows row 18 (#5907) |
| 23 | adr~intended | time bound 5-minute | docs/fuzzing/adr-temporal-claims.tsv rows AT-034-05/07/08, AT-027-04 | server/http/auth_fsm_intended_test.go: no clock symbol; `auth-fsm-learn.md:86` 'Expiries' not modelled | LEARNER-ARTEFACT | `TestADRTemporal_Claims` (enforced rows run live) | none; models stay clockless |
| 24 | adr~intended | time bound clock-25h | docs/fuzzing/adr-temporal-claims.tsv rows AT-034-05/07/08, AT-027-04 | server/http/auth_fsm_intended_test.go: no clock symbol; `auth-fsm-learn.md:86` 'Expiries' not modelled | LEARNER-ARTEFACT | `TestADRTemporal_Claims` (enforced rows run live) | none; models stay clockless |
| 25 | adr~intended | time bound clock-4m | docs/fuzzing/adr-temporal-claims.tsv rows AT-034-05/07/08, AT-027-04 | server/http/auth_fsm_intended_test.go: no clock symbol; `auth-fsm-learn.md:86` 'Expiries' not modelled | LEARNER-ARTEFACT | `TestADRTemporal_Claims` (enforced rows run live) | none; models stay clockless |
| 26 | adr~intended | time bound clock-6m | docs/fuzzing/adr-temporal-claims.tsv rows AT-034-05/07/08, AT-027-04 | server/http/auth_fsm_intended_test.go: no clock symbol; `auth-fsm-learn.md:86` 'Expiries' not modelled | LEARNER-ARTEFACT | `TestADRTemporal_Claims` (enforced rows run live) | none; models stay clockless |
| 27 | adr~intended | time bound default 1m | docs/fuzzing/adr-temporal-claims.tsv: AT-035-01 / AT-028-05 quote a default | server/http/auth_fsm_intended_test.go: no clock symbol | UNCLEAR | none: code constant not located | find the constant; if absent add a live row (**needs owner decision**) |
| 28 | adr~intended | time bound default 24h | docs/fuzzing/adr-temporal-claims.tsv: AT-035-01 / AT-028-05 quote a default | server/http/auth_fsm_intended_test.go: no clock symbol | UNCLEAR | none: code constant not located | find the constant; if absent add a live row (**needs owner decision**) |
| 29 | adr~learned | time bound 5-minute | docs/fuzzing/adr-temporal-claims.tsv rows AT-034-05/07/08, AT-027-04 | server/http/auth_fsm_intended_test.go: no clock symbol; `auth-fsm-learn.md:86` 'Expiries' not modelled | LEARNER-ARTEFACT | `TestADRTemporal_Claims` (enforced rows run live) | none; models stay clockless |
| 30 | adr~learned | time bound clock-25h | docs/fuzzing/adr-temporal-claims.tsv rows AT-034-05/07/08, AT-027-04 | server/http/auth_fsm_intended_test.go: no clock symbol; `auth-fsm-learn.md:86` 'Expiries' not modelled | LEARNER-ARTEFACT | `TestADRTemporal_Claims` (enforced rows run live) | none; models stay clockless |
| 31 | adr~learned | time bound clock-4m | docs/fuzzing/adr-temporal-claims.tsv rows AT-034-05/07/08, AT-027-04 | server/http/auth_fsm_intended_test.go: no clock symbol; `auth-fsm-learn.md:86` 'Expiries' not modelled | LEARNER-ARTEFACT | `TestADRTemporal_Claims` (enforced rows run live) | none; models stay clockless |
| 32 | adr~learned | time bound clock-6m | docs/fuzzing/adr-temporal-claims.tsv rows AT-034-05/07/08, AT-027-04 | server/http/auth_fsm_intended_test.go: no clock symbol; `auth-fsm-learn.md:86` 'Expiries' not modelled | LEARNER-ARTEFACT | `TestADRTemporal_Claims` (enforced rows run live) | none; models stay clockless |
| 33 | adr~learned | time bound default 1m | docs/fuzzing/adr-temporal-claims.tsv: AT-035-01 / AT-028-05 quote a default | server/http/auth_fsm_intended_test.go: no clock symbol | UNCLEAR | none: code constant not located | find the constant; if absent add a live row (**needs owner decision**) |
| 34 | adr~learned | time bound default 24h | docs/fuzzing/adr-temporal-claims.tsv: AT-035-01 / AT-028-05 quote a default | server/http/auth_fsm_intended_test.go: no clock symbol | UNCLEAR | none: code constant not located | find the constant; if absent add a live row (**needs owner decision**) |
| 35 | adr~formal | AT-112-03 A revoke, removal, suspension, lock, expiry, deletion, deactivation or logout commits, and its audit row is owed | docs/fuzzing/adr-temporal-claims.tsv:43 audit row is owed | docs/formal/owed-audit/README.md:48-49 and docs/design-rd-tla-owed-audit.md:99-101: NoUnrecordedEffect fails under a second fault (documented gap) | ADR-STALE | README table, TLC not re-run here | amend ADR-112 to name the gap, or close the gap |
| 36 | adr~formal | AT-112-03 A revoke, removal, suspension, lock, expiry, deletion, deactivation or logout commits, and its audit row is owed | docs/fuzzing/adr-temporal-claims.tsv:43 audit row is owed | docs/formal/owed-audit/README.md:48-49 and docs/design-rd-tla-owed-audit.md:99-101: NoUnrecordedEffect fails under a second fault (documented gap) | ADR-STALE | README table, TLC not re-run here | amend ADR-112 to name the gap, or close the gap |
| 37 | adr~formal | AT-112-04 A secret value is never returned before its audit record is committed | docs/fuzzing/adr-temporal-claims.tsv:44 | docs/formal/owed-audit/OwedAudit.tla has no read action | UNCLEAR | map file `docs/fuzzing/triangulation-formal-map.tsv` | owner decision: model it or add a live test (**needs owner decision**) |
| 38 | adr~formal | AT-112-05 If the audit write fails, the read fails. | docs/fuzzing/adr-temporal-claims.tsv:45 | docs/formal/owed-audit/OwedAudit.tla has no read action | UNCLEAR | map file `docs/fuzzing/triangulation-formal-map.tsv` | owner decision: model it or add a live test (**needs owner decision**) |
| 39 | adr~formal | AT-118-01 Revocations are never blocked by the audit log; widenings fail closed | docs/fuzzing/adr-temporal-claims.tsv:47 revocations never blocked | docs/formal/owed-audit/OwedAudit.tla:540; `pendingfault_rest.cfg` has no PROPERTIES | UNCLEAR | README:48 verdict text only | run the liveness check on the 2-worker population or record why not (**needs owner decision**) |
| 40 | adr~formal | invariants checked with no ADR claim row citing them: BackfillConverges, BreakGlassSettlementSound, ChainValid, CompleteAfterBackfill, EffectOrderIsChainOrder, LossOnlyWhereUnrecordable, NarrowingFirst, NoSilentLoss, OwedOrderPreserved | no ADR claim row | docs/formal/owed-audit/*.cfg invariant lists | UNCLEAR | map file | map them if the ADR sentences exist (**needs owner decision**) |

## Running

```sh
go test ./server/http -run 'TestTriangulate' -count=1        # the check
KEYORIX_TRIANGULATE_REPORT=.scratch/tri.tsv go test ./server/http -run TestTriangulate_NoUnlisted
go run ./scripts/fuzzing/triangulate/cmd                    # the pairs that need no test code
```

An allow-list row is `<id>TAB<class>TAB<reason>` in its own file. Add one only after
reading the code that decides the difference, and say in the reason what was run.

## Red proof

- `TestTriangulate_LintFailsOnNewDisagreement` changes one transition of a copy of the
  intended model (logout from the initial state accepted) and requires the lint to
  report the new row (`intended~learned:missing-transition:logout:2xx>4xx`). Watched: green
  on the unmodified model in `TestTriangulate_NoUnlistedDisagreement`, red on the mutation
  (the test passes by observing the lint go red; with the mutation line removed it would
  fail with "the lint is vacuous").
- Removing the allow row for `refresh` makes `TestTriangulate_NoUnlistedDisagreement` fail
  with "new disagreement with no allow-list row". Removing a disagreement (stale row) is
  covered by `TestLint` in `scripts/fuzzing/triangulate`.
- `TestTriangulate_ReviewedVsLearnedAgree` is red on the model before #5906 (the
  impersonating admin's forced reset: the different-output, extra-states and
  missing-states rows of the pair, which then needed allow-list rows).

## What this does not verify

- That any side is right. The class column is a reading of code and of replays, not a proof.
- Anything the learner never reached: the snapshot is a lower bound (`auth-fsm-learn.md`).
  The snapshot is the committed one, not a fresh learn; a stale baseline gives stale rows
  (`TestAuthFSM_SnapshotUpToDate` is the check for that).
- Time. No machine has a clock; bounds are listed, not compared, except through the live
  ADR replay.
- The formal models' truth: TLC and z3 were not run; only the text of the specification, the
  configurations and SPEC.md is read, and the claim-to-element map
  (`triangulation-formal-map.tsv`) is hand-written (it fails when it names an operator the
  specification does not define).
- Claims with only `code=NNN` terms, claims outside the 13-symbol alphabet (37 of 49), and
  the `account-states` machine.
- Per-IP limits, SSO and expiries (see `auth-fsm-learn.md`, "What the model leaves out").
- The #5780 number is the one the repo's own files cite; it was not checked with `gh` when the table was written (AUTH-CACHE-RESTRICT-1 fixed it later and annotated rows 1, 2, 11, 14, 15, 18, 19, 21, 22). AUTH-CACHE-TAILS-1 closed rows 2, 14, 16, 17, 19 and 22 (#5906) and rows 18 and 21 (#5907) and annotated them.
