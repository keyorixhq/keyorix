# Auth state machine learning (AUTH-FSM-LEARN-1)

Learns the session state machine the auth API actually implements and diffs it
against the intended one written from the design documents.

## Pieces

- `internal/fuzzutil/mealy`: the learner and the diff. It uses L* for Mealy
  machines with Rivest-Schapire counterexample processing; the package doc
  explains why L* was chosen over TTT. A prefix-trie cache answers repeated
  prefixes and detects a system that answers one word two ways. When that
  happens it stops with a NONDETERMINISM report instead of looping. Equivalence
  is approximated by seed words, by the intended model's own disagreement
  witnesses, and by fixed-seed random walks. A learned machine is therefore a
  lower bound on the real one.
- `server/http/auth_fsm_learn_test.go`: the system under learning.
  - Each query runs against a fresh in-process server, restored from a seeded
    SQLite image, with a fake clock and a pinned account lockout (2 attempts).
  - The 13-symbol alphabet is: `login-ok login-bad mfa-ok mfa-fail refresh
    logout impersonate restore forced-reset change-password pat-create
    pat-revoke use-pat`.
  - After every symbol the observation is the status class plus a whoami
    label (`anon`, `admin`, `admin+setup`, `imp-bob`, with `+stash` while the
    stashed admin cookie is held).
  - Tokens, cookies and secrets stay in memory only; they are never logged or
    written.
- `server/http/auth_fsm_intended_test.go`: the intended model as rules, with
  the sentence each transition comes from. A transition no document specifies is
  "refused, no state change" (fail closed) and is cited as "unspecified". The
  same file holds the reviewed amendments: behaviour the review judged intended,
  each citing the code that states it. A difference is marked
  `explain (intended, update the model)` exactly when the reviewed model
  predicts the learned output; otherwise it stays a `candidate finding`.

## Running

```
KEYORIX_AUTH_FSM_LEARN=1 KEYORIX_AUTH_FSM_REPORT=$PWD/.scratch/auth-fsm.txt \
  go test ./server/http -run '^TestAuthFSM_Learn$' -v -timeout 15m
```

This writes two reports:

- the report file, with the learned machine and every difference from the
  documented model, each with its replay, source and verdict;
- `<report>.residual`, with the differences the reviewed model does not explain.

Other settings:

- `KEYORIX_AUTH_FSM_SEED` and `KEYORIX_AUTH_FSM_MAX_QUERIES` override the
  defaults (seed 1, 60000 queries).
- The wall-clock cap is 10 minutes. A run that hits a cap reports
  `complete: false` with a partial machine.
- The report is deterministic for a fixed seed as long as the run completes
  within its budget.
- Costs (per query, per symbol) are logged separately, never written into the
  report.

To replay one word on two fresh servers:

```
KEYORIX_AUTH_FSM_REPLAY="login-ok mfa-ok impersonate refresh" KEYORIX_AUTH_FSM_DEBUG=1 \
  go test ./server/http -run '^TestAuthFSM_Replay$' -v
```

`KEYORIX_AUTH_FSM_DEBUG=1` logs the refusal message of each refused request; it
never logs response bodies.

The replay also accepts three symbols that are not in the learned alphabet:

- `cache-expire` drops the auth-cache entries of the credentials the client
  holds. It stands for real time passing the 10 s negative-cache TTL, which the
  fixed clock never reaches.
- `list-tokens` is a gated read.
- `suspend` suspends the subject.

`TestAuthFSM_IntendedModelWellFormed` and `TestAuthFSM_SULDeterministic` run in
every `go test`. The second replays the seed flows twice to check that the
learner's premise still holds: a reset gives fresh state, and the clock and
limits are pinned.

## What the model leaves out

- **Per-IP limits.** Every request has its own source address, so the per-IP
  login budget and the failed-token limiter are not modelled; they count
  requests, not session state. `FuzzLoginThrottleConcurrency` covers them.
- **Expiries.** Time advances one TOTP step per MFA symbol only, so the MFA
  challenge (5 min), session and impersonation (1 h) expiries are not modelled.
- **Real-time caches.** The auth cache uses real time. Inside one learned query
  a tombstone always holds; use `cache-expire` in a replay to see what happens
  after it.
- **SSO.** SSO cannot be driven without an external IdP.
