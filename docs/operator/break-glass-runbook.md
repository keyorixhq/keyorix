# Break-glass runbook: emergency access, and what happens when the audit log is down

Break-glass lets a project member grant themselves the configured emergency role,
immediately and for a limited time, with a written justification. It is off by default
(`break_glass.enabled`). This runbook covers what operators see, and what to do, in the
normal case and in **degraded mode**: an activation made while the audit log refuses
writes. Configuration keys are in `docs/CONFIGURATION.md` (`break_glass`); the policy
behind it is ADR-112 §3 and its Amendment 6.

Output captured on `deb388fb3`, 2026-11-22, native (SQLite, server on 127.0.0.1 with `break_glass.enabled:
true` and `emergency_role: project_developer`; section 1 only). Times, ids and the user names are those of
the throwaway capture instance. The degraded-mode section 2 and the last-resort section 3 were **not**
captured there: they need a failing audit log or database. They were walked on 2026-12-01 on PostgreSQL
(binaries built from `d75fe44e0`, TLS `verify-full`) by making the audit table refuse the rows, and
behaved as written below, apart from the CLI wording corrected in section 2. To rehearse them, create a
trigger as the database owner, activate as a project member, and drop it afterwards:

```sql
-- section 2: the audit log refuses the activation's two rows (the owed record is still written)
CREATE FUNCTION rehearse_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
  IF TG_TABLE_NAME = 'pending_audit_events' OR NEW.event_type IN ('role.assigned','break_glass.activated')
  THEN RAISE EXCEPTION 'rehearsal: refused'; END IF; RETURN NEW; END $$;
CREATE TRIGGER rehearse_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION rehearse_refuse();
-- section 3: also refuse the owed record
CREATE TRIGGER rehearse_pending BEFORE INSERT ON pending_audit_events FOR EACH ROW EXECUTE FUNCTION rehearse_refuse();
-- afterwards
DROP TRIGGER rehearse_pending ON pending_audit_events; DROP TRIGGER rehearse_audit ON audit_events; DROP FUNCTION rehearse_refuse();
```

Only on a throwaway database: while the trigger exists nobody can be given a role.

Both sections were also run on 2026-12-02 on SQLite (binaries built from `origin/main`, a live server
on 127.0.0.1, `require_mfa: false` on the throwaway instance, a `project_viewer` member activating).
The same two rehearsals on SQLite, run with `sqlite3` while the server is up:

```sql
CREATE TRIGGER rehearse_audit BEFORE INSERT ON audit_events WHEN NEW.event_type IN ('role.assigned','break_glass.activated') BEGIN SELECT RAISE(ABORT,'rehearsal: refused'); END;
CREATE TRIGGER rehearse_pending BEFORE INSERT ON pending_audit_events BEGIN SELECT RAISE(ABORT,'rehearsal: refused'); END;  -- section 3 only
DROP TRIGGER rehearse_pending; DROP TRIGGER rehearse_audit;
```

**Section 2 observed (fails open for the activation, never unrecorded).** With `rehearse_audit` only,
`keyorix break-glass activate` succeeded (exit 0) and printed the expiry 15 minutes out, with the
`DEGRADED:` line of section 2 under it. `break-glass list` showed `AUDIT` = `DEGRADED`. The server log
carried `SECURITY: failed to persist audit event "role.assigned"`, the same for `break_glass.activated`,
then `SECURITY: break-glass activation 1 is DEGRADED: user 2 self-granted "project_developer" on
project 1 while the audit log refused its rows ... its 2 audit row(s) are owed in pending_audit_events
until the backfill writes them, and its post-activation review is mandatory`.
`keyorix_breakglass_degraded_activations_total` read 1, `pending_audit_events` held the two rows and
the activation was `degraded` with no `audit_settled_at`. `verify-audit --force` (server running)
printed `Verdict: INDETERMINATE`, exit 2, `1 UNSETTLED -- activation ids [1]`. While the trigger was
still there the backfill logged `Owed audit backfill scheduler error: pending audit event 1
(role.assigned): the audit log refused the event`; one minute after `DROP TRIGGER` it logged
`Audit backfill: wrote owed audit event "role.assigned"` and the same for `break_glass.activated`,
`pending_audit_events` was empty, the activation was settled, and `verify-audit` was `VALID`, `Owed
break-glass audit records: none`. The written rows read `... (recorded late: it happened at
2026-12-02T04:30:57Z, when the audit log refused the write)`, and the `break_glass.activated` row starts
`break-glass (DEGRADED: the audit log refused this row at activation; activation 1, short expiry, review
mandatory)`, as quoted above.

**Section 3 observed (fails closed).** With both triggers, the activation was refused, exit 1
(the previous activation had been revoked first, since an active one cannot be renewed):

```
Error: activate break-glass failed: Storage operation failed: emergency access was NOT granted: the audit log refused the activation and it could not be recorded as owed either; the database itself is failing: an operator with host access can restore administrative access offline with 'keyorix-server admin recover-admin' (see docs/operator/break-glass-runbook.md, "Last resort") (HTTP 503)
```

The server logged `SECURITY: break-glass activation REFUSED for user 2 on project 1: the audit log
refused it (...) and the degraded commit with an owed-audit record failed too (...); the database
itself is failing`. No new activation row, no owed row and no new role grant exist afterwards. The CLI
does not print the error code `BreakGlassUnrecordable`, and the HTTP body was not captured in this run
(the gRPC mapping to `Unavailable` naming `recover-admin` is
`TestBreakGlassError_UnrecordableIsUnavailableNamingRecoverAdmin`, `server/grpc/services`). PostgreSQL and
container variants of this SQLite run: pending e2e VM (the 2026-12-01 PostgreSQL walk above stands).

## 1. Normal activation

Turn it on first: add the `break_glass` block of [CONFIGURATION.md](../CONFIGURATION.md#break_glass)
(`enabled: true` and an `emergency_role`) to the config and restart the server. Then give the
install a **second administrator** before anyone relies on it: the activator cannot review their own
activation, and with one administrator `admin validate --posture` reports
`[break-glass-review/explicit] independent review impossible: the install has exactly one administrator`
(exit 1).

```bash
keyorix break-glass activate --project-id 3 --justification "INC-4711: prod DB down, paging on-call"
```

Replace `3` with the project's id (`keyorix project list`). The caller must be a member of the
project and, on an install with `security.require_mfa` (the default), must already have a
second factor: without one the activation is refused with `This deployment requires
multi-factor authentication. Enrol MFA to continue. (HTTP 403)`. Captured in full, exit status 4:

```
Error: activate break-glass failed: This deployment requires multi-factor authentication. Enrol MFA to continue. (HTTP 403) Next step: this server requires multi-factor authentication. Enrol MFA with `keyorix mfa enroll`, then `keyorix mfa activate`, then log in again with `keyorix login` (it prompts for the code).
```

On success the CLI prints:

```
Emergency access activated (id=1): role "project_developer" until 2026-11-22T05:16:38.49165Z.
  "project_developer" is now granted to you on project 1, in addition to the access you already had there.
  It expires automatically; a project administrator can end it early with: keyorix break-glass revoke --project-id 1 --activation-id 1
```

and the server does the following:

- The emergency role is granted at the project scope until `default_ttl` (or the requested
  `ttl`, capped at `max_ttl`). It expires on its own.
- Two audit rows are written **in the same database transaction** as the grant:
  `role.assigned` and `break_glass.activated` (with the justification).
- The project's administrators get a notification "Break-glass emergency access activated".
- The activation must be reviewed by someone other than the activator once it has ended
  (`POST /api/v1/projects/{id}/break-glass/{activationId}/review`, roles.assign on the
  project). Unreviewed past
  `review_window` (72h by default), it is a compliance posture deviation and a repeating
  reminder.

### Listing, revoking, expiry and the counter

The activator's `keyorix break-glass list --project-id 1` shows only their own activations;
a caller with `roles.read` on the project (an administrator) sees all of them:

```
Break-glass activations — project 1:

ID    USER  STATE     ROLE              EXPIRES (UTC)        JUSTIFICATION
1     alice active    project_developer 2026-11-22 05:16:38  INC-4711: prod DB down, paging on-call
```

The activator's own view starts with a different heading line, then the same table:

```
Your break-glass activations — project 1 (only your own; other users' need roles.read):

ID    USER  STATE     ROLE              EXPIRES (UTC)        JUSTIFICATION
1     alice active    project_developer 2026-11-22 05:16:38  INC-4711: prod DB down, paging on-call
```

A project administrator ends an activation early with
`keyorix break-glass revoke --project-id 1 --activation-id 1` (`Revoked break-glass
activation 1 in project 1.`); `list` then shows `revoked` in the STATE column, and an activation
that reaches its expiry shows `expired`.

The audit trail after the activation (`keyorix audit logs --limit 2`, as an administrator; the
grant row is written first, so it has the lower id):

```
ID     TIME (UTC)           ACTOR            KIND      EVENT                 DESCRIPTION
25     2026-11-22 01:16:38  alice            user      break_glass.activated break-glass: user 2 ("alice") self-granted "project_developer" until 2026-11-22T05:16:38Z — INC-4711: prod DB down, paging on-call
24     2026-11-22 01:16:38  alice            user      role.assigned         role 8 ("project_developer") assigned to user 2 ("alice")
```

and after the revocation and the review (`--limit 5`, newest first; the review is the API call
below, made by an administrator other than the activator):

```
ID     TIME (UTC)           ACTOR            KIND      EVENT                 DESCRIPTION
28     2026-11-22 01:16:53  admin            user      break_glass.reviewed  break-glass: activation 1 (user 2, role "project_developer") reviewed
27     2026-11-22 01:16:50  admin            user      break_glass.revoked   break-glass: revoked activation 1 (user 2 ("alice"), role "project_developer") early
26     2026-11-22 01:16:50  admin            user      role.removed          role 8 ("project_developer") removed from user 2 ("alice")
25     2026-11-22 01:16:38  alice            user      break_glass.activated break-glass: user 2 ("alice") self-granted "project_developer" until 2026-11-22T05:16:38Z — INC-4711: prod DB down, paging on-call
24     2026-11-22 01:16:38  alice            user      role.assigned         role 8 ("project_developer") assigned to user 2 ("alice")
```

Replies of the review call, as captured (HTTP status after each):

```
$ curl ... -d '{"note": "..."}' https://127.0.0.1:8082/api/v1/projects/1/break-glass/1/review     # still active
{"code":400,"error":"Error","message":"break-glass: activation still active: Validation error: activation is still active; revoke it or wait for it to expire before reviewing","success":false}   HTTP 400
$ ...                                                                                              # after the revocation, by an administrator
{"data":null,"message":"Break-glass activation reviewed","success":true}   HTTP 200
$ ...                                                                                              # by the activator (a developer on the project)
{"code":403,"error":"Forbidden","message":"Insufficient permissions"}   HTTP 403
```

Revocation and expiry both leave the grant removed. The audit rows are `break_glass.activated` + `role.assigned` on
activation, `break_glass.revoked` + `role.removed` on revocation and `break_glass.reviewed` on review (all in the
trails above); expiry by itself writes no `break_glass.*` row. The review has no CLI command: it is the `curl` call
above, `-d '{"note": "at least ten characters"}'` to `https://HOST/api/v1/projects/1/break-glass/1/review`, which
answers `Break-glass activation reviewed` and refuses an activation that is still active (400) and a caller
without the project's `roles.assign` such as the activator (403).

`keyorix compliance report` shows the count under "Emergency access (break-glass)" as
`  active / total activations : 1 / 1` while the activation is active and `0 / 1` after the revocation; its
`Audit integrity` section read `chain verified : yes (25 chained events)` throughout. The JSON from `GET /api/v1/compliance/posture` carries
`emergency_access.{active_activations, total_activations, unreviewed_activations,
oldest_unreviewed_age_hours, review_window_hours}`; `unreviewed_activations` counts every
unreviewed activation, still active or ended, once it is older than `review_window`, and
every unreviewed degraded activation (section 2) at once.

### Rehearse it: the drill (SQLite and PostgreSQL)

`scripts/drills/break-glass.sh` walks this section against real binaries on a throw-away instance
(shared helpers and variables: [upgrade drill](drill-upgrade.md); backend coverage:
[drill-disaster.md](drill-disaster.md)):

```sh
scripts/drills/break-glass.sh                                                    # SQLite
DRILL_BACKEND=postgres DRILL_PG_DSN_FILE=a.txt scripts/drills/break-glass.sh     # a.txt: URL of an EMPTY database
```

There is **no approval step before the grant**: activation is self-service and immediate, and the
second person's part is the independent review once the grant has ended (the code is guarded on
that premise, `TestBreakGlassActivation_HasNoApproverField`). The drill therefore checks, with a
project member whose role cannot read secrets and a second project administrator, both with MFA:
the member is refused before enrolling a second factor; a 30-second activation makes the same
secret read work (the read is repeated, not inferred from the exit code); `list` shows it
`active` and a review of an active grant is refused (400); with nobody revoking, the read is
denied again after the lifetime and `list` says `expired`; the activator's own review is refused
(403), the second administrator's is accepted (200) and a repeat is refused (400); a 48-hour
request is capped at `break_glass.max_ttl` (1 hour in the drill) and an administrator's revoke
denies the read at once; the audit trail holds `break_glass.activated` (with the justification),
`role.assigned`, `break_glass.revoked`, `role.removed` and `break_glass.reviewed`; the compliance
report counts 0 active of 2 activations; and offline `verify-audit` is VALID. Native run
2026-11-28 (binaries built from the branch): both backends PASSED, about 3 minutes each. Not
covered: the scheduled expiry sweeper (`jit_access_expiry`, opt-in; an expired grant already
stops authorising because the authorisation queries filter on its expiry), degraded mode and the
last-resort refusal of sections 2 and 3 (they need a failing audit table or database), and the
container and Kubernetes variants (pending the e2e VM).

## 2. Degraded mode: the audit log refuses the activation

Emergency access has to work during an incident, and an incident can be the audit
subsystem itself (a full disk, a broken audit table, a stuck lock, or someone making it
refuse writes on purpose). It must also never be unrecorded. So when, and only when, the
activation's audit append fails (an error, a panic, or a chain lock that does not come
within the audit write path's 10-second bound), the server does this instead:

1. In **one** transaction it commits the activation, the role grant, and an **owed-audit
   record** (`pending_audit_events`) of each audit row it could not append. Never one
   without the other.
2. The activation is marked **degraded** and is **short-lived**: it expires after
   `break_glass.degraded_ttl` (default **15 minutes**), or after the lifetime it would have
   had normally if that is shorter. A longer request or setting never lengthens it. It
   cannot be renewed while it is active, as usual.
3. It is **loud**:
   - a server log line at level ERROR starting `SECURITY: break-glass activation <id> is DEGRADED`;
   - the Prometheus counter `keyorix_breakglass_degraded_activations_total` goes up by one;
   - the project's administrators get a notification titled
     "Break-glass activated in DEGRADED mode (audit log unavailable)";
   - administrators (system.write) see a red banner in the web UI, and
     `GET /api/v1/system/info` → `security.break_glass_degraded` shows
     `{unsettled, unreviewed, activation_ids}`; the existing audit-owed banner
     (`security.audit_owed`) counts its owed rows too;
   - the activation carries `"degraded": true` in the API (HTTP and gRPC) and a
     **Degraded · audit owed** badge in the project's break-glass tab.
4. Its post-activation **review is mandatory at once**: a degraded activation is listed as
   a posture deviation (`emergency_access.unreviewed_activations`), in the review reminder
   and in `security.break_glass_degraded` from the moment it exists, with no grace window.

The user who activated sees the shortened expiry in the usual "until ..." line of
`keyorix break-glass activate`, and a line of its own under it: `DEGRADED: the audit log was
refusing writes, so this activation's audit rows are owed (written when the log recovers); it
expires sooner than a normal one and its review is mandatory.` `keyorix break-glass list` has an
`AUDIT` column that reads `DEGRADED` for such an activation (`-` for the others), with a legend under
the table. The marker is also `"degraded": true` on the activation in the API
(`GET /api/v1/projects/{id}/break-glass`) and the web badge; the log line, notification and
banner above are what tell an operator. After the backfill the audit row reads `break-glass
(DEGRADED: the audit log refused this row at activation; activation <id>, short expiry, review
mandatory): ... (recorded late: it happened at <original time>, when the audit log refused the write)`.

### What an operator should do

1. Treat the alert as two incidents: the one the user is handling, and the audit log.
   Check the server log for the `SECURITY: failed to persist audit event` lines that
   preceded it, the database's free disk space and health, and `audit_events` triggers or
   permissions nobody should have changed.
2. Fix the audit log. Nothing else is needed for the record: the **owed-audit backfill**
   (`audit_owed_backfill`, every minute, one replica at a time) writes each owed row into
   the hash chain as soon as the audit log accepts writes again:
   - in the order they were owed;
   - with their **original event time** (the moment of activation, not of the backfill),
     and a description that says they were recorded late;
   - exactly once (the claim of the owed record and the append share a transaction);
   - and in the same transaction as the activation's last owed row, the activation is
     marked **settled** (`audit_settled_at`).
   The server log says `Audit backfill: wrote owed audit event ...` for each row.
3. Review the activation (someone other than the activator), as for any activation. The
   banner goes away when every degraded activation is both settled and reviewed.
4. Confirm with the offline verifier (an admin command: with a server running on the same
   database it refuses with `appears to be using this database ... stop it first` and exit
   code 3, so stop the server first, or add `--force` if you accept the race):

   ```bash
   keyorix-server admin verify-audit --config ./keyorix.yaml
   ```

   While any degraded activation is unsettled the report says, under
   "Owed break-glass audit records", `N UNSETTLED -- activation ids [...]`, and the
   verdict is **INDETERMINATE** (exit code 2): the chain is intact but known to be missing
   those rows. When they are settled the section says `none` and the verdict is VALID
   again. On a database the verifier's role cannot read `break_glass_activations` from,
   the section says NOT CHECKED and the "does NOT prove" list says so. For any other
   BROKEN or INDETERMINATE verdict, see `docs/operator/audit-chain-break-runbook.md`.

An unsettled degraded activation is never removed by `data_retention.break_glass_days`.

### Watching the queue: how old is the oldest owed row

The owed rows (every owed revocation, not only break-glass) sit in `pending_audit_events`
until the backfill writes them. Three series on the authenticated
`GET /api/v1/admin/scheduler-metrics` (the `keyorix-protected` scrape job) show it; the
shipped rules are in `deploy/observability/prometheus-alerts.yaml`:

| Series | Normal | Alert |
|---|---|---|
| `keyorix_audit_owed_pending` (count) | 0 | `KeyorixAuditOwedPending`: above 0 for 10 minutes |
| `keyorix_audit_owed_oldest_pending_age_seconds` | 0 | `KeyorixAuditOwedOldestPendingWarn` above 1 hour, `KeyorixAuditOwedOldestPendingCritical` above 24 hours (both for 5 minutes; thresholds are the numbers in each rule's `expr`, see `deploy/observability/README.md`) |
| `keyorix_audit_owed_metric_scrape_errors_total` | flat | `KeyorixAuditOwedMetricUnreadable`: increasing for 15 minutes |

The count says rows exist; only the age tells a row that is delayed (minutes, the backfill is
catching up) from one that is stuck (hours, nothing is bringing it in), so a delayed row cannot
quietly become one that never arrives. Each alert has a section in
`deploy/observability/runbook.md`.

During an audit outage the database is often the thing that is down. The two gauges read the
database when scraped, with a 3-second bound, and answer **NaN, never 0 and never their last
value**, when they cannot: `KeyorixAuditOwedPending` and the age alerts then cannot fire, which is
why `KeyorixAuditOwedMetricUnreadable` watches the scrape-error counter instead. If it fires, you
are blind to the queue; restore the database, then look at the age at once. The age read is one
index lookup on `pending_audit_events.created_at` and takes no lock, so it cannot slow the
backfill. A replica whose clock is ahead of the one that wrote the oldest row reads as age 0 for
that row, not negative.

### Settling by hand (mixed-version upgrade only)

During a rolling upgrade from a version without degraded mode, an older replica's
backfill can write a degraded activation's owed rows without marking the activation
settled (it does not know the column). The rows are in the chain; only the marker is
missing, so verify-audit keeps listing the activation. Nothing else clears it, on
purpose: a marker that set itself whenever the owed records disappeared would also hide
records deleted by someone covering their tracks. Confirm, then set it:

1. `keyorix audit logs --limit 50` (or the web audit log): find the `break_glass.activated`
   row whose description says `DEGRADED ... activation <id>` and `recorded late`, and its
   `role.assigned` row.
2. Check that no owed record is left for it:
   `SELECT count(*) FROM pending_audit_events WHERE break_glass_activation_id = <id>;` → 0.
3. `UPDATE break_glass_activations SET audit_settled_at = CURRENT_TIMESTAMP WHERE id = <id> AND degraded AND audit_settled_at IS NULL;`
   (SQLite: `degraded = 1`). Do this with the server stopped on SQLite.

## 3. Last resort: when even the owed record cannot be written

If the audit log refuses the activation **and** the database cannot store the owed-audit
record either, nothing is granted. The user gets:

- HTTP **503**, error code `BreakGlassUnrecordable` (gRPC: `Unavailable`), with a message
  that the database itself is failing and names `keyorix-server admin recover-admin`;
- the server logs `SECURITY: break-glass activation REFUSED ...` at level ERROR with both
  causes.

At that point the database is broken, not just the audit log, and break-glass cannot work
without giving up the "never unrecorded" rule. The way back in is offline, on the host,
with exclusive access to the database:

```bash
keyorix-server admin recover-admin --user admin@example.com --recovery-key - --config ./keyorix.yaml
```

See `docs/operator/j5-lost-admin.md` for the full procedure (it needs the recovery key you
generated in advance; every use is written to the audit trail as `admin.recover_admin` and
notifies every current admin). Fix the database
first (disk, permissions, storage health): the server cannot record anything until then.

## 4. Configuration

| key | default | meaning |
|---|---|---|
| `break_glass.enabled` | `false` | turn self-service emergency access on |
| `break_glass.emergency_role` | | the contained role granted (no `roles.assign`) |
| `break_glass.default_ttl` | `4h` | lifetime when none is requested |
| `break_glass.max_ttl` | `24h` | ceiling on a requested lifetime |
| `break_glass.review_window` | `72h` | unreviewed longer than this: posture deviation |
| `break_glass.degraded_ttl` | `15m` | lifetime of a degraded activation; never longer than the normal lifetime of the same request |
