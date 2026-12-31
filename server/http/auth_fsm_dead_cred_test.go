package http

// auth_fsm_dead_cred_test.go -- CORE-TESTS-TAILS-DEC31-2 item 1: the learner's
// blind spot for a dead credential.
//
// The learner's alphabet has no cache-expire, and the driver used to forget a
// credential once the jar dropped it (logout) or the PAT was revoked. So the
// only evidence that a logout or a revoke reached storage was the 10 s
// negative-cache tombstone the handler writes itself: a revoke that never
// reached storage answered exactly like one that did. The check below runs a
// word, lets the tombstones run out (cache-expire) and presents every
// credential that died on the way (use-dead); each must still be refused.
// Two planted mutants (a PAT revoke and a session delete that report success
// but leave the row alive) must be caught by it, and must NOT be caught by the
// observations the learner makes without the step.

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// authFSMDeadWords end a credential in every way the driver records: logout,
// logout after a rotation, a PAT revoke, a revoke followed by a new PAT.
var authFSMDeadWords = []string{
	"login-ok mfa-ok logout",
	"login-ok mfa-ok refresh logout",
	"login-ok mfa-ok pat-create pat-revoke",
	"login-ok mfa-ok pat-create pat-revoke pat-create",
	"login-ok mfa-ok pat-create use-pat pat-revoke use-pat",
}

// authFSMDeadMutant is a planted defect applied to every per-query database.
type authFSMDeadMutant struct {
	name  string
	apply func(tb testing.TB, db *gorm.DB)
}

func authFSMTableOf(tb testing.TB, db *gorm.DB, model any) (string, []string) {
	tb.Helper()
	st := &gorm.Statement{DB: db}
	if err := st.Parse(model); err != nil {
		tb.Fatalf("parse %T: %v", model, err)
	}
	return st.Schema.Table, st.Schema.DBNames
}

func authFSMExec(tb testing.TB, db *gorm.DB, sql string) {
	tb.Helper()
	if err := db.Exec(sql).Error; err != nil {
		tb.Fatalf("plant mutant: %v\n%s", err, sql)
	}
}

// authFSMDeadMutants: the storage statement succeeds (rows affected is 1, the
// handler answers 2xx) and a trigger then undoes it, which is what a revoke or
// a delete that "does not reach storage" looks like from above. SQLite's
// recursive_triggers is off, so the undo does not re-fire the trigger.
func authFSMDeadMutants() []authFSMDeadMutant {
	return []authFSMDeadMutant{
		{"pat-revoke-not-stored", func(tb testing.TB, db *gorm.DB) {
			table, _ := authFSMTableOf(tb, db, &models.PersonalAccessToken{})
			authFSMExec(tb, db, fmt.Sprintf(
				"CREATE TRIGGER kx_mut_pat_revoke AFTER UPDATE OF revoked ON %[1]s WHEN NEW.revoked = 1 "+
					"BEGIN UPDATE %[1]s SET revoked = 0 WHERE id = NEW.id; END", table))
		}},
		{"session-delete-not-stored", func(tb testing.TB, db *gorm.DB) {
			table, cols := authFSMTableOf(tb, db, &models.Session{})
			olds := make([]string, len(cols))
			for i, c := range cols {
				olds[i] = "OLD." + c
			}
			authFSMExec(tb, db, fmt.Sprintf(
				"CREATE TRIGGER kx_mut_session_delete AFTER DELETE ON %s BEGIN INSERT INTO %s (%s) VALUES (%s); END",
				table, table, strings.Join(cols, ", "), strings.Join(olds, ", ")))
		}},
	}
}

// authFSMDeadRun runs one word, then cache-expire, then use-dead on a fresh
// server. It returns the use-dead observation and the plain per-symbol
// observations of the word itself (what the learner sees).
func authFSMDeadRun(t *testing.T, tpl *fsmTemplate, t0 time.Time, word string) (dead string, learnerView string) {
	t.Helper()
	w, err := mealy.ParseWord(authFSMInputs, word)
	if err != nil {
		t.Fatal(err)
	}
	cl := newFSMClient(t, tpl, t0)
	defer cl.closeDB()
	outs := make([]string, 0, len(w))
	for _, a := range w {
		outs = append(outs, cl.step(authFSMInputs[a]))
	}
	cl.step(symCacheExpire)
	return cl.step(symUseDead), strings.Join(outs, " | ")
}

// authFSMDeadViolations returns one line per word whose dead credential was
// accepted after the cache-expiry, and the number of words that killed a credential.
func authFSMDeadViolations(t *testing.T, tpl *fsmTemplate, t0 time.Time) (violations []string, killed int) {
	t.Helper()
	for _, word := range authFSMDeadWords {
		dead, _ := authFSMDeadRun(t, tpl, t0, word)
		if dead == "none" {
			continue
		}
		killed++
		if strings.Contains(dead, "2xx") {
			violations = append(violations, fmt.Sprintf("%q: after cache-expire a dead credential is accepted: %s", word, dead))
		}
	}
	return violations, killed
}

func TestAuthFSM_DeadCredentialsStayDead(t *testing.T) {
	tpl, t0 := fsmSetup(t)
	violations, killed := authFSMDeadViolations(t, tpl, t0)
	if killed != len(authFSMDeadWords) {
		t.Fatalf("only %d of %d words ended a credential: the driver stopped recording dead credentials, the check is vacuous", killed, len(authFSMDeadWords))
	}
	for _, v := range violations {
		t.Error(v)
	}
}

// TestAuthFSM_DeadCredentialMutantsKilled: each planted mutant is caught by
// use-dead after cache-expire, and the same mutant is invisible to the
// observations the learner makes of the word without the step (the blind spot).
func TestAuthFSM_DeadCredentialMutantsKilled(t *testing.T) {
	clean, t0 := fsmSetup(t)
	for _, m := range authFSMDeadMutants() {
		t.Run(m.name, func(t *testing.T) {
			mut := *clean
			mut.mutate = m.apply
			violations, _ := authFSMDeadViolations(t, &mut, t0)
			if len(violations) == 0 {
				t.Fatalf("mutant %s survived the dead-credential check", m.name)
			}
			for _, word := range authFSMDeadWords {
				_, want := authFSMDeadRun(t, clean, t0, word)
				_, got := authFSMDeadRun(t, &mut, t0, word)
				if want != got {
					t.Errorf("mutant %s is visible to the learner's own view of %q, so the blind-spot premise no longer holds:\n clean: %s\n mutant: %s", m.name, word, want, got)
				}
			}
			t.Logf("mutant %s killed by %d word(s): %s", m.name, len(violations), violations[0])
		})
	}
}
