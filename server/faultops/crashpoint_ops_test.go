package faultops

// crashpoint_ops_test.go: the enumerated operations and their recovery
// invariants (CRASHPOINT-1). One TestCrashpoint_* per operation; the planted
// red proof is in crashpoint_redproof_test.go.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/encryption"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
)

const cpPass = "crashpoint-fixture-passphrase"

func cpEncConfig() *config.EncryptionConfig {
	return &config.EncryptionConfig{Enabled: true, DEKPath: "dek.key", SaltPath: "kek.salt"}
}

func cpNewKeyDir(t *testing.T) (*encryption.Service, string) {
	t.Helper()
	dir := cpMustMkdir(t, filepath.Join(t.TempDir(), "keys"))
	svc := encryption.NewService(cpEncConfig(), dir)
	if err := svc.Initialize(cpPass); err != nil {
		t.Fatalf("encryption Initialize: %v", err)
	}
	t.Cleanup(svc.Shutdown)
	return svc, dir
}

// cpChain is the audit-chain invariant every operation shares: the chain on the
// recovered store verifies end to end. It returns the chained event count.
func cpChain(ctx context.Context, ls *store.LocalStorage) (int, []string) {
	v, err := ls.VerifyAuditChain(ctx, nil)
	if err != nil {
		return 0, []string{"VerifyAuditChain errored: " + err.Error()}
	}
	if !v.Valid {
		return int(v.ChainedEvents), []string{"audit chain does not verify: " + v.Reason}
	}
	return int(v.ChainedEvents), nil
}

// ---- operation 1: audit append (row + chain head) --------------------------

type cpAuditSetup struct{ base int }

var cpAuditOp = cpOp{
	name: "audit-append",
	setup: func(t *testing.T, w *cpWorld) any {
		ctx := context.Background()
		for i := range 2 {
			if err := w.ls.LogAuditEvent(ctx, &models.AuditEvent{EventType: "crashpoint.seed", Description: fmt.Sprintf("seed %d", i), EventTime: time.Now().UTC()}); err != nil {
				t.Fatal(err)
			}
		}
		n, viol := cpChain(ctx, w.ls)
		if len(viol) > 0 {
			t.Fatalf("setup chain: %v", viol)
		}
		return &cpAuditSetup{base: n}
	},
	run: func(t *testing.T, w *cpWorld, _ any) {
		ctx := context.Background()
		for i := range 3 {
			if err := w.ls.LogAuditEvent(ctx, &models.AuditEvent{EventType: "crashpoint.append", Description: fmt.Sprintf("append %d", i), EventTime: time.Now().UTC()}); err != nil {
				t.Fatal(err)
			}
		}
	},
	check: func(t *testing.T, ctx context.Context, s any, _ string, ls *store.LocalStorage) (int, []string) {
		n, viol := cpChain(ctx, ls)
		base := s.(*cpAuditSetup).base
		if n < base {
			viol = append(viol, fmt.Sprintf("chain lost committed events: %d < %d", n, base))
		}
		// A row without its chain head advance (or the reverse) shows as a chain break
		// or a head mismatch: VerifyAuditChain walks the rows and checks the head.
		return n, viol
	},
	final: func(s any) int { return s.(*cpAuditSetup).base + 3 },
}

func TestCrashpoint_AuditAppend(t *testing.T) {
	op := cpAuditOp
	res := cpEnumerate(t, op)
	cpReport(t, op.name, res)
	cpAssertClean(t, op.name, res)
}

// ---- operation 2: secret version create ------------------------------------

type cpSecretSetup struct {
	svc    *encryption.Service
	keyDir string
	// want[name] = values of version 1..n in order.
	want map[string][]string
}

func cpSecretWorldSetup(t *testing.T, w *cpWorld, withKeys bool) *cpSecretSetup {
	svc, dir := cpNewKeyDir(t)
	w.core.SetSecretValueEncryptor(svc)
	if !w.core.SecretValueEncryptionActive() {
		t.Fatal("secret value encryption did not activate")
	}
	return &cpSecretSetup{svc: svc, keyDir: dir, want: map[string][]string{}}
}

func cpCreateSecret(t *testing.T, w *cpWorld, s *cpSecretSetup, name, val string) uint {
	t.Helper()
	n, err := w.core.CreateSecret(context.Background(), &core.CreateSecretRequest{
		Name: name, Value: []byte(val), ProjectID: 1, EnvironmentID: 1, Type: "generic", CreatedBy: "cpadmin",
	})
	if err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	s.want[name] = append(s.want[name], val)
	return n.ID
}

// cpSecretsInvariant: every live secret has contiguous versions 1..m, no node has
// zero versions, and version n opens (through the real read path, with the key set
// of the image) to exactly the n-th value the operation wrote: no version is
// readable that was never committed, none is undecryptable.
func cpSecretsInvariant(ctx context.Context, s *cpSecretSetup, svc *encryption.Service, ls *store.LocalStorage) (versions int, viol []string) {
	c := core.NewKeyorixCore(ls)
	c.SetSecretValueEncryptor(svc)
	var nodes []models.SecretNode
	if err := ls.DB().Where("is_secret = ?", true).Find(&nodes).Error; err != nil {
		return 0, []string{"list secret nodes: " + err.Error()}
	}
	for _, n := range nodes {
		vs, err := ls.GetSecretVersions(ctx, n.ID)
		if err != nil {
			viol = append(viol, fmt.Sprintf("secret %q: list versions: %v", n.Name, err))
			continue
		}
		if len(vs) == 0 {
			viol = append(viol, fmt.Sprintf("secret %q exists with no committed version (a visible secret nobody can read)", n.Name))
			continue
		}
		sort.Slice(vs, func(i, j int) bool { return vs[i].VersionNumber < vs[j].VersionNumber })
		want := s.want[n.Name]
		for i, v := range vs {
			versions++
			if v.VersionNumber != i+1 {
				viol = append(viol, fmt.Sprintf("secret %q: version numbers not contiguous (%d at position %d)", n.Name, v.VersionNumber, i+1))
			}
			if i >= len(want) {
				viol = append(viol, fmt.Sprintf("secret %q: version %d exists but the operation never wrote that many", n.Name, v.VersionNumber))
				continue
			}
			got, err := c.GetSecretValueByVersion(ctx, n.ID, v.VersionNumber)
			if err != nil {
				viol = append(viol, fmt.Sprintf("secret %q version %d is not readable: %v", n.Name, v.VersionNumber, err))
			} else if string(got) != want[i] {
				viol = append(viol, fmt.Sprintf("secret %q version %d reads a value other than the one committed for it", n.Name, v.VersionNumber))
			}
		}
		if _, err := c.GetSecretValue(ctx, n.ID); err != nil {
			viol = append(viol, fmt.Sprintf("secret %q: latest value unreadable: %v", n.Name, err))
		}
	}
	return versions, viol
}

func cpSecretVersionOp() cpOp {
	return cpOp{
		name: "secret-version-create",
		setup: func(t *testing.T, w *cpWorld) any {
			return cpSecretWorldSetup(t, w, false)
		},
		keyDir: func(s any) string { return s.(*cpSecretSetup).keyDir },
		run: func(t *testing.T, w *cpWorld, st any) {
			s := st.(*cpSecretSetup)
			id := cpCreateSecret(t, w, s, "cpsecret", "value-one")
			for _, v := range []string{"value-two", "value-three"} {
				if _, err := w.core.UpdateSecret(context.Background(), &core.UpdateSecretRequest{ID: id, Value: []byte(v), UpdatedBy: "cpadmin"}); err != nil {
					t.Fatalf("UpdateSecret: %v", err)
				}
				s.want["cpsecret"] = append(s.want["cpsecret"], v)
			}
		},
		check: func(t *testing.T, ctx context.Context, st any, _ string, ls *store.LocalStorage) (int, []string) {
			s := st.(*cpSecretSetup)
			n, viol := cpSecretsInvariant(ctx, s, s.svc, ls)
			if _, cv := cpChain(ctx, ls); len(cv) > 0 {
				viol = append(viol, cv...)
			}
			return n, viol
		},
		wantFinal: 3,
	}
}

func TestCrashpoint_SecretVersionCreate(t *testing.T) {
	op := cpSecretVersionOp()
	res := cpEnumerate(t, op)
	cpReport(t, op.name, res)
	cpAssertClean(t, op.name, res)
}

// ---- operation 3: job claim (owed audit row: claim + append) ---------------

type cpJobSetup struct{ markers []string }

func cpJobOp() cpOp {
	return cpOp{
		name: "pending-audit-claim",
		setup: func(t *testing.T, w *cpWorld) any {
			s := &cpJobSetup{}
			ctx := context.Background()
			for i := range 3 {
				marker := fmt.Sprintf("cp-owed-%d", i)
				ev, _ := json.Marshal(&models.AuditEvent{EventType: "crashpoint.owed", Description: marker, EventTime: time.Now().UTC()})
				if err := w.ls.CreatePendingAuditEvent(ctx, &models.PendingAuditEvent{EventType: "crashpoint.owed", Event: string(ev)}); err != nil {
					t.Fatal(err)
				}
				s.markers = append(s.markers, marker)
			}
			return s
		},
		run: func(t *testing.T, w *cpWorld, _ any) {
			n, err := w.core.BackfillPendingAuditEvents(context.Background())
			if err != nil || n != 3 {
				t.Fatalf("BackfillPendingAuditEvents: n=%d err=%v", n, err)
			}
		},
		check: func(t *testing.T, ctx context.Context, st any, _ string, ls *store.LocalStorage) (int, []string) {
			written, viol := cpJobsInvariant(ctx, st.(*cpJobSetup).markers, ls)
			if _, cv := cpChain(ctx, ls); len(cv) > 0 {
				viol = append(viol, cv...)
			}
			return written, viol
		},
		wantFinal: 3,
	}
}

func TestCrashpoint_PendingAuditClaim(t *testing.T) {
	op := cpJobOp()
	res := cpEnumerate(t, op)
	cpReport(t, op.name, res)
	cpAssertClean(t, op.name, res)
}

// cpJobsInvariant: every owed job (marker) is exactly one of still-pending or
// written once. Neither is a lost job, both or twice is a doubled one.
func cpJobsInvariant(ctx context.Context, markers []string, ls *store.LocalStorage) (written int, viol []string) {
	var pending []models.PendingAuditEvent
	if err := ls.DB().Find(&pending).Error; err != nil {
		return 0, []string{"list pending: " + err.Error()}
	}
	pend := map[string]int{}
	for _, p := range pending {
		var ev models.AuditEvent
		if json.Unmarshal([]byte(p.Event), &ev) == nil {
			pend[ev.Description]++
		}
	}
	for _, m := range markers {
		var rows []models.AuditEvent
		if err := ls.DB().Where("event_type = ? AND description LIKE ?", "crashpoint.owed", m+"%").Find(&rows).Error; err != nil {
			return 0, []string{"list audit: " + err.Error()}
		}
		switch {
		case len(rows) > 1:
			viol = append(viol, fmt.Sprintf("job %s written %d times (doubled)", m, len(rows)))
		case len(rows) == 0 && pend[m] == 0:
			viol = append(viol, fmt.Sprintf("job %s is neither pending nor written (lost)", m))
		case len(rows) == 1 && pend[m] > 0:
			viol = append(viol, fmt.Sprintf("job %s is both written and still pending (will double)", m))
		}
		written += len(rows)
	}
	return written, viol
}

// cpBootKeys boots the key set of an image exactly as server/boot_encryption.go
// does (key-set reconcile, redo-marker recovery, Initialize, DEK epoch guard). A
// non-empty refusal means the boot refused.
func cpBootKeys(imgKeys string, ls *store.LocalStorage) (*encryption.Service, string) {
	boot := encryption.NewService(cpEncConfig(), imgKeys)
	if err := boot.AcquireExclusiveKeyLock(); err != nil {
		boot.Shutdown()
		return nil, "boot: key lock: " + err.Error()
	}
	for _, step := range []struct {
		name string
		do   func() error
	}{
		{"ReconcileKeySet", boot.ReconcileKeySet},
		{"RecoverInterruptedRotation", func() error { return boot.RecoverInterruptedRotation(ls.DB()) }},
		{"Initialize", func() error { return boot.Initialize(cpPass) }},
		{"DEK epoch guard", func() error { return boot.StartDEKEpochGuard(ls.DB(), func() {}) }},
	} {
		if err := step.do(); err != nil {
			boot.Shutdown()
			return nil, "boot refuses: " + step.name + ": " + err.Error()
		}
	}
	return boot, ""
}

// ---- operation 4: DEK rotation with sweep (epoch change) -------------------

type cpDEKSetup struct {
	cpSecretSetup
	oldFP string
}

func cpDEKOp() cpOp {
	return cpOp{
		name: "dek-rotation-sweep",
		setup: func(t *testing.T, w *cpWorld) any {
			base := cpSecretWorldSetup(t, w, true)
			cpCreateSecret(t, w, base, "cpsecret", "dek-value-one")
			cpCreateSecret(t, w, base, "cpsecret2", "dek-value-two")
			fp, err := base.svc.DEKFingerprint()
			if err != nil {
				t.Fatalf("DEKFingerprint: %v", err)
			}
			return &cpDEKSetup{cpSecretSetup: *base, oldFP: fp}
		},
		keyDir: func(s any) string { return s.(*cpDEKSetup).keyDir },
		run: func(t *testing.T, w *cpWorld, st any) {
			s := st.(*cpDEKSetup)
			// the rotation runs as the rotate CLI does: its own service on the key
			// directory, with the server stopped (exclusive key lock)
			s.svc.Shutdown()
			rot := encryption.NewService(cpEncConfig(), s.keyDir)
			if err := rot.Initialize(cpPass); err != nil {
				t.Fatalf("rotate: Initialize: %v", err)
			}
			defer rot.Shutdown()
			if _, err := rot.RotateDEKWithSweep(cpPass, w.ls.DB()); err != nil {
				t.Fatalf("RotateDEKWithSweep: %v", err)
			}
		},
		check: func(t *testing.T, ctx context.Context, st any, imgKeys string, ls *store.LocalStorage) (int, []string) {
			s := st.(*cpDEKSetup)
			boot, refusal := cpBootKeys(imgKeys, ls)
			if refusal != "" {
				return 0, []string{refusal}
			}
			defer boot.Shutdown()
			_, viol := cpSecretsInvariant(ctx, &s.cpSecretSetup, boot, ls)
			fp, err := boot.DEKFingerprint()
			progress := 0
			if err == nil && fp != s.oldFP {
				progress = 1
			}
			if _, cv := cpChain(ctx, ls); len(cv) > 0 {
				viol = append(viol, cv...)
			}
			return progress, viol
		},
		wantFinal: 1,
	}
}

func TestCrashpoint_DEKRotationSweep(t *testing.T) {
	op := cpDEKOp()
	res := cpEnumerate(t, op)
	cpReport(t, op.name, res)
	cpAssertClean(t, op.name, res)
}

// cpAssertClean fails on any violation or boot refusal. A finding on main is
// classified in docs/fuzzing/crashpoint.md and the private report before this is
// relaxed; nothing is relaxed here by default.
func cpAssertClean(t *testing.T, name string, res cpResult) {
	t.Helper()
	for k, v := range res.Violations {
		t.Errorf("%s: crash after call %d: %v", name, k, v)
	}
	for k, v := range res.Refused {
		t.Errorf("%s: crash after call %d: boot refused: %s", name, k, v)
	}
}

var _ = os.Getenv
