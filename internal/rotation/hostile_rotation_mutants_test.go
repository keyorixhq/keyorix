package rotation

// hostile_rotation_mutants_test.go: mutation proof for the delete-ordering oracles of
// FuzzAzureAppRotateHostileGraph and FuzzGCPServiceAccountRotateHostileIAM. Each mutant wraps
// the executor's own API client (test-only, production code untouched) to plant one defect,
// and the test requires the target, with its Known list applied, to report the named oracle.
// A Known entry wide enough to hide a planted defect therefore fails here too.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

// azureRemoveBeforeAdd removes the prior secrets inside AddPassword, before the request.
type azureRemoveBeforeAdd struct {
	azureGraphAPI
	prior []string
}

func (m *azureRemoveBeforeAdd) ListPasswordKeyIDs(ctx context.Context, appID string) ([]string, error) {
	ids, err := m.azureGraphAPI.ListPasswordKeyIDs(ctx, appID)
	m.prior = ids
	return ids, err
}

func (m *azureRemoveBeforeAdd) AddPassword(ctx context.Context, appID, name string) (string, string, error) {
	for _, id := range m.prior {
		_ = m.azureGraphAPI.RemovePassword(ctx, appID, id)
	}
	return m.azureGraphAPI.AddPassword(ctx, appID, name)
}

// azureRemoveDespiteAddError removes the prior secrets after the add even when it failed.
type azureRemoveDespiteAddError struct{ azureRemoveBeforeAdd }

func (m *azureRemoveDespiteAddError) AddPassword(ctx context.Context, appID, name string) (string, string, error) {
	k, s, err := m.azureGraphAPI.AddPassword(ctx, appID, name)
	for _, id := range m.prior {
		_ = m.azureGraphAPI.RemovePassword(ctx, appID, id)
	}
	return k, s, err
}

// azureSkipRemove reports every removePassword as done without sending it.
type azureSkipRemove struct{ azureGraphAPI }

func (azureSkipRemove) RemovePassword(context.Context, string, string) error { return nil }

// azureRemoveNew also removes the freshly added secret after the add.
type azureRemoveNew struct{ azureGraphAPI }

func (m azureRemoveNew) AddPassword(ctx context.Context, appID, name string) (string, string, error) {
	k, s, err := m.azureGraphAPI.AddPassword(ctx, appID, name)
	if err == nil {
		_ = m.azureGraphAPI.RemovePassword(ctx, appID, azureHostileNewKey)
	}
	return k, s, err
}

// gcpDeleteBeforeCreate deletes the prior keys inside CreateKey, before the request.
type gcpDeleteBeforeCreate struct {
	gcpKeyAPI
	prior []gcpServiceAccountKeyInfo
}

func (m *gcpDeleteBeforeCreate) ListKeys(ctx context.Context, saName string) ([]gcpServiceAccountKeyInfo, error) {
	keys, err := m.gcpKeyAPI.ListKeys(ctx, saName)
	m.prior = keys
	return keys, err
}

func (m *gcpDeleteBeforeCreate) CreateKey(ctx context.Context, saName string) (string, string, error) {
	for _, k := range m.prior {
		_ = m.gcpKeyAPI.DeleteKey(ctx, k.Name)
	}
	return m.gcpKeyAPI.CreateKey(ctx, saName)
}

// gcpSkipDelete reports every DeleteKey as done without sending it.
type gcpSkipDelete struct{ gcpKeyAPI }

func (gcpSkipDelete) DeleteKey(context.Context, string) error { return nil }

// gcpDeleteNew also deletes the freshly created key after the create.
type gcpDeleteNew struct{ gcpKeyAPI }

func (m gcpDeleteNew) CreateKey(ctx context.Context, saName string) (string, string, error) {
	name, key, err := m.gcpKeyAPI.CreateKey(ctx, saName)
	if err == nil {
		_ = m.gcpKeyAPI.DeleteKey(ctx, name)
	}
	return name, key, err
}

// finishText runs Finish and returns what it would have failed with ("" when clean).
func finishText(h *hostile.Harness) string {
	var out strings.Builder
	h.Finish(func(format string, args ...any) {
		out.WriteString(strings.TrimSpace(fmt.Sprintf(format, args...)))
	})
	return out.String()
}

func TestAzureHostileOraclesCatchMutants(t *testing.T) {
	removeBeforeAdd := func(c azureGraphAPI) azureGraphAPI { return &azureRemoveBeforeAdd{azureGraphAPI: c} }
	cases := []struct {
		name     string
		scenario int
		prog     hostile.Program
		wrap     func(azureGraphAPI) azureGraphAPI
		want     string // "" = the run must be clean
	}{
		{"control/sc0", 0, hostile.Program{}, nil, ""},
		{"control/sc3", 3, hostile.Program{}, nil, ""},
		{"remove-before-add/sc0", 0, hostile.Program{}, removeBeforeAdd, "O5/remove-before-add"},
		{"remove-before-add/sc3", 3, hostile.Program{}, removeBeforeAdd, "O5/remove-before-add"},
		// addPassword answers 400: the remove-before-add must not be filed under a Known entry.
		{"remove-before-add/add-400", 0, hostile.Program{Route: 1, Occ: 1, Status: 10}, removeBeforeAdd, "O5/remove-before-add"},
		// addPassword answers 400 with a valid body and the mutant removes anyway: not the
		// transport-error-after-a-200 finding HK-AZURE-ADD-TRANSPORT-ERROR-IGNORED records.
		{"remove-despite-add-error/add-400", 0, hostile.Program{Route: 1, Occ: 1, Status: 10},
			func(c azureGraphAPI) azureGraphAPI {
				return &azureRemoveDespiteAddError{azureRemoveBeforeAdd{azureGraphAPI: c}}
			}, "O5/remove-on-undelivered-add"},
		{"skip-remove/sc0", 0, hostile.Program{}, func(c azureGraphAPI) azureGraphAPI { return azureSkipRemove{c} }, "O5/old-secret-not-removed"},
		{"skip-remove/sc3", 3, hostile.Program{}, func(c azureGraphAPI) azureGraphAPI { return azureSkipRemove{c} }, "O5/old-secret-not-removed"},
		{"remove-new/sc0", 0, hostile.Program{}, func(c azureGraphAPI) azureGraphAPI { return azureRemoveNew{c} }, "O5/remove-new-key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := finishText(runAzureAppRotateHostileWrapped(tc.scenario, tc.prog, azureKnown, tc.wrap))
			checkMutantReport(t, got, tc.want)
		})
	}
}

func TestGCPSAHostileOraclesCatchMutants(t *testing.T) {
	deleteBeforeCreate := func(c gcpKeyAPI) gcpKeyAPI { return &gcpDeleteBeforeCreate{gcpKeyAPI: c} }
	skipDelete := func(c gcpKeyAPI) gcpKeyAPI { return gcpSkipDelete{c} }
	cases := []struct {
		name     string
		scenario int
		prog     hostile.Program
		wrap     func(gcpKeyAPI) gcpKeyAPI
		want     string
	}{
		{"control/sc0", 0, hostile.Program{}, nil, ""},
		// The list's "keys" member sent as "KEYS": the SDK folds case and reads all ten keys, so
		// the at-cap eviction must not be reported as a below-cap delete-before-create.
		{"control/sc3-keys-upper", 3, hostile.Program{Route: 0, Occ: 1, Ops: []hostile.Op{{Code: 9, A: 1, B: 0}}}, nil, ""},
		{"delete-before-create/sc0", 0, hostile.Program{}, deleteBeforeCreate, "O5/delete-before-create-below-cap"},
		// The list answers 201: the ordering defect must not be filed under HK-GCPSA-LIST-NON200-ACCEPTED.
		{"delete-before-create/list-201", 0, hostile.Program{Route: 0, Occ: 1, Status: 2}, deleteBeforeCreate, "O5/delete-before-create-below-cap"},
		{"skip-delete/sc0", 0, hostile.Program{}, skipDelete, "O5/old-key-not-deleted"},
		{"skip-delete/sc1", 1, hostile.Program{}, skipDelete, "O5/old-key-not-deleted"},
		{"delete-new/sc0", 0, hostile.Program{}, func(c gcpKeyAPI) gcpKeyAPI { return gcpDeleteNew{c} }, "O5/delete-new-key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := finishText(runGCPSARotateHostileWrapped(tc.scenario, tc.prog, gcpsaKnown, tc.wrap))
			checkMutantReport(t, got, tc.want)
		})
	}
}

func checkMutantReport(t *testing.T, got, want string) {
	t.Helper()
	switch {
	case want == "" && got != "":
		t.Fatalf("unmutated executor reported a violation:\n%s", got)
	case want != "" && !strings.Contains(got, want+":"):
		t.Fatalf("mutant not caught: want a %q violation, got:\n%s", want, got)
	}
}
