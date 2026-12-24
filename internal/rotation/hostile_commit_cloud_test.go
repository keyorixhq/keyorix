//go:build !nogcp

package rotation

// hostile_commit_cloud_test.go: INV-ROTATION-commit-before-delete for gcp-service-account and
// azure-app over the wire (#5617). The executors' own clients (gcpIAMClient over the hardened
// iam.Service, azureGraphClient) talk to the hostile loopback backend of the delete-ordering
// targets; the commit callback writes "commit" into the same request-order log, so the order
// oracle sees list/create/commit/delete exactly as the backend received them.

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/connect"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/hostile"
)

type commitHostileCase struct {
	name       string
	prog       hostile.Program
	commitErr  error
	cancel     bool // the commit cancels the caller's context and fails on it
	wantCommit bool
	wantDelete []string // delete targets, in order, after the create
	wantErr    func(error) bool
}

func isPartial(err error) bool { var p *PartialRotationError; return errors.As(err, &p) }

// commitHostileCheck applies the order oracle and the case's expectations to the op log.
func commitHostileCheck(h *hostile.Harness, ops []rotOp, tc commitHostileCase, newTarget string, runErr error) {
	var calls []string
	commits := 0
	for _, op := range ops {
		switch op.kind {
		case "create", "commit":
			calls = append(calls, op.kind)
		case "delete":
			calls = append(calls, "delete:"+op.target)
		}
		if op.kind == "commit" {
			commits++
		}
	}
	commitFailed := tc.commitErr != nil || tc.cancel
	if v := commitOrderViolation(calls, nil, newTarget, commitFailed); v != "" {
		h.Violate("COMMIT-ORDER: %s (calls %v)", v, calls)
	}
	if commits > 1 {
		h.Violate("COMMIT-ONCE: commit ran %d times", commits)
	}
	if (commits == 1) != tc.wantCommit {
		h.Violate("COMMIT: commit ran %d times, want commit=%v (calls %v)", commits, tc.wantCommit, calls)
	}
	var deletes []string
	for _, c := range calls {
		if id, ok := strings.CutPrefix(c, "delete:"); ok {
			deletes = append(deletes, id)
		}
	}
	if !slices.Equal(deletes, tc.wantDelete) {
		h.Violate("DELETES: got %v, want %v", deletes, tc.wantDelete)
	}
	if !tc.wantErr(runErr) {
		h.Violate("RESULT: unexpected error %v", runErr)
	}
}

// Program.Status is a 1-based index into the harness's status table
// (internal/fuzzutil/hostile/program.go): 400 is the 10th entry, 403 the 12th.
const hostileStatus400, hostileStatus403 = 10, 12

func runCommitHostile(h *hostile.Harness, log *rotOpLog, label string, cg CommitAwareGenerator, ref string, tc commitHostileCase) error {
	return h.Run(label, func(ctx context.Context) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		return cg.GenerateUpstreamCommit(ctx, ref, func(string) error {
			log.add("commit", "")
			if tc.cancel {
				cancel()
				return ctx.Err()
			}
			return tc.commitErr
		})
	})
}

func TestHostileGCPSACommitBeforeDelete(t *testing.T) {
	old0, old1, nw := "/v1/"+gcpHostileKeyBase+"k00", "/v1/"+gcpHostileKeyBase+"k01", "/v1/"+gcpHostileNewName
	isNil := func(err error) bool { return err == nil }
	isStore := func(err error) bool { return errors.Is(err, errStoreDown) }
	anyErr := func(err error) bool { return err != nil && !errors.Is(err, errStoreDown) }
	const createRoute, deleteRoute = 1, 2
	cases := []commitHostileCase{
		{name: "two priors, commit ok", wantCommit: true, wantDelete: []string{old0, old1}, wantErr: isNil},
		{name: "commit fails", commitErr: errStoreDown, wantCommit: true, wantDelete: []string{nw}, wantErr: isStore},
		{name: "ctx cancelled in commit", cancel: true, wantCommit: true, wantDelete: []string{nw},
			wantErr: func(err error) bool { return errors.Is(err, context.Canceled) }},
		{name: "create reply reset mid-body", prog: hostile.Program{Route: createRoute, Occ: 1, Fault: 2}, wantErr: anyErr},
		{name: "create reply truncated", prog: hostile.Program{Route: createRoute, Occ: 1, Trunc: 17}, wantErr: anyErr},
		{name: "prior delete refused after commit", prog: hostile.Program{Route: deleteRoute, Occ: 1, Status: hostileStatus403},
			wantCommit: true, wantDelete: []string{old0, old1}, wantErr: isPartial},
		{name: "commit fails, rollback refused", prog: hostile.Program{Route: deleteRoute, Occ: 1, Status: hostileStatus403},
			commitErr: errStoreDown, wantCommit: true, wantDelete: []string{nw},
			wantErr: func(err error) bool { return isStore(err) && strings.Contains(err.Error(), orphanGCPKeyBase+"new1") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { gcpsaCommitHostile(tc, nil).Finish(t.Fatalf) })
	}
}

// gcpsaCommitHostile runs one case over the wire; wrap (nil: none) plants a defect in the client.
func gcpsaCommitHostile(tc commitHostileCase, wrap func(gcpKeyAPI) gcpKeyAPI) *hostile.Harness {
	keyFile := base64.StdEncoding.EncodeToString([]byte(gcpHostileKeyFile))
	js := func(s string) hostile.Resp { return hostile.Resp{Status: 200, CT: "application/json", Body: []byte(s)} }
	log := &rotOpLog{}
	h := hostile.New(hostile.Config{
		Routes: []hostile.Route{
			{Name: "list", Method: "GET", Prefix: gcpHostileSAPath, Valid: func(int, *http.Request) hostile.Resp {
				log.add("list", "")
				return js(`{"keys":[{"name":"` + gcpHostileKeyBase + `k00"},{"name":"` + gcpHostileKeyBase + `k01"}]}`)
			}},
			{Name: "create", Method: "POST", Prefix: gcpHostileSAPath, Valid: func(int, *http.Request) hostile.Resp {
				log.add("create", "")
				return js(`{"name":"` + gcpHostileNewName + `","privateKeyData":"` + keyFile + `"}`)
			}},
			{Name: "delete", Method: "DELETE", Prefix: "/", Valid: func(_ int, r *http.Request) hostile.Resp {
				log.add("delete", r.URL.Path)
				return js(`{}`)
			}},
		},
		Program: tc.prog, Retries: true, RequestCeiling: 40, CallTimeout: rotationCallTimeout(tc.prog),
	})
	e := NewGCPServiceAccountKeyExecutor("gcp", []string{"rot@"})
	e.newClient = func(ctx context.Context) (gcpKeyAPI, error) {
		svc, err := newGCPIAMService(ctx, connect.HardenedTransport(), gcpTestEndpoint{endpoint: h.URL(), noAuth: true})
		if err != nil {
			return nil, err
		}
		var c gcpKeyAPI = &gcpIAMClient{svc: svc}
		if wrap != nil {
			c = wrap(c)
		}
		return c, nil
	}
	cg := containExecutor(e).(CommitAwareGenerator)
	err := runCommitHostile(h, log, "GCPServiceAccountKeyExecutor.GenerateUpstreamCommit", cg, "rot@proj.iam.gserviceaccount.com", tc)
	commitHostileCheck(h, log.snapshot(), tc, "/v1/"+gcpHostileNewName, err)
	return h
}

func TestHostileAzureCommitBeforeDelete(t *testing.T) {
	const old1, old2 = "11111111-0000-4000-8000-000000000001", "11111111-0000-4000-8000-000000000002"
	isNil := func(err error) bool { return err == nil }
	isStore := func(err error) bool { return errors.Is(err, errStoreDown) }
	anyErr := func(err error) bool { return err != nil && !errors.Is(err, errStoreDown) }
	const addRoute, removeRoute = 1, 2
	cases := []commitHostileCase{
		{name: "two priors, commit ok", wantCommit: true, wantDelete: []string{old1, old2}, wantErr: isNil},
		{name: "commit fails", commitErr: errStoreDown, wantCommit: true, wantDelete: []string{azureHostileNewKey}, wantErr: isStore},
		{name: "ctx cancelled in commit", cancel: true, wantCommit: true, wantDelete: []string{azureHostileNewKey},
			wantErr: func(err error) bool { return errors.Is(err, context.Canceled) }},
		{name: "add reply reset mid-body", prog: hostile.Program{Route: addRoute, Occ: 1, Fault: 2}, wantErr: anyErr},
		{name: "add reply truncated", prog: hostile.Program{Route: addRoute, Occ: 1, Trunc: 17}, wantErr: anyErr},
		{name: "add refused at cap (400)", prog: hostile.Program{Route: addRoute, Occ: 1, Status: hostileStatus400}, wantErr: anyErr},
		{name: "prior remove refused after commit", prog: hostile.Program{Route: removeRoute, Occ: 1, Status: hostileStatus403},
			wantCommit: true, wantDelete: []string{old1, old2}, wantErr: isPartial},
		{name: "commit fails, rollback refused", prog: hostile.Program{Route: removeRoute, Occ: 1, Status: hostileStatus403},
			commitErr: errStoreDown, wantCommit: true, wantDelete: []string{azureHostileNewKey},
			wantErr: func(err error) bool { return isStore(err) && strings.Contains(err.Error(), azureHostileNewKey) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { azureCommitHostile(tc, nil).Finish(t.Fatalf) })
	}
}

const azureCommitOld1, azureCommitOld2 = "11111111-0000-4000-8000-000000000001", "11111111-0000-4000-8000-000000000002"

// azureCommitHostile runs one case over the wire; wrap (nil: none) plants a defect in the client.
func azureCommitHostile(tc commitHostileCase, wrap func(azureGraphAPI) azureGraphAPI) *hostile.Harness {
	app := "/v1.0/applications/" + azureHostileApp
	js := func(s string) hostile.Resp { return hostile.Resp{Status: 200, CT: "application/json", Body: []byte(s)} }
	log := &rotOpLog{}
	h := hostile.New(hostile.Config{
		Routes: []hostile.Route{
			{Name: "list", Method: "GET", Prefix: app, Valid: func(int, *http.Request) hostile.Resp {
				return js(fmt.Sprintf(`{"passwordCredentials":[{"keyId":%q},{"keyId":%q}]}`, azureCommitOld1, azureCommitOld2))
			}},
			{Name: "add", Method: "POST", Prefix: app + "/addPassword", Valid: func(int, *http.Request) hostile.Resp {
				return js(`{"secretText":"` + azureHostileSecret + `","keyId":"` + azureHostileNewKey + `"}`)
			}},
			{Name: "remove", Method: "POST", Prefix: app + "/removePassword", Valid: func(int, *http.Request) hostile.Resp {
				return hostile.Resp{Status: 204}
			}},
		},
		Program: tc.prog, TLS: true, Retries: true, RequestCeiling: 20, CallTimeout: rotationCallTimeout(tc.prog),
		Credentials: []string{hostileGraphBearer},
	})
	u, _ := url.Parse(h.URL())
	e := NewAzureAppSecretExecutor("azure", []string{"00000000-"})
	e.newClient = func(context.Context) (azureGraphAPI, error) {
		var c azureGraphAPI = &azureGraphClient{
			tokenSource: hostileTokenSource{},
			http: &http.Client{
				Timeout:       azureHTTPTimeout,
				CheckRedirect: refuseAzureGraphRedirect,
				Transport: &azureOpTransport{log: log, base: retarget{to: u, base: &http.Transport{
					TLSClientConfig: &tls.Config{RootCAs: h.CertPool(), MinVersion: tls.VersionTLS12}}}},
			},
		}
		if wrap != nil {
			c = wrap(c)
		}
		return c, nil
	}
	cg := containExecutor(e).(CommitAwareGenerator)
	err := runCommitHostile(h, log, "AzureAppSecretExecutor.GenerateUpstreamCommit", cg, azureHostileApp, tc)
	commitHostileCheck(h, log.snapshot(), tc, azureHostileNewKey, err)
	return h
}

// The commit-order oracle is not vacuous: the existing delete-ordering mutants, run on the
// commit path, must each be reported (a pristine run is clean, proven by the tests above).
func TestHostileCommitOraclesCatchMutants(t *testing.T) {
	ok := commitHostileCase{wantCommit: true, wantErr: func(err error) bool { return err == nil }}
	gcpOK, azOK := ok, ok
	gcpOK.wantDelete = []string{"/v1/" + gcpHostileKeyBase + "k00", "/v1/" + gcpHostileKeyBase + "k01"}
	azOK.wantDelete = []string{azureCommitOld1, azureCommitOld2}
	gcpFail := commitHostileCase{commitErr: errStoreDown, wantCommit: true, wantDelete: []string{"/v1/" + gcpHostileNewName},
		wantErr: func(err error) bool { return errors.Is(err, errStoreDown) }}
	cases := []struct {
		name string
		h    func() *hostile.Harness
	}{
		{"gcp delete-before-create", func() *hostile.Harness {
			return gcpsaCommitHostile(gcpOK, func(c gcpKeyAPI) gcpKeyAPI { return &gcpDeleteBeforeCreate{gcpKeyAPI: c} })
		}},
		{"gcp delete-new after create", func() *hostile.Harness {
			return gcpsaCommitHostile(gcpFail, func(c gcpKeyAPI) gcpKeyAPI { return gcpDeleteNew{gcpKeyAPI: c} })
		}},
		{"azure remove-before-add", func() *hostile.Harness {
			return azureCommitHostile(azOK, func(c azureGraphAPI) azureGraphAPI { return &azureRemoveBeforeAdd{azureGraphAPI: c} })
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := finishText(tc.h()); !strings.Contains(got, "COMMIT-ORDER") && !strings.Contains(got, "DELETES") {
				t.Fatalf("mutant not reported by the commit-order oracle; Finish said: %q", got)
			}
		})
	}
}
