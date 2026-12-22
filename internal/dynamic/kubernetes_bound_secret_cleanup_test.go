package dynamic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// #5790: the bound Secret create can succeed on the cluster while its reply is unreadable. Issue
// must then delete the Secret by its generated name on a fresh context; after a definite refusal
// it must delete nothing (after 409 AlreadyExists the Secret is not ours).

const cleanupAdminBearer = "admin-bearer-5790-do-not-log"

// cleanupPeer is a fake API server for the bound-Secret create. create decides the create answer
// (it may hijack the connection); every request is logged as "<METHOD> <secret name>".
type cleanupPeer struct {
	mu        sync.Mutex
	calls     []string
	live      map[string]bool
	create    func(w http.ResponseWriter, r *http.Request)
	deleteErr int // non-zero: DELETE answers this status
}

func (p *cleanupPeer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/secrets") {
		var req struct {
			Metadata struct{ Name string } `json:"metadata"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		p.mu.Lock()
		p.calls = append(p.calls, "POST "+req.Metadata.Name)
		p.live[req.Metadata.Name] = true // what a create the server processed leaves behind
		p.mu.Unlock()
		p.create(w, r)
		return
	}
	name := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, r.Method+" "+name)
	if r.Method == http.MethodDelete {
		if p.deleteErr != 0 {
			w.WriteHeader(p.deleteErr)
			return
		}
		delete(p.live, name)
		w.WriteHeader(http.StatusOK)
		return
	}
	// The TokenRequest is never reached in these tests; answer it like a pristine server.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(k8sReplyToken))
}

func (p *cleanupPeer) snapshot() (calls []string, live int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.calls...), len(p.live)
}

func cleanupIssue(ctx context.Context, t *testing.T, p *cleanupPeer) error {
	t.Helper()
	p.live = map[string]bool{}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	e := &KubernetesEngine{minter: &realK8sMinter{host: srv.URL, token: cleanupAdminBearer,
		hc: &http.Client{Timeout: 5 * time.Second, CheckRedirect: refuseRedirect}}}
	_, _, err := e.Issue(ctx, k8sStubDSN, "", time.Hour)
	return err
}

func answer(status int, body string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// hangUp drops the connection without answering: the request was sent, the reply never arrives.
func hangUp(w http.ResponseWriter, _ *http.Request) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

// truncated2xx answers 201 with a Content-Length longer than the body, then drops the connection.
func truncated2xx(w http.ResponseWriter, _ *http.Request) {
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	_, _ = buf.WriteString("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 400\r\n\r\n{\"kind\":\"Secret\",\"metadata\":{\"ui")
	_ = buf.Flush()
	_ = conn.Close()
}

func assertCleanedUp(t *testing.T, p *cleanupPeer, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("Issue succeeded on an unreadable create reply")
	}
	calls, live := p.snapshot()
	if len(calls) != 2 || !strings.HasPrefix(calls[0], "POST keyorix-dyn-") || calls[1] != "DELETE"+calls[0][len("POST"):] {
		t.Fatalf("calls = %v, want the create then a DELETE of the same generated name", calls)
	}
	if live != 0 {
		t.Fatalf("%d bound Secret(s) left on the cluster", live)
	}
	if !strings.Contains(err.Error(), "ns/"+calls[0][len("POST "):]+" deleted") {
		t.Fatalf("error %q does not say which Secret was deleted", err)
	}
}

func assertNoDelete(t *testing.T, p *cleanupPeer, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("Issue succeeded on a refused create")
	}
	calls, _ := p.snapshot()
	for _, c := range calls {
		if strings.HasPrefix(c, "DELETE") {
			t.Fatalf("calls = %v: a definite refusal must delete nothing", calls)
		}
	}
}

func TestK8sBoundSecretAmbiguousCreate_DeletedByGeneratedName(t *testing.T) {
	for name, create := range map[string]func(http.ResponseWriter, *http.Request){
		"2xx body empty":              answer(http.StatusCreated, ""),
		"2xx body not JSON":           answer(http.StatusCreated, "<html>ok</html>"),
		"2xx no uid":                  answer(http.StatusCreated, `{"kind":"Secret","metadata":{"name":"n"}}`),
		"2xx uid wrong type":          answer(http.StatusOK, `{"kind":"Secret","metadata":{"uid":7}}`),
		"2xx truncated":               truncated2xx,
		"connection lost after send":  hangUp,
		"504 may still be processing": answer(http.StatusGatewayTimeout, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Timeout","code":504}`),
	} {
		t.Run(name, func(t *testing.T) {
			p := &cleanupPeer{create: create}
			assertCleanedUp(t, p, cleanupIssue(context.Background(), t, p))
		})
	}
}

func TestK8sBoundSecretDefiniteRefusal_DeletesNothing(t *testing.T) {
	for name, create := range map[string]func(http.ResponseWriter, *http.Request){
		"409 AlreadyExists": answer(http.StatusConflict, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"AlreadyExists","code":409}`),
		"403 Forbidden":     answer(http.StatusForbidden, k8sReplyErr),
		"401":               answer(http.StatusUnauthorized, ""),
		"400":               answer(http.StatusBadRequest, ""),
		"500":               answer(http.StatusInternalServerError, ""),
		"302 refused redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := &cleanupPeer{create: create}
			assertNoDelete(t, p, cleanupIssue(context.Background(), t, p))
		})
	}
}

// The caller's context is cancelled while the create is in flight (the server already processed
// it): the cleanup still reaches the cluster on its own context.
func TestK8sBoundSecretAmbiguousCreate_CallerCtxCancelled_CleanupStillRuns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &cleanupPeer{create: func(_ http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done() // never answers; the client gives up on the cancelled context
	}}
	err := cleanupIssue(ctx, t, p)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want it to carry the caller's cancellation", err)
	}
	assertCleanedUp(t, p, err)
}

// The cleanup delete fails: the error and the log name namespace and Secret so an operator can
// remove it, and neither carries the admin bearer token.
func TestK8sBoundSecretAmbiguousCreate_CleanupFails_NamesSecret(t *testing.T) {
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })
	p := &cleanupPeer{create: answer(http.StatusCreated, ""), deleteErr: http.StatusInternalServerError}
	err := cleanupIssue(context.Background(), t, p)
	log.SetOutput(prev)
	if err == nil {
		t.Fatal("Issue succeeded on an unreadable create reply")
	}
	calls, live := p.snapshot()
	if len(calls) != 2 || live != 1 {
		t.Fatalf("calls = %v, live = %d: want the create, one failed DELETE, the Secret still there", calls, live)
	}
	ref := "ns/" + calls[0][len("POST "):]
	for what, text := range map[string]string{"error": err.Error(), "log": logs.String()} {
		if !strings.Contains(text, ref) || !strings.Contains(text, "could not be deleted") {
			t.Errorf("%s %q does not name the leftover Secret %s", what, text, ref)
		}
		if strings.Contains(text, cleanupAdminBearer) {
			t.Errorf("%s carries the admin bearer token", what)
		}
	}
}

// ctxMinter records the context its delete ran on and what the TokenRequest and delete answer.
type ctxMinter struct {
	mintErr, deleteErr error
	deleteCtxErr       error
	deleted            string
}

func (m *ctxMinter) mintToken(context.Context, string, string, []string, time.Duration, *boundObjectRef) (string, time.Time, error) {
	return "", time.Time{}, m.mintErr
}

func (m *ctxMinter) createBoundSecret(context.Context, string, string) (string, error) {
	return "uid-1", nil
}

func (m *ctxMinter) deleteBoundSecret(ctx context.Context, ns, name string) error {
	m.deleteCtxErr = ctx.Err()
	m.deleted = ns + "/" + name
	return m.deleteErr
}

// The TokenRequest fails because the caller's context was cancelled: the bound Secret created
// just before it is still deleted, on a context that is not the cancelled one.
func TestK8sTokenRequestFailed_CallerCtxCancelled_SecretStillDeleted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := &ctxMinter{mintErr: context.Canceled}
	e := &KubernetesEngine{minter: m}
	_, _, err := e.Issue(ctx, k8sStubDSN, "", time.Hour)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the token request failure", err)
	}
	if !strings.HasPrefix(m.deleted, "ns/keyorix-dyn-") {
		t.Fatalf("deleted = %q, want the generated bound Secret", m.deleted)
	}
	if m.deleteCtxErr != nil {
		t.Fatalf("the cleanup ran on a cancelled context: %v", m.deleteCtxErr)
	}
}

// The cleanup after a failed TokenRequest itself fails: error and log name namespace and Secret,
// and carry no token.
func TestK8sTokenRequestFailed_CleanupFails_NamesSecret(t *testing.T) {
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })
	m := &ctxMinter{mintErr: errors.New("token request refused"), deleteErr: errors.New("delete refused")}
	e := &KubernetesEngine{minter: m}
	_, _, err := e.Issue(context.Background(), k8sStubDSN, "", time.Hour)
	log.SetOutput(prev)
	if err == nil {
		t.Fatal("Issue succeeded on a failed token request")
	}
	for what, text := range map[string]string{"error": err.Error(), "log": logs.String()} {
		if !strings.Contains(text, m.deleted) || !strings.Contains(text, "could not be deleted") {
			t.Errorf("%s %q does not name the leftover Secret %s", what, text, m.deleted)
		}
	}
	if !strings.Contains(err.Error(), "token request refused") || !strings.Contains(err.Error(), "delete refused") {
		t.Errorf("error %q lost the token request or the delete cause", err)
	}
}
