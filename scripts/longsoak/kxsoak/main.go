// Command kxsoak is the client side of the long soak (scripts/longsoak,
// README.md next to this directory). Subcommands:
//
//	kxsoak bootstrap -base URL -ca FILE -state FILE [-tls-name N] [-state-base URL] [-secrets N] [-machines M]
//	    First-admin init over the API, a pool of N secrets and M machine
//	    identities with one token each. Credentials come from the environment
//	    (KXS_ADMIN_PASSWORD, KXS_BOOTSTRAP_TOKEN) and are written only to FILE
//	    (mode 0600) on the machine that runs the load.
//
//	kxsoak load -target NAME=STATE@RATE [-target ...] -out DIR -seed S [-duration D]
//	    Open-loop load at a fixed rate per target, one generator for all
//	    targets. Keeps a ledger of every write outside the server.
//
//	kxsoak verify -state FILE -ledger DIR [-full]
//	    Every acknowledged write present and correct, every unknown write
//	    either present or absent, the audit chain valid, no unexplained error.
//
//	kxsoak report -server NAME=DIR [-server ...] -out DIR [-warmup D]
//	    Growth per day and per million requests, latency drift, gaps,
//	    audit checkpoint and re-walk marks, SVG graphs that open offline.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

// state is what bootstrap leaves for load and verify (mode 0600, never on the server).
type state struct {
	Name          string       `json:"name"`
	BaseURL       string       `json:"base_url"`
	CAFile        string       `json:"ca_file"`
	TLSName       string       `json:"tls_name,omitempty"`
	AdminUser     string       `json:"admin_user"`
	AdminPassword string       `json:"admin_password"`
	ProjectID     int64        `json:"project_id"`
	EnvID         int64        `json:"environment_id"`
	MachineTokens []string     `json:"machine_tokens"`
	Pool          []poolSecret `json:"pool"`
}

type poolSecret struct {
	ID    int64  `json:"id"`
	Value string `json:"value"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: kxsoak bootstrap|load|verify|report [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "bootstrap":
		err = runBootstrap(os.Args[2:])
	case "load":
		err = runLoad(os.Args[2:])
	case "verify":
		err = runVerify(os.Args[2:])
	case "report":
		err = runReport(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kxsoak:", err)
		os.Exit(1)
	}
}

func readState(path string) (*state, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied state file
	if err != nil {
		return nil, err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &st, nil
}

// tlsConfig trusts exactly the server's certificate file (self-signed by
// `admin init`), never the system pool and never InsecureSkipVerify. name,
// when set, is the certificate name to check instead of the URL's host (the
// generated certificate names the server's own host name, not the address the
// generator reaches it by).
func tlsConfig(caFile, name string) (*tls.Config, error) {
	pem, err := os.ReadFile(caFile) // #nosec G304 -- operator-supplied CA file
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no PEM certificate", caFile)
	}
	return &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}, nil
}

// clients returns a keep-alive client and one that opens a new connection
// (full TLS handshake, no session cache) for every request. w, when not nil,
// counts the traffic of both.
func clients(caFile, name string, timeout time.Duration, w *wire) (keep, fresh *http.Client, err error) {
	tc, err := tlsConfig(caFile, name)
	if err != nil {
		return nil, nil, err
	}
	kt := &http.Transport{TLSClientConfig: tc, MaxIdleConnsPerHost: 32, IdleConnTimeout: 90 * time.Second}
	ft := &http.Transport{TLSClientConfig: tc.Clone(), DisableKeepAlives: true}
	if w != nil {
		kt.DialContext, ft.DialContext = w.dial, w.dial
	}
	return &http.Client{Transport: kt, Timeout: timeout}, &http.Client{Transport: ft, Timeout: timeout}, nil
}

// wire counts the bytes on the generator's TCP connections, TLS records and
// handshakes included (TCP/IP headers are not), and the connections opened.
type wire struct{ in, out, conns atomic.Int64 }

func (w *wire) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	w.conns.Add(1)
	return &countedConn{Conn: c, w: w}, nil
}

type countedConn struct {
	net.Conn
	w *wire
}

func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.w.in.Add(int64(n))
	return n, err
}

func (c *countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.w.out.Add(int64(n))
	return n, err
}

type api struct {
	base   string
	token  string
	client *http.Client
}

func (a *api) do(ctx context.Context, method, path, token string, body any) (int, []byte, error) {
	// The end of a run stops new requests but lets those in flight finish
	// (the client timeout bounds them): cutting one off makes the server log
	// a 5xx for a request nobody failed. A caller's own deadline still holds.
	if _, ok := ctx.Deadline(); !ok {
		ctx = context.WithoutCancel(ctx)
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, b, err
}

// call runs one setup request with the api's token and decodes "data" into out.
func (a *api) call(method, path string, body, out any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	code, b, err := a.do(ctx, method, path, a.token, body)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	if code/100 != 2 {
		return fmt.Errorf("%s %s: HTTP %d: %.300s", method, path, code, b)
	}
	if out == nil {
		return nil
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil || len(env.Data) == 0 {
		return fmt.Errorf("%s %s: no data member: %.200s", method, path, b)
	}
	return json.Unmarshal(env.Data, out)
}

func (a *api) login(user, pass string) (string, error) {
	var out struct {
		Token string `json:"token"`
	}
	if err := a.call("POST", "/auth/login", map[string]string{"username": user, "password": pass}, &out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", errors.New("login returned no token (security.require_mfa must be false for the soak admin)")
	}
	return out.Token, nil
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[%s] "+format+"\n", append([]any{time.Now().UTC().Format(time.RFC3339)}, args...)...)
}
