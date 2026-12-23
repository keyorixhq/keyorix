package vaultdiff

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Environment variables of the real-server evaluator.
const (
	EnvAddr        = "VAULT_ADDR"
	EnvToken       = "VAULT_TOKEN"
	EnvAllowRemote = "VAULTDIFF_ALLOW_REMOTE"
)

// SkipMessage is what tests and the fuzz target print when no server is configured.
const SkipMessage = "VAULT_ADDR is unset: the real Vault/OpenBao oracle is not configured (see docs/fuzzing/vault-diff-runbook.md); skipping"

// Real asks a real Vault or OpenBao server. For each call it writes the policy set under unique
// names (sys/policies/acl), mints a token holding exactly those policies (no default policy),
// asks sys/capabilities for every path, then revokes the token and deletes the policies. It
// WRITES to the server: point it only at a throwaway dev instance, which is why a non-loopback
// address is refused unless EnvAllowRemote=1.
type Real struct {
	Addr   string
	Token  string
	Client *http.Client
}

// FromEnv builds a Real from VAULT_ADDR and VAULT_TOKEN. ok=false when VAULT_ADDR is unset
// (callers skip). A set address with no token, or a non-loopback address, is an error.
func FromEnv() (r *Real, ok bool, err error) {
	addr := strings.TrimRight(os.Getenv(EnvAddr), "/")
	if addr == "" {
		return nil, false, nil
	}
	token := os.Getenv(EnvToken)
	if token == "" {
		return nil, true, fmt.Errorf("%s is set but %s is empty", EnvAddr, EnvToken)
	}
	if err := checkLoopback(addr, os.Getenv(EnvAllowRemote) == "1"); err != nil {
		return nil, true, err
	}
	return &Real{Addr: addr, Token: token, Client: &http.Client{
		Timeout: 30 * time.Second,
		// The request carries X-Vault-Token: never follow a redirect to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, true, nil
}

func checkLoopback(addr string, allowRemote bool) error {
	if allowRemote {
		return nil
	}
	u, err := url.Parse(addr)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%s %q is not a URL", EnvAddr, addr)
	}
	host := u.Hostname()
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("%s host %q is not loopback: this harness writes policies and tokens, refusing (set %s=1 only for a throwaway server you own)", EnvAddr, host, EnvAllowRemote)
}

func (r *Real) do(method, path string, token string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, r.Addr+"/v1/"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.Client.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		if len(raw) > 200 {
			raw = raw[:200]
		}
		return fmt.Errorf("%s %s: status %d: %s", method, path, resp.StatusCode, raw)
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// Capabilities implements Evaluator.
func (r *Real) Capabilities(ps []Policy, paths []string) (res map[string][]string, err error) {
	var id [6]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	var names []string
	var tok string
	defer func() {
		// Best effort: the dev instance is throwaway, but leave nothing behind on the happy path.
		if tok != "" {
			_ = r.do("POST", "auth/token/revoke", r.Token, map[string]string{"token": tok}, nil)
		}
		for _, n := range names {
			_ = r.do("DELETE", "sys/policies/acl/"+n, r.Token, nil, nil)
		}
	}()
	for i, p := range ps {
		name := fmt.Sprintf("vdiff-%s-%d", hex.EncodeToString(id[:]), i)
		if err := r.do("PUT", "sys/policies/acl/"+name, r.Token, map[string]string{"policy": p.HCL()}, nil); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	var created struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := r.do("POST", "auth/token/create", r.Token, map[string]any{
		"policies": names, "no_default_policy": true, "ttl": "10m", "renewable": false,
	}, &created); err != nil {
		return nil, err
	}
	tok = created.Auth.ClientToken
	if tok == "" {
		return nil, errors.New("auth/token/create returned no client_token")
	}
	var resp map[string]json.RawMessage
	if err := r.do("POST", "sys/capabilities", r.Token, map[string]any{"token": tok, "paths": paths}, &resp); err != nil {
		return nil, err
	}
	// Vault nests the answer under "data" and, for compatibility, repeats it at the top level.
	data := resp
	if raw, ok := resp["data"]; ok {
		var inner map[string]json.RawMessage
		if json.Unmarshal(raw, &inner) == nil {
			data = inner
		}
	}
	res = make(map[string][]string, len(paths))
	for _, p := range paths {
		raw, ok := data[p]
		if !ok {
			return nil, fmt.Errorf("sys/capabilities answered no entry for path %q", p)
		}
		var caps []string
		if err := json.Unmarshal(raw, &caps); err != nil {
			return nil, fmt.Errorf("sys/capabilities entry for %q: %w", p, err)
		}
		res[p] = caps
	}
	return res, nil
}
