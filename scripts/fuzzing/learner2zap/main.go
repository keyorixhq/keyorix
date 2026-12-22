// Command learner2zap exports the auth-event sequences of the auth
// state-machine learner and the ADR-temporal claim table as HTTP scenarios,
// and replays them against a running server (optionally through a DAST proxy).
// See docs/fuzzing/learner-to-zap.md.
//
//	learner2zap export -claims docs/fuzzing/adr-temporal-claims.tsv \
//	    -model docs/fuzzing/zap-scenarios/model-sequences.tsv -out DIR
//	learner2zap replay -base http://127.0.0.1:8080 [-proxy http://127.0.0.1:8090] FILE.json...
//
// Credentials come from the environment only (never from a scenario file):
// LEARNER_ZAP_<KIND>_<PRINCIPAL> with the principal upper-cased and '-' as
// '_': PASSWORD_USER_A, BADPASSWORD_USER_A, NEWPASSWORD_USER_A, TOTPSECRET_USER_A,
// USER_USER_A, ID_USER_A, USER_USER_B, ID_USER_B, TOKEN_OPS. The replay waits for
// the next 30 s TOTP step before every code so no code is reused.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/zapscenario"
	"github.com/keyorixhq/keyorix/server/middleware"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: learner2zap export|replay ...")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "export":
		err = export(os.Args[2:])
	case "replay":
		err = replay(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "learner2zap:", err)
		os.Exit(1)
	}
}

func export(args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	claims := fs.String("claims", "docs/fuzzing/adr-temporal-claims.tsv", "claim table")
	model := fs.String("model", "docs/fuzzing/zap-scenarios/model-sequences.tsv", "model access sequences")
	out := fs.String("out", "", "output directory")
	_ = fs.Parse(args)
	if *out == "" {
		return fmt.Errorf("-out is required")
	}
	cf, err := os.Open(*claims)
	if err != nil {
		return err
	}
	defer cf.Close() //nolint:errcheck
	mf, err := os.Open(*model)
	if err != nil {
		return err
	}
	defer mf.Close() //nolint:errcheck
	files, err := zapscenario.Generate(cf, mf, zapscenario.Conventions{
		SessionCookie: middleware.SessionCookieName, AdminSessionCookie: middleware.AdminSessionCookieName,
		CSRFCookie: middleware.CSRFCookieName, CSRFHeader: middleware.CSRFHeaderName,
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return err
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(*out, name), b, 0o600); err != nil {
			return err
		}
	}
	fmt.Printf("%d files written to %s\n", len(files), *out)
	return nil
}

// liveEnv reads placeholders from the environment.
type liveEnv struct{}

func envName(kind, principal string) string {
	return "LEARNER_ZAP_" + kind + "_" + strings.ToUpper(strings.ReplaceAll(principal, "-", "_"))
}

func (liveEnv) Secret(kind, principal string, n int) (string, error) {
	get := func(k string) (string, error) {
		v := os.Getenv(envName(k, principal))
		if v == "" {
			return "", fmt.Errorf("%s is not set", envName(k, principal))
		}
		return v, nil
	}
	switch kind {
	case "TOTP", "BADTOTP":
		secret, err := get("TOTPSECRET")
		if err != nil {
			return "", err
		}
		// Next 30 s step: a TOTP code is accepted once per step.
		time.Sleep(time.Until(time.Now().Truncate(30 * time.Second).Add(30 * time.Second)))
		code, err := totp.GenerateCode(secret, time.Now())
		if err != nil {
			return "", err
		}
		if kind == "BADTOTP" {
			return fmt.Sprintf("%06d", (atoi(code)+1)%1000000), nil
		}
		return code, nil
	case "NEWPASSWORD":
		base, err := get("NEWPASSWORD")
		return fmt.Sprintf("%s-%d", base, n), err
	case "USER", "ID", "TOKEN", "PASSWORD", "BADPASSWORD":
		return get(kind)
	}
	// Any other kind (TOTPSECRET above all) is read only by the branches above.
	return "", fmt.Errorf("placeholder kind %q is not resolvable from the environment", kind)
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// jarClient sends with a plain http.Client; cookies are handled by the runner.
type jarClient struct{ c *http.Client }

func (j jarClient) Do(r *http.Request) (*http.Response, error) {
	return j.c.Do(r) // #nosec G704 -- replay tool: the target is the operator's -base flag
}

// cleartextWarning returns a warning when real passwords and the ops token
// would go over plain HTTP: -base is an http URL for a host that is not
// loopback. It returns "" otherwise.
func cleartextWarning(base string) string {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" {
		return ""
	}
	if h := u.Hostname(); h == "localhost" || net.ParseIP(h).IsLoopback() {
		return ""
	}
	return fmt.Sprintf("learner2zap: warning: -base %s is plain http to a non-loopback host; passwords and the ops token are sent in cleartext", u.Host)
}

func replay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ExitOnError)
	base := fs.String("base", "", "server base URL")
	proxy := fs.String("proxy", "", "optional HTTP proxy (the DAST tool)")
	_ = fs.Parse(args)
	if *base == "" || fs.NArg() == 0 {
		return fmt.Errorf("usage: replay -base URL [-proxy URL] FILE.json [FILE.json ...]")
	}
	if w := cleartextWarning(*base); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}
	tr := &http.Transport{}
	if *proxy != "" {
		u, err := url.Parse(*proxy)
		if err != nil {
			return err
		}
		tr.Proxy = http.ProxyURL(u)
	}
	client := jarClient{&http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	bad := 0
	for _, f := range fs.Args() {
		b, err := os.ReadFile(f) // #nosec G304 -- operator-supplied scenario path
		if err != nil {
			return err
		}
		sc, err := zapscenario.ParseScenario(b)
		if err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		rs, err := zapscenario.Run(sc, liveEnv{}, client, *base)
		if err != nil {
			return fmt.Errorf("%s: %w", sc.ID, err)
		}
		if st := zapscenario.Failed(rs); st != nil {
			bad++
			fmt.Printf("FAIL %s step %d (%s): %v\n", sc.ID, st.N, st.Symbol, st.Err)
		} else {
			fmt.Printf("ok   %s\n", sc.ID)
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d scenario(s) failed", bad)
	}
	return nil
}
