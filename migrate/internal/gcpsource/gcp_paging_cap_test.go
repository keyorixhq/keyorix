package gcpsource

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	gax "github.com/googleapis/gax-go/v2"
	"google.golang.org/api/iterator"
)

// gcpTokenCanary stands for a server-supplied page token; it must never reach the error.
const gcpTokenCanary = "kx-gcp-token-canary-91ac"

// endlessLister yields an unlimited run of secrets, as the real iterator does when a hostile
// server keeps returning a next-page token. perPage secrets share one token; token(n) is the
// token held for the page after page n. It stops with an error after stopAfter items,
// so a List without a ceiling fails the test instead of spinning forever.
type endlessLister struct {
	perPage   int
	token     func(page int) string
	stopAfter int
	n         int
	info      iterator.PageInfo
}

func (l *endlessLister) Next() (*secretmanagerpb.Secret, error) {
	if l.n >= l.stopAfter {
		return nil, fmt.Errorf("endlessLister: stopped after %d items without a ceiling", l.n)
	}
	l.info.Token = l.token(l.n / l.perPage)
	l.n++
	return &secretmanagerpb.Secret{Name: secretRes(fmt.Sprintf("s%d", l.n))}, nil
}

func (l *endlessLister) PageInfo() *iterator.PageInfo { return &l.info }

type endlessGCP struct {
	fakeGCP
	lister *endlessLister
}

func (f *endlessGCP) ListSecrets(context.Context, *secretmanagerpb.ListSecretsRequest, ...gax.CallOption) secretLister {
	return f.lister
}

// TestList_HostilePaginationIsBounded feeds List an iterator that never finishes: once with a
// fresh token on every page, once with a token that comes back after other pages. List must
// stop with an error naming the source (and the limit for the ceiling), without echoing the
// token. NamePrefix filters every item out so the run stays cheap.
func TestList_HostilePaginationIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		perPage   int
		token     func(page int) string
		wantInErr string
	}{
		{"endless-fresh-tokens", 100, func(p int) string { return fmt.Sprintf("%s-%d", gcpTokenCanary, p) }, fmt.Sprintf("more than %d secrets", maxListedSecrets)},
		{"repeated-token", 100, func(p int) string { return fmt.Sprintf("%s-%d", gcpTokenCanary, p%2) }, "repeated a page token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &endlessGCP{lister: &endlessLister{perPage: tc.perPage, token: tc.token, stopAfter: 3 * maxListedSecrets}}
			c := New(Config{ProjectID: "proj-1", NamePrefix: "never-matches-"})
			c.newClient = func(context.Context) (gcpAPI, error) { return f, nil }
			_, _, err := c.List(t.Context())
			if err == nil {
				t.Fatal("List returned success on an iterator that never ends")
			}
			if !strings.Contains(err.Error(), tc.wantInErr) || !strings.Contains(err.Error(), "gcp-secret-manager") {
				t.Fatalf("error does not name the source and the limit (want %q): %v", tc.wantInErr, err)
			}
			if strings.Contains(err.Error(), gcpTokenCanary) {
				t.Fatalf("a server-supplied page token was echoed into the error: %v", err)
			}
			if f.lister.n > maxListedSecrets+1 {
				t.Fatalf("List consumed %d secrets, want at most %d", f.lister.n, maxListedSecrets+1)
			}
		})
	}
}
