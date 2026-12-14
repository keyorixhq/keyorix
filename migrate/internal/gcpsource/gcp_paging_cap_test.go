package gcpsource

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	gax "github.com/googleapis/gax-go/v2"
)

// endlessLister yields an unlimited run of secrets, as the real iterator does when a hostile
// server keeps returning non-empty pages with a fresh next-page token. It stops with an error
// after stopAfter items, so a List without a ceiling fails the test instead of spinning forever.
// Page count and repeated tokens are bounded below the iterator, in realClient.ListSecrets, and
// tested against the real iterator in gcp_paging_real_test.go.
type endlessLister struct {
	stopAfter int
	n         int
}

func (l *endlessLister) Next() (*secretmanagerpb.Secret, error) {
	if l.n >= l.stopAfter {
		return nil, fmt.Errorf("endlessLister: stopped after %d items without a ceiling", l.n)
	}
	l.n++
	return &secretmanagerpb.Secret{Name: secretRes(fmt.Sprintf("s%d", l.n))}, nil
}

type endlessGCP struct {
	fakeGCP
	lister *endlessLister
}

func (f *endlessGCP) ListSecrets(context.Context, *secretmanagerpb.ListSecretsRequest, ...gax.CallOption) secretLister {
	return f.lister
}

// TestList_HostilePaginationIsBounded feeds List an iterator that never finishes. List must stop
// at the item ceiling with an error naming the source and the limit. NamePrefix filters every
// item out so the run stays cheap.
func TestList_HostilePaginationIsBounded(t *testing.T) {
	f := &endlessGCP{lister: &endlessLister{stopAfter: 3 * maxListedSecrets}}
	c := New(Config{ProjectID: "proj-1", NamePrefix: "never-matches-"})
	c.newClient = func(context.Context) (gcpAPI, error) { return f, nil }
	_, _, err := c.List(t.Context())
	if err == nil {
		t.Fatal("List returned success on an iterator that never ends")
	}
	if want := fmt.Sprintf("more than %d secrets", maxListedSecrets); !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "gcp-secret-manager") {
		t.Fatalf("error does not name the source and the limit (want %q): %v", want, err)
	}
	if f.lister.n > maxListedSecrets+1 {
		t.Fatalf("List consumed %d secrets, want at most %d", f.lister.n, maxListedSecrets+1)
	}
}
