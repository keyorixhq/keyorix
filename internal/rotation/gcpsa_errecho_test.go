//go:build !nogcp

package rotation

// gcpsa_errecho_test.go: the key names in an IAM reply are server-controlled. The executor
// names a key in its errors so an operator can remove it, but must not echo reply text: a
// name is shown only as our own service-account name plus a letters-and-digits key id.

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const errEchoCanary = "kx-test-canary-7f3a9c1e"

// echoFakeGCP answers every call from its fields. The first listing returns first, later ones
// return after.
type echoFakeGCP struct {
	first, after []gcpServiceAccountKeyInfo
	newName      string
	newJSON      string
	createErr    error
	deleteErr    error
	lists        int
}

func (f *echoFakeGCP) ListKeys(context.Context, string) ([]gcpServiceAccountKeyInfo, error) {
	f.lists++
	if f.lists == 1 {
		return f.first, nil
	}
	return f.after, nil
}

func (f *echoFakeGCP) CreateKey(context.Context, string) (string, string, error) {
	return f.newName, f.newJSON, f.createErr
}

func (f *echoFakeGCP) DeleteKey(context.Context, string) error { return f.deleteErr }

func (f *echoFakeGCP) generate(commit func(string) error) error {
	e := NewGCPServiceAccountKeyExecutor("gcp-echo", []string{"rot@"})
	e.newClient = func(context.Context) (gcpKeyAPI, error) { return f, nil }
	return containExecutor(e).(CommitAwareGenerator).GenerateUpstreamCommit(context.Background(), orphanGCPRef, commit)
}

func TestGCPSAErrorsNeverEchoReplyKeyNames(t *testing.T) {
	// Names a hostile endpoint can send. None may reach an error text, whatever its shape.
	hostile := []string{
		errEchoCanary,
		"keys/" + errEchoCanary,
		"projects/p/serviceAccounts/x/keys/" + errEchoCanary,
		"projects/" + errEchoCanary + "/serviceAccounts/x/keys/abc123",
		"projects/p/serviceAccounts/" + errEchoCanary + "/keys/abc123",
		"keys/abc123\n" + errEchoCanary,
		"keys/abc123 " + errEchoCanary,
	}
	okCommit := func(string) error { return nil }
	for _, name := range hostile {
		t.Run(name, func(t *testing.T) {
			cases := map[string]error{
				// the create reply names a key but carries no key material
				"reply names key, no material": (&echoFakeGCP{newName: name}).generate(okCommit),
				// the reply is lost; the second listing shows one new key, then two
				"listing shows one new key": (&echoFakeGCP{
					after: []gcpServiceAccountKeyInfo{{Name: name}}, createErr: errReplyLost}).generate(okCommit),
				"listing shows two new keys": (&echoFakeGCP{
					after:     []gcpServiceAccountKeyInfo{{Name: name}, {Name: name + "2"}},
					createErr: errReplyLost}).generate(okCommit),
				// the commit fails and the rollback delete is refused
				"rollback refused": (&echoFakeGCP{newName: name, newJSON: `{"k":"v"}`, deleteErr: errors.New("denied")}).
					generate(func(string) error { return errStoreDown }),
				// a prior key cannot be deleted
				"prior delete refused": (&echoFakeGCP{first: []gcpServiceAccountKeyInfo{{Name: name}},
					newName: "keys/new1", newJSON: `{"k":"v"}`, deleteErr: errors.New("denied")}).generate(okCommit),
			}
			for what, err := range cases {
				require.Error(t, err, what)
				assert.NotContains(t, err.Error(), errEchoCanary, what)
				assert.NotContains(t, err.Error(), "\n", what)
			}
		})
	}
}

// A well-formed name is still reported, so the operator can find the key.
func TestGCPSAErrorsNameWellFormedKeys(t *testing.T) {
	good := "projects/real-proj/serviceAccounts/other@real-proj.iam.gserviceaccount.com/keys/0123456789abcdef0123456789abcdef01234567"
	err := (&echoFakeGCP{newName: good}).generate(func(string) error { return nil })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "projects/-/serviceAccounts/"+orphanGCPRef+"/keys/0123456789abcdef0123456789abcdef01234567")
	assert.NotContains(t, err.Error(), "not a recognised", "a well-formed name is not replaced by the placeholder")
}
