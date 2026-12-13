package rotation

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGCPSA_GenerateUpstream_RefMustBeServiceAccountEmail: the error text says the ref
// "must be a service-account email", so the check has to enforce an email shape, not
// only the "/?#%" characters. A rejected ref never reaches GCP.
func TestGCPSA_GenerateUpstream_RefMustBeServiceAccountEmail(t *testing.T) {
	invalid := []string{
		"svc-app",                                                      // no @
		"svc-app@",                                                     // no domain
		"@p.iam.gserviceaccount.com",                                   // no local part
		"svc-app@p.iam",                                                // not a service-account domain
		"svc-app@example.com",                                          // not a service-account domain
		"svc-app@gserviceaccount.com",                                  // no project label before the suffix
		"svc-app@.gserviceaccount.com",                                 // empty label
		"svc-app@p..iam.gserviceaccount.com",                           // empty label
		"svc-app@p.iam.gserviceaccount.com.evil.com",                   // suffix is not the end
		"svc-app@evilgserviceaccount.com",                              // suffix must follow a dot
		"svc-app@a@p.iam.gserviceaccount.com",                          // two @
		"svc-app @p.iam.gserviceaccount.com",                           // whitespace
		"svc-app@p.iam.gserviceaccount.com ",                           // trailing whitespace
		"svc-app\n@p.iam.gserviceaccount.com",                          // control character
		"svc-app:x@p.iam.gserviceaccount.com",                          // not an account-id character
		"projects/p/serviceAccounts/svc-app@p.iam.gserviceaccount.com", // resource path (also rejected as path)
		"svc-app@p_q.iam.gserviceaccount.com",                          // not a project-id/domain character
	}
	for _, ref := range invalid {
		fake := &fakeGCP{newJSON: "{}"}
		_, err := gcpWith(fake, "svc-", "projects/").GenerateUpstream(context.Background(), ref)
		require.Error(t, err, "ref %q is not a service-account email and must be rejected", ref)
		assert.Contains(t, err.Error(), "service-account email", "ref %q", ref)
		assert.Empty(t, fake.createdAt, "a rejected ref %q never reaches GCP", ref)
	}

	valid := []string{
		"svc-app@p.iam.gserviceaccount.com",
		"svc-app@my-proj-123.iam.gserviceaccount.com",
		"svc-app@example.com.proj.iam.gserviceaccount.com", // domain-scoped project
		"svc-app.v2_x@p.iam.gserviceaccount.com",
		"svc-123-compute@developer.gserviceaccount.com", // default compute SA
		"svc-p@appspot.gserviceaccount.com",             // default App Engine SA
	}
	for _, ref := range valid {
		fake := &fakeGCP{newJSON: `{"k":"v"}`, newName: "k/NEW"}
		_, err := gcpWith(fake, "svc-").GenerateUpstream(context.Background(), ref)
		require.NoError(t, err, "ref %q is a service-account email and must be accepted", ref)
		assert.Equal(t, "projects/-/serviceAccounts/"+ref, fake.createdAt)
	}
}
