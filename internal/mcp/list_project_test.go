package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// machineTokenServer mimics the server's rule for a machine token
// (server/http/handlers/secrets_list.go): GET /api/v1/secrets without project_id is a
// 400 "machine tokens must specify project_id"; GET /api/v1/projects lists the projects
// the token can read. It records the project_id of each secrets request.
type machineTokenServer struct {
	*httptest.Server
	mu         sync.Mutex
	projectIDs []string
}

func newMachineTokenServer(t *testing.T, projectsJSON string) *machineTokenServer {
	t.Helper()
	m := &machineTokenServer{}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/projects":
			_, _ = w.Write([]byte(`{"data":{"projects":` + projectsJSON + `}}`))
		case "/api/v1/secrets":
			pid := r.URL.Query().Get("project_id")
			m.mu.Lock()
			m.projectIDs = append(m.projectIDs, pid)
			m.mu.Unlock()
			if pid == "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"success":false,"error":"BadRequest","message":"machine tokens must specify project_id"}`))
				return
			}
			_, _ = w.Write([]byte(`{"data":{"secrets":[{"Name":"db","Type":"password","project_name":"app","environment_name":"production"}]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.Close)
	return m
}

// The reported failure: with no project on the request the list failed with HTTP 400.
// A token scoped to one project now lists it, and the request carries that project.
func TestListSecrets_MachineTokenSingleProjectIsUsed(t *testing.T) {
	srv := newMachineTokenServer(t, `[{"id":7,"name":"app"}]`)

	got, _, err := mustClient(t, srv.URL, "tok").ListSecrets(context.Background(), "", "")
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "app/production/db", got[0].Ref)
	assert.Equal(t, []string{"7"}, srv.projectIDs, "the secrets request must carry the token's project_id")
}

// An explicit project argument picks that project among several the token can read.
func TestListSecrets_ProjectArgumentSelectsProject(t *testing.T) {
	srv := newMachineTokenServer(t, `[{"id":7,"name":"app"},{"id":9,"name":"Billing"}]`)

	_, _, err := mustClient(t, srv.URL, "tok").ListSecrets(context.Background(), "billing", "")
	require.NoError(t, err)
	assert.Equal(t, []string{"9"}, srv.projectIDs, "name match is case-insensitive and sends that project's id")
}

// Several visible projects and no argument: a clear error naming the argument, and no
// secrets request is made.
func TestListSecrets_MultipleProjectsNoArgumentIsClearError(t *testing.T) {
	srv := newMachineTokenServer(t, `[{"id":7,"name":"app"},{"id":9,"name":"billing"}]`)

	_, _, err := mustClient(t, srv.URL, "tok").ListSecrets(context.Background(), "", "")
	require.ErrorIs(t, err, ErrProjectRequired)
	assert.Contains(t, err.Error(), `"project"`)
	assert.Empty(t, srv.projectIDs)
}

func TestListSecrets_NoVisibleProjectIsClearError(t *testing.T) {
	srv := newMachineTokenServer(t, `[]`)

	_, _, err := mustClient(t, srv.URL, "tok").ListSecrets(context.Background(), "", "")
	require.ErrorIs(t, err, ErrProjectRequired)
}

// A project the token cannot read looks the same as one that does not exist.
func TestListSecrets_UnknownProject(t *testing.T) {
	srv := newMachineTokenServer(t, `[{"id":7,"name":"app"}]`)

	_, _, err := mustClient(t, srv.URL, "tok").ListSecrets(context.Background(), "other", "")
	require.ErrorIs(t, err, errProjectNotVisible)
	assert.Empty(t, srv.projectIDs)
}

// The tool passes its project argument to the reader and shows the agent the
// missing-argument error instead of the generic one.
func TestToolListSecrets_ProjectArgument(t *testing.T) {
	fr := &fakeReader{}
	s := NewServer(fr, "")
	_ = s.toolListSecrets(context.Background(), []byte(`{"project":" app ","environment":"prod"}`))
	assert.Equal(t, "app", fr.gotProject)
	assert.Equal(t, "prod", fr.gotEnv)

	s = NewServer(&fakeReader{listErr: ErrProjectRequired}, "")
	res := s.toolListSecrets(context.Background(), []byte(`{}`))
	text := res["content"].([]map[string]any)[0]["text"].(string)
	assert.Contains(t, text, `"project" argument is required`)
	assert.NotEqual(t, genericListError, text)
}

func TestToolDefinitions_ListSecretsAdvertisesProject(t *testing.T) {
	for _, d := range toolDefinitions() {
		if d["name"] != "keyorix_list_secrets" {
			continue
		}
		props := d["inputSchema"].(map[string]any)["properties"].(map[string]any)
		assert.Contains(t, props, "project")
		return
	}
	t.Fatal("keyorix_list_secrets not advertised")
}
