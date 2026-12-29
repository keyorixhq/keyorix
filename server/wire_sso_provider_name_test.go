package main

import (
	"bytes"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A provider whose name contains ':' is kept out of the provider map even when its
// IdP is reachable and the rest of its config is valid, and the log says why. The
// same provider under a valid name is registered, so the skip comes from the name.
func TestBuildSSOProviders_SkipsProviderNameWithColon(t *testing.T) {
	srv := idpServer(t, false, http.StatusOK)
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	providers, _, n := buildSSOProviders(ssoWith("corp:x", srv.URL))
	assert.Zero(t, n)
	assert.NotContains(t, providers, "corp:x")
	assert.Contains(t, buf.String(), `SECURITY: SSO provider "corp:x": the name contains ':'`)
	assert.Contains(t, buf.String(), "; skipping")

	providers, _, n = buildSSOProviders(ssoWith("corp", srv.URL))
	assert.Equal(t, 1, n)
	assert.Contains(t, providers, "corp")
}

// The real binary refuses to boot on a provider name with ':', with the
// "Configuration is invalid" banner and a message that names the provider.
func TestBoot_SSOProviderNameWithColon_RefusesToStart(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the server")
	}

	e := newEdgeInstall(t, buildServerBinary(t), true)
	cfgPath := e.dir + "/keyorix.yaml"
	raw, err := os.ReadFile(cfgPath) //nolint:gosec // test path
	require.NoError(t, err)
	sso := "\nsso:\n  enabled: true\n  providers:\n    - name: \"corp:x\"\n      issuer: \"https://127.0.0.1:1\"\n" +
		"      client_id: kx-test\n      client_secret: throwaway\n" +
		"      redirect_url: \"http://127.0.0.1/auth/sso/corp/callback\"\n"
	require.NoError(t, os.WriteFile(cfgPath, append(raw, sso...), 0o600))

	p := e.start("")
	t.Cleanup(func() { e.kill9(p) })
	select {
	case <-p.exited:
	case <-time.After(45 * time.Second):
		t.Fatalf("the server did not refuse to start:\n%s", e.logTail())
	}
	assert.False(t, p.cmd.ProcessState.Success(), "the refusal must exit non-zero")
	logged, err := os.ReadFile(e.log) //nolint:gosec // test path
	require.NoError(t, err)
	out := string(logged)
	for _, want := range []string{"Configuration is invalid", `"corp:x"`, "contain ':'", "rename the provider"} {
		assert.True(t, strings.Contains(out, want), "log does not contain %q:\n%s", want, e.logTail())
	}
}
