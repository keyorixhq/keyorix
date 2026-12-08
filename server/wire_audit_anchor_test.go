package main

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
)

// A configured anchor directory that is missing refuses the start (ADR-127
// §5.4 row 1): an unmounted volume must not turn rollback detection off.
func TestWireAuditAnchorPublication_MissingDirRefusesStart(t *testing.T) {
	cfg := &config.Config{}
	cfg.Audit.AnchorPublication.Dir = filepath.Join(t.TempDir(), "not-mounted")
	err := wireAuditAnchorPublication(&coreWiring{cfg: cfg})
	require.Error(t, err)
	require.Contains(t, err.Error(), "audit.anchor_publication.dir")
	require.Contains(t, err.Error(), "the server never creates it")
}

func TestWireAuditAnchorPublication_UnsetIsANoOp(t *testing.T) {
	require.NoError(t, wireAuditAnchorPublication(&coreWiring{cfg: &config.Config{}}))
}

// A directory set without a checkpoint key (storage.encryption.enabled
// false) cannot publish or read anything: the start says so on a SECURITY
// line instead of turning detection off in silence.
func TestWireAuditAnchorPublication_NoCheckpointKeyLogsSecurity(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	cfg := &config.Config{}
	cfg.Audit.AnchorPublication.Dir = t.TempDir()
	require.NoError(t, wireAuditAnchorPublication(&coreWiring{cfg: cfg, core: &core.KeyorixCore{}}))
	require.Contains(t, buf.String(), "SECURITY: audit.anchor_publication.dir")
	require.Contains(t, buf.String(), "no audit checkpoint key")
}
