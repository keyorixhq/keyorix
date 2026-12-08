package main

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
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
