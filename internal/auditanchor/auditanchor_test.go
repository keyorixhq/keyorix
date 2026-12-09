package auditanchor_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/auditanchor"
	"github.com/keyorixhq/keyorix/internal/auditverify"
)

// ANCHOR-TAILS-L6: the reads of the anchor directory honour ctx. A read whose
// ctx has ended is an error, never an empty or partial list (an empty list
// would read as "nothing published", which the caller would act on).
func TestAnchorDirReads_EndedContext_ErrorNotEmptyList(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	files, err := auditverify.ReadAnchorDirContext(ctx, dir)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, files)
	require.Contains(t, err.Error(), dir)

	got, err := auditanchor.New(dir).ReadAuditAnchors(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, got)

	_, err = auditanchor.CheckAtStart(ctx, dir)
	require.Error(t, err, "a start-up check that cannot finish refuses the start")
	require.ErrorIs(t, err, context.Canceled)
	require.Contains(t, err.Error(), dir)

	warning, err := auditanchor.CheckAtStart(context.Background(), dir)
	require.NoError(t, err, "test premise: the same directory passes with a live ctx")
	require.Empty(t, warning)
}
