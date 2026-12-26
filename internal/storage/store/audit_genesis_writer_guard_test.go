package store

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuditGenesisVersion_OnlyTheRestartWriterAssignsIt: no non-test file of
// this package but the restart transaction (local_audit_segment_restart.go)
// assigns hash version 4, so the append path (LogAuditEvent, the flusher)
// never writes a genesis row; its encoder has no version 4 either
// (TestAuditHashV4_GoldenVectors). It does not see a version written as the
// literal 4 or through another package's constant.
func TestAuditGenesisVersion_OnlyTheRestartWriterAssignsIt(t *testing.T) {
	assign := regexp.MustCompile(`[^=!<>:]:?=\s*auditHashVersionGenesis\b`)
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	var writers []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f) // #nosec G304 -- a file of this package
		require.NoError(t, err)
		if assign.Match(b) {
			writers = append(writers, f)
		}
	}
	assert.Equal(t, []string{"local_audit_segment_restart.go"}, writers,
		"only the restart transaction assigns hash version 4")
}
