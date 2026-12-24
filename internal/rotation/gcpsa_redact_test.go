//go:build !nogcp

package rotation

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The redaction keeps the wrapped cause, so timeout and cancellation checks still work.
func TestRedactGCPURLErr(t *testing.T) {
	ue := &url.Error{Op: "Delete", URL: "http://h/v1/projects/" + errEchoCanary + "/keys/a", Err: context.DeadlineExceeded}
	for what, in := range map[string]error{"bare": ue, "wrapped": fmt.Errorf("do: %w", ue)} {
		out := redactGCPURLErr(in)
		assert.NotContains(t, out.Error(), errEchoCanary, what)
		assert.ErrorIs(t, out, context.DeadlineExceeded, what)
		var got *url.Error
		require.ErrorAs(t, out, &got, what)
		assert.True(t, got.Timeout(), what)
	}
	plain := errors.New("denied")
	assert.Same(t, plain, redactGCPURLErr(plain))
	assert.NoError(t, redactGCPURLErr(nil))
}
