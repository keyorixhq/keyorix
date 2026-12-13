package core

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPanicText_IsOneLine(t *testing.T) {
	for _, v := range []any{forgedPanic, errors.New(forgedPanic), "a\rb", "a b"} {
		got := panicText(v)
		assert.NotContains(t, got, "\n")
		assert.NotContains(t, got, "\r")
		assert.True(t, strings.HasPrefix(got, `"`) && strings.HasSuffix(got, `"`), "quoted: %s", got)
	}
}
