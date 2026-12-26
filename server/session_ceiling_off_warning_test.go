package main

import (
	"bytes"
	"log"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/config"
)

// ADR-135 D1: switching the session ceiling off with absolute_ttl "0" is logged at
// start-up like every other weakened setting; the unset 12h default is not.
func TestStartupWarnsWhenSessionCeilingSwitchedOff(t *testing.T) {
	logged := func(absoluteTTL string) string {
		var buf bytes.Buffer
		orig := log.Writer()
		log.SetOutput(&buf)
		defer log.SetOutput(orig)
		cfg := &config.Config{}
		cfg.Session.AbsoluteTTL = absoluteTTL
		warnInsecureSettingsInEffect(cfg)
		return buf.String()
	}

	off := logged("0")
	assert.Contains(t, off, "WARNING: session.insecure_disable_absolute_ceiling is in effect (true)")
	assert.Contains(t, off, "sessions have no absolute ceiling and can be refreshed forever")
	assert.Contains(t, off, `session.absolute_ttl is "0"; remove it for the 12h default`)

	for _, raw := range []string{"", "12h"} {
		assert.NotContains(t, logged(raw), "insecure_disable_absolute_ceiling", "absolute_ttl %q keeps a ceiling", raw)
	}
}
