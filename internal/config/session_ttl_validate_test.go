package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// PILOT-RUN-TAILS-1 item 3 (#5298): a bad session.access_ttl / absolute_ttl used
// to fall back to the default silently (24h / no ceiling), so a typo such as
// "30 minutes" kept a far longer lifetime than the operator meant, without a
// word. Validate refuses it.
func TestValidate_SessionTTLs(t *testing.T) {
	cases := []struct {
		name    string
		session SessionConfig
		wantErr string // substring of the refusal; "" = valid
	}{
		{"unset", SessionConfig{}, ""},
		{"valid access and absolute", SessionConfig{AccessTTL: "30m", AbsoluteTTL: "12h"}, ""},
		{"valid access only", SessionConfig{AccessTTL: "24h"}, ""},
		// "0" is the documented spelling of "no absolute ceiling" (config_session.go).
		{"absolute zero keeps meaning no ceiling", SessionConfig{AbsoluteTTL: "0"}, ""},
		{"absolute zero duration keeps meaning no ceiling", SessionConfig{AbsoluteTTL: "0s"}, ""},

		{"access zero", SessionConfig{AccessTTL: "0"}, "session.access_ttl"},
		{"access zero duration", SessionConfig{AccessTTL: "0s"}, "session.access_ttl"},
		{"access negative", SessionConfig{AccessTTL: "-5m"}, "session.access_ttl"},
		{"access unparsable", SessionConfig{AccessTTL: "30 minutes"}, "session.access_ttl"},
		{"access bare number", SessionConfig{AccessTTL: "30"}, "session.access_ttl"},
		{"absolute negative", SessionConfig{AbsoluteTTL: "-1h"}, "session.absolute_ttl"},
		{"absolute unparsable", SessionConfig{AbsoluteTTL: "12 hours"}, "session.absolute_ttl"},
		{"absolute bare number", SessionConfig{AbsoluteTTL: "12"}, "session.absolute_ttl"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{}
			cfg.Server.HTTP.Port = "8080"
			cfg.Server.GRPC.Port = "9090"
			cfg.Storage.Type = "local"
			cfg.Storage.Database.Path = "./test.db"
			cfg.Session = tc.session
			err := cfg.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			// The refusal names the value so the operator sees what was wrong.
			assert.Contains(t, err.Error(), `"`+map[string]string{
				"session.access_ttl":   tc.session.AccessTTL,
				"session.absolute_ttl": tc.session.AbsoluteTTL,
			}[tc.wantErr]+`"`)
		})
	}
}
