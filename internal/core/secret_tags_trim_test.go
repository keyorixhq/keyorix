package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/i18n"
)

// TestNormalizeTags_TrimsBeforeRejectingControlCharacters is the #5066 regression.
// #4965 ran the control-character check on the raw text, so `prod<TAB>` or a pasted
// trailing CRLF answered 400 where it used to be trimmed. Padding is trimmed first;
// only a control character inside the trimmed value is refused.
func TestNormalizeTags_TrimsBeforeRejectingControlCharacters(t *testing.T) {
	t.Parallel()
	require.NoError(t, i18n.InitializeForTesting())

	cases := []struct {
		name    string
		in      string
		want    string // expected stored tag when accepted
		wantErr bool
	}{
		{name: "trailing tab", in: "prod\t", want: "prod"},
		{name: "leading tab", in: "\tprod", want: "prod"},
		{name: "trailing CRLF", in: "prod\r\n", want: "prod"},
		{name: "trailing LF", in: "prod\n", want: "prod"},
		{name: "trailing NEL", in: "prod\u0085", want: "prod"},
		{name: "mixed padding", in: " \t Prod \r\n", want: "prod"},
		{name: "inner space is kept", in: "tier 1", want: "tier 1"},
		{name: "inner tab", in: "pr\tod", wantErr: true},
		{name: "inner CRLF", in: "pr\r\nod", wantErr: true},
		{name: "NUL", in: "\x00", wantErr: true},
		{name: "trailing NUL is not padding", in: "prod\x00", wantErr: true},
		{name: "NUL after padding", in: "prod\t\x00", wantErr: true},
		{name: "inner NUL", in: "pr\x00od", wantErr: true},
		{name: "invalid UTF-8", in: "prod\xff", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := normalizeTags([]string{tc.in})
			if tc.wantErr {
				require.Error(t, err)
				assert.Nil(t, got)
				assert.Contains(t, err.Error(), "tag 1", "the error names the position, not the value")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []string{tc.want}, got)
		})
	}

	t.Run("whitespace-only entries are dropped and padded duplicates collapse", func(t *testing.T) {
		t.Parallel()
		got, err := normalizeTags([]string{"\t", "\r\n", "prod\t", "PROD\r\n", "prod"})
		require.NoError(t, err)
		assert.Equal(t, []string{"prod"}, got)
	})
}
