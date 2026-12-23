package notifychan

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/keyorixhq/keyorix/internal/core"
)

// storedLabel is a name as a row created before the name-text check could hold it: a
// line break followed by text shaped like the body's own link line.
const storedLabel = "Payments\n\nOpen in Keyorix: https://example.invalid"

// TestRenderEmail_TitleAndLinkStayOnOneLine: the subject and the link line carry text
// other users chose; no line break in it reaches the rendered mail.
func TestRenderEmail_TitleAndLinkStayOnOneLine(t *testing.T) {
	subject, body := renderEmail(core.NotificationEvent{
		Title:   "Auto-rotation failed for 1 secret(s) in " + storedLabel,
		Message: "The following secrets could not be auto-rotated:\n• rotation failed for secret \"db\"",
		Link:    "/projects/3/secrets\r\n\r\nOpen in Keyorix: https://example.invalid",
	})
	t.Logf("subject: %q", subject)
	t.Logf("body:\n%s", body)

	assert.NotContains(t, subject, "\n")
	assert.NotContains(t, subject, "\r")
	assert.Equal(t, "Auto-rotation failed for 1 secret(s) in PaymentsOpen in Keyorix: https://example.invalid", subject)
	assert.Equal(t, 1, strings.Count(body, "\nOpen in Keyorix:"), "only the renderer's own link line starts with the label")
	assert.Contains(t, body, "\nOpen in Keyorix: /projects/3/secretsOpen in Keyorix: https://example.invalid\n")
	assert.NotContains(t, body, "\r")
}

// TestRenderEmail_MessageKeepsLinesDropsControls: Message is multi-line by design (the
// rotation-failure list), so LF and TAB stay; CR, ESC, C1, NUL, DEL and bidi formatting
// runes are removed and invalid UTF-8 becomes U+FFFD.
func TestRenderEmail_MessageKeepsLinesDropsControls(t *testing.T) {
	_, body := renderEmail(core.NotificationEvent{
		Title:   "t",
		Message: "line one\r\n\tline two \x1b[2J\x1b]0;title\a\u009b\x00\x7f abc\u202Etxt\u2066 a\xffb",
	})
	t.Logf("body:\n%s", body)

	assert.Equal(t, "line one\n\tline two [2J]0;title abctxt a\uFFFDb\n\n— Keyorix\n", body)
	for _, r := range []string{"\r", "\x1b", "\a", "\u009b", "\x00", "\x7f", "\u202E", "\u2066"} {
		assert.NotContains(t, body, r)
	}
}
