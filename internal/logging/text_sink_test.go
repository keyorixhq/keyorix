package logging

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// KXSAN-5: what each log format does with text a caller built into a message or a field.
// Pinned as observed so a change is deliberate; the text-safety map
// (docs/security/text-safety-map.md) links here for the log sink.
//
//   - JSON format: the whole line is one JSON object, so every control character is escaped
//     and no value can start a line.
//   - Text format, key=value fields: CR and LF become a space; other control characters and
//     bidirectional formatting characters are written as they are.
//   - Text format, message: written as given after Redact (no line-break handling), so a
//     message built from user text keeps its own line breaks.

func logHostile() map[string]string {
	return map[string]string{
		"line-feed": "a" + string(rune(0x0a)) + "INFO forged",
		"esc":       "a" + string(rune(0x1b)) + "[2Kb",
		"bidi":      "a" + string(rune(0x202e)) + "b",
	}
}

func TestLogFormats_JSONNeverBreaksTheLine(t *testing.T) {
	for label, v := range logHostile() {
		t.Run(label, func(t *testing.T) {
			buf := captureStd(t, FormatJSON)
			Event(context.Background(), LevelInfo, "msg "+v, "field", v)
			out := strings.TrimRight(buf.String(), "\n")
			assert.NotContains(t, out, "\n", "a JSON log record must stay on one line")
			assert.True(t, json.Valid([]byte(out)), "not valid JSON: %q", out)
			for _, r := range out {
				assert.GreaterOrEqual(t, r, rune(0x20), "raw control character in a JSON record")
			}
		})
	}
}

func TestLogFormats_TextFieldValues(t *testing.T) {
	line := Line(context.Background(), LevelInfo, "m", "field", logHostile()["line-feed"])
	assert.NotContains(t, line, "\n", "a key=value field must not carry a line break")

	esc := Line(context.Background(), LevelInfo, "m", "field", logHostile()["esc"])
	assert.Contains(t, esc, string(rune(0x1b)), "pinned: other control characters are written as given in text mode")
}

func TestLogFormats_TextMessageKeepsItsLineBreaks(t *testing.T) {
	jsonMode.Store(false)
	line := Line(context.Background(), LevelInfo, "m "+logHostile()["line-feed"])
	require.Contains(t, line, "\n", "pinned: the text-mode message is not line-break filtered; build messages from fixed text and pass user text as fields")
}
