// name_text.go — the boundary rule for free-charset resource names: a secret or folder
// name, a rotation policy, notification channel, dynamic-secret config, secret template
// or rejection reason template name may not hold a control character, a bidirectional
// formatting character or invalid UTF-8 (pkg/textsafety.CheckName). Such a name is
// refused, never rewritten. Names with a stricter charset of their own (project,
// environment, group, role, username) are not routed through here.
//
// Rows stored before this rule stay readable and keep their name: an update that leaves
// the name unchanged is not refused. Output encoders (CLI, email body) cover them.
// TestEveryNameEntryPointChecksNameText keeps every entry point on this rule.
package core

import (
	"fmt"

	"github.com/keyorixhq/keyorix/pkg/textsafety"
)

// checkNameText refuses a name that textsafety.CheckName rejects. The message names the
// field ("secret name", "rotation policy name", ...) and never repeats the name: it may
// hold the very characters being refused. field is the request field for
// ValidationField ("name", "new_name"). Callers wrap the result in their path's own
// refusal type, so the transport answers it like that path's other input errors.
func checkNameText(kind, field, name string) error {
	if textsafety.CheckName(name) != nil {
		return refuseField(field, fmt.Errorf("%s must not contain control characters, bidirectional formatting characters or invalid UTF-8", kind))
	}
	return nil
}
