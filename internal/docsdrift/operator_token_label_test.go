package docsdrift

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// N16-FIXES-1: the operator refuses a tokenSecretRef Secret that lacks the
// secrets.keyorix.io/token-secret=true label (operator/internal/controller/
// keyorixsecret_controller.go), so a doc that tells the reader to create the token Secret
// must also tell them to label it, or the first sync fails with a SyncError.
//
// What it reads: the label name and value from the controller's own constants, and each
// file in operatorTokenDocs that contains a `create secret generic keyorix-token`
// command. What it does NOT read: other docs or Secrets with other names (the ESO docs
// use a different Secret and a different consumer), and it does not check that the label
// command comes after the create command, only that the file carries it.

var operatorTokenDocs = []string{
	"docs/k8s-operator.md",
	"docs/howto-enable-k8s-operator.md",
	"deploy/helm/keyorix-operator/templates/NOTES.txt",
	"deploy/helm/keyorix-operator/examples/keyorixsecret.yaml",
}

var (
	tokenLabelNameRe  = regexp.MustCompile(`tokenSecretLabel\s*=\s*"([^"]+)"`)
	tokenLabelValueRe = regexp.MustCompile(`tokenSecretValue\s*=\s*"([^"]+)"`)
)

func TestOperatorDocsLabelTheTokenSecret(t *testing.T) {
	root := repoRoot(t)
	src, err := os.ReadFile(filepath.Join(root, "operator/internal/controller/keyorixsecret_controller.go")) // #nosec G304 -- fixed path under the repo root
	if err != nil {
		t.Fatal(err)
	}
	name, value := tokenLabelNameRe.FindSubmatch(src), tokenLabelValueRe.FindSubmatch(src)
	if name == nil || value == nil {
		t.Fatal("tokenSecretLabel / tokenSecretValue not found in the operator controller: update this test with the rename")
	}
	want := string(name[1]) + "=" + string(value[1])

	checked := 0
	for _, rel := range operatorTokenDocs {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) // #nosec G304 -- fixed list under the repo root
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		if !strings.Contains(text, "create secret generic keyorix-token") {
			continue
		}
		checked++
		if !strings.Contains(text, want) {
			t.Errorf("%s tells the reader to create the keyorix-token Secret but never labels it %s; the operator rejects an unlabelled token Secret", rel, want)
		}
	}
	if checked < 3 {
		t.Fatalf("only %d operator docs create keyorix-token: the file list is stale", checked)
	}
}
