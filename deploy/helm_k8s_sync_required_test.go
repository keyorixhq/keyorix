package deploy

import (
	"strings"
	"testing"
)

// HELM-GUARD-TESTS-1, keyorix-k8s-sync chart: the three values the agent cannot run
// without are refused at render time, each with its own message:
//
//	templates/configmap.yaml   required "keyorix.url is required"
//	templates/configmap.yaml   fail "keyorix.projectID is required" (Sprig's `required`
//	                           lets the numeric zero through, hence the explicit fail)
//	templates/deployment.yaml  required "keyorix.tokenSecret.name is required"
//
// Each test omits exactly one value while the other two are set, so a refusal can only
// come from that guard, and the positive case sets all three.

var k8sSyncAll = map[string]string{
	"url":       "keyorix.url=https://keyorix.example",
	"projectID": "keyorix.projectID=7",
	"token":     "keyorix.tokenSecret.name=kx-token",
}

func k8sSyncSets(drop string, extra ...string) []string {
	var sets []string
	for _, k := range []string{"url", "projectID", "token"} {
		if k != drop {
			sets = append(sets, k8sSyncAll[k])
		}
	}
	return hgSets(append(sets, extra...)...)
}

func TestHelmK8sSyncRequired_AllSetRenders(t *testing.T) {
	out, err := hgRender(t, "keyorix-k8s-sync", k8sSyncSets("")...)
	hgRendered(t, out, err)
	for _, want := range []string{`keyorix_url: "https://keyorix.example"`, "project_id: 7", "secretName: kx-token"} {
		if !strings.Contains(out, want) {
			t.Errorf("render lacks %q:\n%s", want, out)
		}
	}
}

func TestHelmK8sSyncRequired_MissingValueIsRefused(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no keyorix.url", k8sSyncSets("url"), "keyorix.url is required"},
		{"empty keyorix.url", k8sSyncSets("url", "keyorix.url="), "keyorix.url is required"},
		{"no keyorix.projectID", k8sSyncSets("projectID"), "keyorix.projectID is required"},
		{"keyorix.projectID=0", k8sSyncSets("projectID", "keyorix.projectID=0"), "keyorix.projectID is required"},
		{"no keyorix.tokenSecret.name", k8sSyncSets("token"), "keyorix.tokenSecret.name is required"},
		{"empty keyorix.tokenSecret.name", k8sSyncSets("token", "keyorix.tokenSecret.name="), "keyorix.tokenSecret.name is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := hgRender(t, "keyorix-k8s-sync", tc.args...)
			hgRefused(t, out, err, tc.want)
		})
	}
}

// Defaults alone (nothing set) must also be refused, and name the first missing value.
func TestHelmK8sSyncRequired_DefaultsAreRefused(t *testing.T) {
	out, err := hgRender(t, "keyorix-k8s-sync")
	hgRefused(t, out, err, "is required")
}
