package deploy

import (
	"slices"
	"strings"
	"testing"
)

// HELM-GUARD-TESTS-1, guard kxop.scope (deploy/helm/keyorix-operator/templates/_helpers.tpl,
// the `fail` in the "kxop.scope" define): rbac.clusterScoped=true together with a
// non-empty watchNamespaces is refused as "mutually exclusive (ADR-076)". The CI shell
// step in ci.yml stays; this is the local test that fails when a chart refactor drops the guard.
//
// The guard sits in a helper that rbac.yaml and deployment.yaml both include, so it
// must fire whatever else is switched off, and whichever way the two values reach the
// chart (--set, or a values file carried over from a prior release).

const opScopeRefusal = "mutually exclusive (ADR-076)"

func TestHelmOperatorScope_ContradictionIsRefused(t *testing.T) {
	prior := hgValuesFile(t, "rbac:\n  clusterScoped: true\n")
	priorNS := hgValuesFile(t, "watchNamespaces:\n  - team-a\n")
	priorBoth := hgValuesFile(t, "rbac:\n  clusterScoped: true\nwatchNamespaces:\n  - team-a\n")

	cases := []struct {
		name string
		args []string
		ns   string // the watchNamespaces list the message must echo
	}{
		{"clusterScoped and one namespace", hgSets("rbac.clusterScoped=true", "watchNamespaces={team-a}"), `["team-a"]`},
		{"clusterScoped and two namespaces", hgSets("rbac.clusterScoped=true", "watchNamespaces={team-a,team-b}"), `["team-a","team-b"]`},
		// rbac.create is not a key of this chart's values (the ServiceAccount has
		// serviceAccount.create); the render must refuse regardless of either.
		{"with rbac.create=false", hgSets("rbac.clusterScoped=true", "watchNamespaces={team-a}", "rbac.create=false"), `["team-a"]`},
		{"with serviceAccount.create=false", hgSets("rbac.clusterScoped=true", "watchNamespaces={team-a}", "serviceAccount.create=false"), `["team-a"]`},
		// K8S-5: values of a prior release reach `helm upgrade` through -f / --reuse-values;
		// the contradiction must be caught however the two halves arrive.
		{"prior release clusterScoped, upgrade adds watchNamespaces", append([]string{"-f", prior}, hgSets("watchNamespaces={team-a}")...), `["team-a"]`},
		{"prior release watchNamespaces, upgrade sets clusterScoped", append([]string{"-f", priorNS}, hgSets("rbac.clusterScoped=true")...), `["team-a"]`},
		{"prior release carries both", []string{"-f", priorBoth}, `["team-a"]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := hgRender(t, "keyorix-operator", tc.args...)
			hgRefused(t, out, err, opScopeRefusal, "rbac.clusterScoped=true and watchNamespaces="+tc.ns)
			if strings.Contains(out, "kind: Deployment") || strings.Contains(out, "kind: ClusterRoleBinding") {
				t.Errorf("a refused render must not emit manifests:\n%s", out)
			}
		})
	}
}

// Each single scope path still renders, and the RBAC binding agrees with the manager
// flag, so the guard is not over-broad (it refuses the combination, not either half).
func TestHelmOperatorScope_EachSinglePathRenders(t *testing.T) {
	flagOf := func(docs []map[string]any) string {
		d := npFindNamed(docs, "Deployment", "kx-keyorix-operator")
		if d == nil {
			t.Fatal("no operator Deployment rendered")
		}
		var flag string
		for _, a := range npSlice(npNested(d, "spec", "template", "spec", "containers")) {
			c, _ := a.(map[string]any)
			for _, arg := range npSlice(c["args"]) {
				if s, _ := arg.(string); strings.HasPrefix(s, "-watch-namespaces=") || s == "-all-namespaces" {
					flag = s
				}
			}
		}
		return flag
	}
	bindings := func(docs []map[string]any, kind string) (namespaces []string) {
		for _, d := range docs {
			if d["kind"] == kind {
				md, _ := d["metadata"].(map[string]any)
				if name, _ := md["name"].(string); name == "kx-keyorix-operator" {
					ns, _ := md["namespace"].(string)
					namespaces = append(namespaces, ns)
				}
			}
		}
		return namespaces
	}

	cases := []struct {
		name     string
		args     []string
		flag     string
		roleBind []string // namespaces of the namespaced RoleBinding(s)
		cluster  bool     // a ClusterRoleBinding
	}{
		{"default: the release namespace only", []string{"--namespace", "ops"}, "-watch-namespaces=ops", []string{"ops"}, false},
		{"watchNamespaces only", append([]string{"--namespace", "ops"}, hgSets("watchNamespaces={team-a,team-b}")...), "-watch-namespaces=team-a,team-b", []string{"team-a", "team-b"}, false},
		{"clusterScoped only", hgSets("rbac.clusterScoped=true"), "-all-namespaces", nil, true},
		{"clusterScoped only, serviceAccount.create=false", hgSets("rbac.clusterScoped=true", "serviceAccount.create=false"), "-all-namespaces", nil, true},
		// A values file with an explicit empty list (--set watchNamespaces={} would give [""]).
		{"explicit empty watchNamespaces with clusterScoped", []string{"-f", hgValuesFile(t, "watchNamespaces: []\nrbac:\n  clusterScoped: true\n")}, "-all-namespaces", nil, true},
		{"clusterScoped=false with watchNamespaces", hgSets("rbac.clusterScoped=false", "watchNamespaces={team-a}"), "-watch-namespaces=team-a", []string{"team-a"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := hgRender(t, "keyorix-operator", tc.args...)
			hgRendered(t, out, err)
			docs := decodeAll(t, out)
			if got := flagOf(docs); got != tc.flag {
				t.Errorf("manager flag = %q, want %q", got, tc.flag)
			}
			if got := bindings(docs, "ClusterRoleBinding"); (len(got) == 1) != tc.cluster {
				t.Errorf("ClusterRoleBinding present = %v, want %v", len(got) == 1, tc.cluster)
			}
			// The leader-election RoleBinding has another name and is not counted.
			if got := bindings(docs, "RoleBinding"); !slices.Equal(got, tc.roleBind) {
				t.Errorf("namespaced RoleBinding namespaces = %v, want %v", got, tc.roleBind)
			}
		})
	}
}
