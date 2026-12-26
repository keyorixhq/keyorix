package deploy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// INFOSEC-OPERATOR-CHART-1, guard kxop.serverNamespaceGuard
// (deploy/helm/keyorix-operator/templates/_helpers.tpl; REDTEAM D-5,
// FABLE-INFOSEC-OPERATOR-1 F1): the operator chart refuses to bind its Secret grant to a
// namespace that holds the Keyorix server, unless insecureAllowServerNamespace=true.
//
// The guard lives behind Helm's `lookup`, so, as in helm_secure_baseline_lookup_test.go,
// `helm install --dry-run=server` is pointed (KUBECONFIG) at an in-process fake API
// server. It answers discovery and LIST /apis/apps/v1/namespaces/<ns>/deployments with
// the Deployments a case registers. The real helm binary and the real chart run; only
// the cluster is fake. `install --dry-run` (not `template`) is used so NOTES.txt is
// printed too.
//
// Not covered here: a real API server (RBAC for the lookup, admission) and a real
// `helm install` of both charts into one namespace; that is the kind run on the e2e VM.

// osDeploy is a Deployment as the fake API server lists it.
type osDeploy struct {
	name   string
	labels map[string]string
}

// serverChartDeploy carries the labels the keyorix chart puts on its server Deployment
// (deploy/helm/keyorix/templates/server-deployment.yaml: keyorix.labels plus
// app.kubernetes.io/component: server).
func serverChartDeploy(name string) osDeploy {
	return osDeploy{name: name, labels: map[string]string{
		"helm.sh/chart":                "keyorix-0.98.0",
		"app.kubernetes.io/name":       "keyorix",
		"app.kubernetes.io/instance":   "kx",
		"app.kubernetes.io/managed-by": "Helm",
		"app.kubernetes.io/component":  "server",
	}}
}

// fakeKubeDeployments serves discovery for the operator chart's kinds and the
// Deployment list of each namespace in deploys. Namespaces in forbidden answer 403.
func fakeKubeDeployments(t *testing.T, deploys map[string][]osDeploy, forbidden ...string) string {
	t.Helper()
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	type res struct {
		name, kind string
		namespaced bool
	}
	resourceList := func(gv string, rs []res) map[string]any {
		var out []map[string]any
		for _, r := range rs {
			out = append(out, map[string]any{"name": r.name, "singularName": strings.ToLower(r.kind),
				"namespaced": r.namespaced, "kind": r.kind, "verbs": []string{"get", "list", "create", "patch", "delete"}})
		}
		return map[string]any{"kind": "APIResourceList", "groupVersion": gv, "resources": out}
	}
	core := []res{{"secrets", "Secret", true}, {"configmaps", "ConfigMap", true},
		{"serviceaccounts", "ServiceAccount", true}, {"services", "Service", true}}
	groups := map[string][]res{
		"apps":              {{"deployments", "Deployment", true}},
		"networking.k8s.io": {{"networkpolicies", "NetworkPolicy", true}},
		"policy":            {{"poddisruptionbudgets", "PodDisruptionBudget", true}},
		"rbac.authorization.k8s.io": {{"roles", "Role", true}, {"rolebindings", "RoleBinding", true},
			{"clusterroles", "ClusterRole", false}, {"clusterrolebindings", "ClusterRoleBinding", false}},
		"apiextensions.k8s.io": {{"customresourcedefinitions", "CustomResourceDefinition", false}},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]string{"major": "1", "minor": "29", "gitVersion": "v1.29.0"})
	})
	mux.HandleFunc("/api", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"kind": "APIVersions", "versions": []string{"v1"}})
	})
	mux.HandleFunc("/api/v1", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, resourceList("v1", core))
	})
	mux.HandleFunc("/apis", func(w http.ResponseWriter, _ *http.Request) {
		var gs []map[string]any
		for g := range groups {
			gv := map[string]string{"groupVersion": g + "/v1", "version": "v1"}
			gs = append(gs, map[string]any{"name": g, "versions": []any{gv}, "preferredVersion": gv})
		}
		writeJSON(w, 200, map[string]any{"kind": "APIGroupList", "apiVersion": "v1", "groups": gs})
	})
	for g, rs := range groups {
		mux.HandleFunc("/apis/"+g+"/v1", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, 200, resourceList(g+"/v1", rs))
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// LIST /apis/apps/v1/namespaces/<ns>/deployments is the guard's lookup.
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if r.Method == http.MethodGet && len(parts) == 6 && parts[0] == "apis" && parts[1] == "apps" &&
			parts[3] == "namespaces" && parts[5] == "deployments" {
			ns := parts[4]
			if slices.Contains(forbidden, ns) {
				writeJSON(w, 403, map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure",
					"reason": "Forbidden", "code": 403,
					"message": `deployments.apps is forbidden: cannot list resource "deployments" in namespace "` + ns + `"`})
				return
			}
			items := []map[string]any{}
			for _, d := range deploys[ns] {
				items = append(items, map[string]any{"apiVersion": "apps/v1", "kind": "Deployment",
					"metadata": map[string]any{"name": d.name, "namespace": ns, "labels": d.labels}})
			}
			writeJSON(w, 200, map[string]any{"kind": "DeploymentList", "apiVersion": "apps/v1",
				"metadata": map[string]any{}, "items": items})
			return
		}
		// Helm probes each rendered object by name; NotFound is the right answer.
		writeJSON(w, 404, map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	kubeconfig := "apiVersion: v1\nkind: Config\ncurrent-context: fake\n" +
		"clusters:\n- name: fake\n  cluster:\n    server: " + srv.URL + "\n" +
		"contexts:\n- name: fake\n  context:\n    cluster: fake\n    user: fake\n" +
		"users:\n- name: fake\n  user: {}\n"
	path := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(path, []byte(kubeconfig), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// opInstallDryRun runs `helm install kx <operator chart> --dry-run=server -n <ns>`
// against the fake cluster and returns stdout+stderr (manifests and NOTES).
func opInstallDryRun(t *testing.T, kubeconfig, ns string, sets ...string) (string, error) {
	t.Helper()
	requireHelm(t)
	args := []string{"install", "kx", hgChart("keyorix-operator"), "--dry-run=server",
		"--disable-openapi-validation", "--skip-crds", "--namespace", ns}
	args = append(args, hgSets(sets...)...)
	var out bytes.Buffer
	cmd := exec.Command("helm", args...) //nolint:gosec // fixed binary, chart path and test-owned flags
	cmd.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig)
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

const opServerNSRefusal = "holds the Keyorix server"

func TestHelmOperatorServerNamespace_Refused(t *testing.T) {
	renamed := serverChartDeploy("kx-custom-server")
	renamed.labels["app.kubernetes.io/name"] = "custom" // server chart nameOverride=custom
	nameOnly := serverChartDeploy("kx-keyorix-server")
	delete(nameOnly.labels, "helm.sh/chart") // e.g. a post-renderer that strips helm labels

	cases := []struct {
		name    string
		deploys map[string][]osDeploy
		ns      string
		sets    []string
		badNS   string
		badName string
	}{
		{"default scope, server in the release namespace",
			map[string][]osDeploy{"keyorix": {serverChartDeploy("kx-keyorix-server")}},
			"keyorix", nil, "keyorix", "kx-keyorix-server"},
		{"server chart installed with nameOverride",
			map[string][]osDeploy{"keyorix": {renamed}},
			"keyorix", nil, "keyorix", "kx-custom-server"},
		{"server without the helm.sh/chart label",
			map[string][]osDeploy{"keyorix": {nameOnly}},
			"keyorix", nil, "keyorix", "kx-keyorix-server"},
		{"watchNamespaces names the server namespace",
			map[string][]osDeploy{"app": {{name: "web", labels: map[string]string{"app": "web"}}},
				"keyorix": {serverChartDeploy("kx-keyorix-server")}},
			"keyorix-system", []string{"watchNamespaces={app,keyorix}"}, "keyorix", "kx-keyorix-server"},
		{"upgrade carrying a prior release's watchNamespaces through a values file",
			map[string][]osDeploy{"keyorix": {serverChartDeploy("kx-keyorix-server")}},
			"keyorix-system", []string{"watchNamespaces[0]=keyorix"}, "keyorix", "kx-keyorix-server"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kc := fakeKubeDeployments(t, tc.deploys)
			out, err := opInstallDryRun(t, kc, tc.ns, tc.sets...)
			hgRefused(t, out, err, opServerNSRefusal,
				`namespace "`+tc.badNS+`"`, `Deployment "`+tc.badName+`"`, "insecureAllowServerNamespace=true")
			if strings.Contains(out, "kind: RoleBinding") || strings.Contains(out, "kind: Deployment\n") {
				t.Errorf("a refused render must not emit manifests:\n%s", out)
			}
		})
	}
}

// The guard refuses only the server: the documented layouts and look-alike workloads
// still install, so it is not over-broad.
func TestHelmOperatorServerNamespace_AllowedLayouts(t *testing.T) {
	web := serverChartDeploy("kx-keyorix-web")
	web.labels["app.kubernetes.io/component"] = "web"
	op := osDeploy{name: "kxop-keyorix-operator", labels: map[string]string{
		"helm.sh/chart": "keyorix-operator-0.95.1", "app.kubernetes.io/name": "keyorix-operator"}}
	otherServer := osDeploy{name: "api", labels: map[string]string{
		"helm.sh/chart": "other-1.0.0", "app.kubernetes.io/name": "other", "app.kubernetes.io/component": "server"}}

	cases := []struct {
		name    string
		deploys map[string][]osDeploy
		ns      string
		sets    []string
	}{
		{"empty cluster", nil, "ops", nil},
		{"documented layout: server in keyorix, operator in its own namespace",
			map[string][]osDeploy{"keyorix": {serverChartDeploy("kx-keyorix-server")}}, "keyorix-system", nil},
		{"watchNamespaces without the server namespace",
			map[string][]osDeploy{"keyorix": {serverChartDeploy("kx-keyorix-server")}},
			"keyorix-system", []string{"watchNamespaces={app,team-b}"}},
		{"keyorix web Deployment, another operator, a non-keyorix server",
			map[string][]osDeploy{"ops": {web, op, otherServer}}, "ops", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kc := fakeKubeDeployments(t, tc.deploys)
			out, err := opInstallDryRun(t, kc, tc.ns, tc.sets...)
			hgRendered(t, out, err)
			if !strings.Contains(out, "kind: Deployment") {
				t.Errorf("no operator Deployment in the render:\n%.3000s", out)
			}
			if !strings.Contains(out, "The chart refuses to bind the operator to a namespace that holds the Keyorix server") {
				t.Errorf("NOTES must say what the check covers:\n%.3000s", out)
			}
		})
	}
}

// insecureAllowServerNamespace=true and rbac.clusterScoped=true install next to the
// server, and NOTES.txt prints the warning for each.
func TestHelmOperatorServerNamespace_OverrideAndClusterScopeWarn(t *testing.T) {
	deploys := map[string][]osDeploy{"keyorix": {serverChartDeploy("kx-keyorix-server")}}
	cases := []struct {
		name string
		sets []string
		warn string
	}{
		{"explicit override", []string{"insecureAllowServerNamespace=true"}, "WARNING: insecureAllowServerNamespace=true"},
		{"cluster scope is not checked, only warned", []string{"rbac.clusterScoped=true"},
			"Do not run it on a cluster that hosts the\nKeyorix server"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kc := fakeKubeDeployments(t, deploys)
			out, err := opInstallDryRun(t, kc, "keyorix", tc.sets...)
			hgRendered(t, out, err)
			if !strings.Contains(out, tc.warn) {
				t.Errorf("NOTES must carry %q:\n%.4000s", tc.warn, out)
			}
		})
	}
}

// When helm cannot list Deployments in a checked namespace, the install fails with the
// API error instead of passing the check unseen (docs/k8s-operator.md says so).
func TestHelmOperatorServerNamespace_LookupForbiddenFailsClosed(t *testing.T) {
	kc := fakeKubeDeployments(t, nil, "keyorix")
	out, err := opInstallDryRun(t, kc, "keyorix")
	hgRefused(t, out, err, "forbidden")
}

// The documented limit: a render without a cluster connection (`helm template`, which is
// what Argo CD and Flux run) cannot see the server and does not refuse.
func TestHelmOperatorServerNamespace_TemplateWithoutClusterDoesNotCheck(t *testing.T) {
	out, err := hgRender(t, "keyorix-operator", "--namespace", "keyorix")
	hgRendered(t, out, err)
}
