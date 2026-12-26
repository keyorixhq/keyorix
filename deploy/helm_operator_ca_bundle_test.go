package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// INFOSEC-OPERATOR-CHART-1, operator chart caBundle (FABLE-INFOSEC-OPERATOR-1 F2): one
// source (inline pem, existingConfigMap or existingSecret) is mounted read-only into the
// manager at /etc/keyorix-operator/ca/ca.crt and SSL_CERT_FILE points at it, replacing
// the Deployment patch scripts/k8s-e2e/run.sh applies by hand. Plain `helm template`
// renders; that the manager then trusts the CA on a real cluster is the kind run on the
// e2e VM, not this test.

const (
	opCAFile = "/etc/keyorix-operator/ca/ca.crt"
	opCADir  = "/etc/keyorix-operator/ca"
	opCAPEM  = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUTEST\n-----END CERTIFICATE-----\n"
)

// opCAPod returns the operator pod spec and its manager container.
func opCAPod(t *testing.T, docs []map[string]any) (pod, manager map[string]any) {
	t.Helper()
	d := npFindNamed(docs, "Deployment", "kx-keyorix-operator")
	if d == nil {
		t.Fatal("no operator Deployment rendered")
	}
	pod, _ = npNested(d, "spec", "template", "spec").(map[string]any)
	for _, c := range npSlice(pod["containers"]) {
		if m, _ := c.(map[string]any); m["name"] == "manager" {
			manager = m
		}
	}
	if manager == nil {
		t.Fatal("no manager container")
	}
	return pod, manager
}

func opCAEnv(manager map[string]any) (string, bool) {
	for _, e := range npSlice(manager["env"]) {
		if m, _ := e.(map[string]any); m["name"] == "SSL_CERT_FILE" {
			v, _ := m["value"].(string)
			return v, true
		}
	}
	return "", false
}

func opPEMFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHelmOperatorCABundle_Mounted(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		volKind   string // "configMap" or "secret"
		volName   string
		key       string
		configMap bool // the chart renders its own ConfigMap
	}{
		{"existingConfigMap, default key", hgSets("caBundle.existingConfigMap=keyorix-ca"), "configMap", "keyorix-ca", "ca.crt", false},
		{"existingConfigMap, custom key", hgSets("caBundle.existingConfigMap=keyorix-ca", "caBundle.key=root.pem"), "configMap", "keyorix-ca", "root.pem", false},
		{"existingSecret", hgSets("caBundle.existingSecret=keyorix-ca-secret", "caBundle.key=bundle.pem"), "secret", "keyorix-ca-secret", "bundle.pem", false},
		{"inline pem", []string{"--set-file", "caBundle.pem=" + opPEMFile(t, opCAPEM)}, "configMap", "kx-keyorix-operator-ca-bundle", "ca.crt", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := hgRender(t, "keyorix-operator", append([]string{"--namespace", "ops"}, tc.args...)...)
			hgRendered(t, out, err)
			docs := decodeAll(t, out)
			pod, manager := opCAPod(t, docs)

			if v, ok := opCAEnv(manager); !ok || v != opCAFile {
				t.Errorf("SSL_CERT_FILE = %q (set %v), want %q", v, ok, opCAFile)
			}
			var mounted bool
			for _, m := range npSlice(manager["volumeMounts"]) {
				vm, _ := m.(map[string]any)
				if vm["name"] == "ca-bundle" {
					mounted = vm["mountPath"] == opCADir && vm["readOnly"] == true
				}
			}
			if !mounted {
				t.Errorf("manager must mount ca-bundle read-only at %s: %v", opCADir, manager["volumeMounts"])
			}
			var vol map[string]any
			for _, v := range npSlice(pod["volumes"]) {
				if m, _ := v.(map[string]any); m["name"] == "ca-bundle" {
					vol = m
				}
			}
			if vol == nil {
				t.Fatalf("no ca-bundle volume: %v", pod["volumes"])
			}
			src, _ := vol[tc.volKind].(map[string]any)
			nameKey := "name"
			if tc.volKind == "secret" {
				nameKey = "secretName"
			}
			if src == nil || src[nameKey] != tc.volName {
				t.Fatalf("ca-bundle volume = %v, want %s %q", vol, tc.volKind, tc.volName)
			}
			items := npSlice(src["items"])
			if len(items) != 1 {
				t.Fatalf("want one projected item, got %v", items)
			}
			it, _ := items[0].(map[string]any)
			if it["key"] != tc.key || it["path"] != "ca.crt" {
				t.Errorf("item = %v, want key %q -> path ca.crt", it, tc.key)
			}

			cm := npFindNamed(docs, "ConfigMap", "kx-keyorix-operator-ca-bundle")
			if (cm != nil) != tc.configMap {
				t.Fatalf("chart ConfigMap rendered = %v, want %v", cm != nil, tc.configMap)
			}
			if cm != nil {
				data, _ := cm["data"].(map[string]any)
				if got, _ := data["ca.crt"].(string); strings.TrimSpace(got) != strings.TrimSpace(opCAPEM) {
					t.Errorf("ConfigMap ca.crt = %q, want the pem", got)
				}
			}
		})
	}
}

// No caBundle: nothing is mounted and SSL_CERT_FILE is not set, so the image's own
// roots stay in force (the default install is unchanged).
func TestHelmOperatorCABundle_AbsentByDefault(t *testing.T) {
	out, err := hgRender(t, "keyorix-operator", "--namespace", "ops")
	hgRendered(t, out, err)
	docs := decodeAll(t, out)
	pod, manager := opCAPod(t, docs)
	if _, ok := opCAEnv(manager); ok {
		t.Error("SSL_CERT_FILE must not be set without caBundle")
	}
	if pod["volumes"] != nil || manager["volumeMounts"] != nil {
		t.Errorf("no volumes without caBundle: %v %v", pod["volumes"], manager["volumeMounts"])
	}
	if strings.Contains(out, "ca-bundle") {
		t.Error("no ca-bundle object or annotation without caBundle")
	}
}

// An inline pem change changes the pod template (checksum annotation), so the manager,
// which reads its roots once at start, is rolled.
func TestHelmOperatorCABundle_InlineChangeRollsPod(t *testing.T) {
	sum := func(pem string) string {
		out, err := hgRender(t, "keyorix-operator", "--set-file", "caBundle.pem="+opPEMFile(t, pem))
		hgRendered(t, out, err)
		d := npFindNamed(decodeAll(t, out), "Deployment", "kx-keyorix-operator")
		ann, _ := npNested(d, "spec", "template", "metadata", "annotations").(map[string]any)
		s, _ := ann["checksum/ca-bundle"].(string)
		if len(s) != 64 {
			t.Fatalf("checksum/ca-bundle = %q, want a sha256", s)
		}
		return s
	}
	other := strings.Replace(opCAPEM, "TEST", "TES2", 1)
	if sum(opCAPEM) == sum(other) {
		t.Error("a different pem must give a different checksum/ca-bundle")
	}
}

func TestHelmOperatorCABundle_BadInputRefused(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"configMap and secret", hgSets("caBundle.existingConfigMap=a", "caBundle.existingSecret=b"),
			[]string{"caBundle.existingConfigMap, caBundle.existingSecret are all set", "exactly one source"}},
		{"all three", append([]string{"--set-file", "caBundle.pem=" + opPEMFile(t, opCAPEM)}, hgSets("caBundle.existingConfigMap=a", "caBundle.existingSecret=b")...),
			[]string{"caBundle.pem, caBundle.existingConfigMap, caBundle.existingSecret are all set"}},
		{"pem is a path, not a certificate", hgSets("caBundle.pem=/etc/ssl/ca.crt"),
			[]string{"caBundle.pem holds no PEM certificate"}},
		{"pem carries a private key", []string{"--set-file", "caBundle.pem=" + opPEMFile(t, opCAPEM+"-----BEGIN PRIVATE KEY-----\nMC4CAQ\n-----END PRIVATE KEY-----\n")},
			[]string{"caBundle.pem contains a private key"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := hgRender(t, "keyorix-operator", tc.args...)
			hgRefused(t, out, err, tc.want...)
			if strings.Contains(out, "PRIVATE KEY-----\nMC4") {
				t.Error("a refusal must not echo the key material")
			}
		})
	}
}
