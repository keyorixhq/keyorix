package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// HELM-ANCHOR-DIR-1 (ADR-127 Amendment 1, A1.3 row 3): audit.anchorPublication gives
// the server a directory for the published audit anchors that survives a pod restart
// and is NOT on the database's volume. The block is off by default, and the render
// refuses the shapes A1.3 calls "nothing durable" or "the database's own snapshot
// takes the anchors along": the database volume reused as the anchor volume, a
// pod-local directory (no claim), a path that shadows another mount, and a dedicated
// ReadWriteOnce claim shared by several replicas.
//
// Stands in for a kind/cluster check (pending the e2e VM): it renders, it does not
// run a pod. Skips when helm is not installed, like the other chart tests.

const anchorChart = "../deploy/helm/keyorix"

func anchorHelm(t *testing.T, template string, sets ...string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed -- skipping chart render check")
	}
	args := []string{"template", "kx", filepath.FromSlash(anchorChart),
		"--set", "auth.masterPassword=x", "--set", "postgresql.auth.password=x"}
	// A fixed Secret name keeps the render deterministic (no generated material).
	args = append(args, "--set", "auth.existingSecret=au", "--set", "secureBaseline.existingSecret=sb",
		"--set", "secureBaseline.existingSecretRevision=1")
	if template != "" {
		args = append(args, "-s", "templates/"+template)
	}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	out, err := exec.Command("helm", args...).CombinedOutput() //nolint:gosec // fixed binary, chart path and flags
	return string(out), err
}

func TestHelmAnchorPublication_RightShapeRenders(t *testing.T) {
	const on = "audit.anchorPublication.enabled=true"

	t.Run("dedicated claim", func(t *testing.T) {
		pvc, err := anchorHelm(t, "server-anchor-pvc.yaml", on)
		if err != nil {
			t.Fatalf("helm template: %v\n%s", err, pvc)
		}
		for _, want := range []string{
			"kind: PersistentVolumeClaim",
			"name: kx-keyorix-server-anchors",
			"helm.sh/resource-policy: keep",
			"storage: 1Gi",
		} {
			if !strings.Contains(pvc, want) {
				t.Errorf("anchor PVC lacks %q:\n%s", want, pvc)
			}
		}
		dep, err := anchorHelm(t, "server-deployment.yaml", on)
		if err != nil {
			t.Fatalf("helm template: %v\n%s", err, dep)
		}
		for _, want := range []string{
			"- name: anchors\n              mountPath: /app/anchors",
			"claimName: kx-keyorix-server-anchors",
		} {
			if !strings.Contains(dep, want) {
				t.Errorf("server Deployment lacks %q:\n%s", want, dep)
			}
		}
		cfg, err := anchorHelm(t, "server-config.yaml", on)
		if err != nil {
			t.Fatalf("helm template: %v\n%s", err, cfg)
		}
		if !strings.Contains(cfg, "audit:\n      anchor_publication:\n        dir: \"/app/anchors\"") {
			t.Errorf("server config does not carry audit.anchor_publication.dir:\n%s", cfg)
		}
	})

	t.Run("existing claim renders no PVC of its own", func(t *testing.T) {
		if out, err := anchorHelm(t, "server-anchor-pvc.yaml", on, "audit.anchorPublication.existingClaim=my-anchors"); err == nil && strings.Contains(out, "kind: PersistentVolumeClaim") {
			t.Errorf("an existing claim must not render a second PVC:\n%s", out)
		}
		dep, err := anchorHelm(t, "server-deployment.yaml", on, "audit.anchorPublication.existingClaim=my-anchors")
		if err != nil {
			t.Fatalf("helm template: %v\n%s", err, dep)
		}
		if !strings.Contains(dep, "claimName: my-anchors") {
			t.Errorf("Deployment does not mount the existing claim:\n%s", dep)
		}
	})

	t.Run("custom mount path reaches mount and config", func(t *testing.T) {
		set := "audit.anchorPublication.mountPath=/var/lib/keyorix-anchors"
		dep, err := anchorHelm(t, "server-deployment.yaml", on, set)
		if err != nil {
			t.Fatalf("helm template: %v\n%s", err, dep)
		}
		cfg, err := anchorHelm(t, "server-config.yaml", on, set)
		if err != nil {
			t.Fatalf("helm template: %v\n%s", err, cfg)
		}
		if !strings.Contains(dep, "mountPath: /var/lib/keyorix-anchors") || !strings.Contains(cfg, `dir: "/var/lib/keyorix-anchors"`) {
			t.Errorf("mount path not applied to both Deployment and config:\n%s\n%s", dep, cfg)
		}
	})

	t.Run("shared ReadWriteMany claim with several replicas", func(t *testing.T) {
		out, err := anchorHelm(t, "server-deployment.yaml", on,
			"audit.anchorPublication.accessMode=ReadWriteMany",
			"server.replicas=2", "server.keysSecret.enabled=true", "server.keysSecret.name=ks",
			"server.keysPersistence.enabled=false", "postgresql.enabled=false",
			"externalDatabase.host=db.example.com")
		if err != nil {
			t.Fatalf("helm template: %v\n%s", err, out)
		}
	})
}

func TestHelmAnchorPublication_WrongShapeIsRefused(t *testing.T) {
	const on = "audit.anchorPublication.enabled=true"
	ha := []string{"server.replicas=2", "server.keysSecret.enabled=true", "server.keysSecret.name=ks",
		"server.keysPersistence.enabled=false", "postgresql.enabled=false", "externalDatabase.host=db.example.com"}

	cases := []struct {
		name string
		sets []string
		want string // a substring the failure must carry, so the message stays actionable
	}{
		{"database volume reused (bundled PostgreSQL claim)", []string{on, "audit.anchorPublication.existingClaim=kx-keyorix-postgresql"}, "database"},
		{"keys volume reused", []string{on, "audit.anchorPublication.existingClaim=kx-keyorix-server-keys"}, "keys"},
		{"no claim and no size (pod-local directory)", []string{on, "audit.anchorPublication.size="}, "pod"},
		{"mount path under the keys directory", []string{on, "audit.anchorPublication.mountPath=/app/keys/anchors"}, "mountPath"},
		{"mount path is the tmp mount", []string{on, "audit.anchorPublication.mountPath=/tmp"}, "mountPath"},
		{"relative mount path", []string{on, "audit.anchorPublication.mountPath=anchors"}, "mountPath"},
		{"several replicas on one ReadWriteOnce claim", append([]string{on}, ha...), "ReadWriteMany"},
		{"unknown access mode", []string{on, "audit.anchorPublication.accessMode=ReadWriteSometimes"}, "accessMode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := anchorHelm(t, "server-deployment.yaml", tc.sets...)
			if err == nil {
				t.Fatalf("render must fail:\n%s", out)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("failure should mention %q:\n%s", tc.want, out)
			}
			if !strings.Contains(out, "audit.anchorPublication") {
				t.Errorf("failure should name audit.anchorPublication:\n%s", out)
			}
		})
	}
}

// HELM-ANCHOR-DIR-1 tails (REVIEW-5257-DEEP-1 LOW-1/LOW-2): mountPath must be a clean
// absolute path. A "//", a trailing "/", a "/./" or a bare "/." used to render, so the
// Deployment mounted one spelling and the config named another.
func TestHelmAnchorPublication_MountPathMustBeClean(t *testing.T) {
	const on = "audit.anchorPublication.enabled=true"

	for _, bad := range []string{".", "..", "anchors", "./anchors", "/", "/.", "/..", "/app/anchors/", "/app//anchors", "/app/./anchors", "/app/../anchors", "//app/anchors"} {
		t.Run("refused "+bad, func(t *testing.T) {
			out, err := anchorHelm(t, "server-deployment.yaml", on, "audit.anchorPublication.mountPath="+bad)
			if err == nil {
				t.Fatalf("mountPath %q must fail the render:\n%s", bad, out)
			}
			for _, want := range []string{"audit.anchorPublication.mountPath", `"` + bad + `"`, "absolute path"} {
				if !strings.Contains(out, want) {
					t.Errorf("failure for %q should contain %q:\n%s", bad, want, out)
				}
			}
		})
	}

	for _, good := range []string{"/var/lib/keyorix/anchors", "/data/a.b"} {
		t.Run("accepted "+good, func(t *testing.T) {
			set := "audit.anchorPublication.mountPath=" + good
			dep, err := anchorHelm(t, "server-deployment.yaml", on, set)
			if err != nil {
				t.Fatalf("helm template: %v\n%s", err, dep)
			}
			cfg, err := anchorHelm(t, "server-config.yaml", on, set)
			if err != nil {
				t.Fatalf("helm template: %v\n%s", err, cfg)
			}
			if !strings.Contains(dep, "mountPath: "+good+"\n") || !strings.Contains(cfg, `dir: "`+good+`"`) {
				t.Errorf("mount path %q not applied to both Deployment and config:\n%s\n%s", good, dep, cfg)
			}
		})
	}
}

// With the block off (the default) nothing about it renders, and turning it on leaves
// every database-side object exactly as it was: the bundled PostgreSQL PVC, Service
// and Deployment (so no database volume is recreated) and the keys PVC.
func TestHelmAnchorPublication_DefaultsAndUpgradeSafety(t *testing.T) {
	for _, tmpl := range []string{"server-deployment.yaml", "server-config.yaml"} {
		out, err := anchorHelm(t, tmpl)
		if err != nil {
			t.Fatalf("helm template %s: %v\n%s", tmpl, err, out)
		}
		if strings.Contains(out, "anchor") {
			t.Errorf("defaults must not mention anchors in %s:\n%s", tmpl, out)
		}
	}
	if out, err := anchorHelm(t, "server-anchor-pvc.yaml"); err == nil && strings.Contains(out, "PersistentVolumeClaim") {
		t.Errorf("defaults must not render an anchor PVC:\n%s", out)
	}

	for _, tmpl := range []string{"postgresql.yaml", "server-pvc.yaml", "server-service.yaml"} {
		off, err := anchorHelm(t, tmpl)
		if err != nil {
			t.Fatalf("helm template %s: %v\n%s", tmpl, err, off)
		}
		on, err := anchorHelm(t, tmpl, "audit.anchorPublication.enabled=true")
		if err != nil {
			t.Fatalf("helm template %s (on): %v\n%s", tmpl, err, on)
		}
		if on != off {
			t.Errorf("enabling anchor publication changed %s (the database volume must stay as it is):\n--- off\n%s\n--- on\n%s", tmpl, off, on)
		}
		if tmpl == "postgresql.yaml" && !strings.Contains(off, "claimName: kx-keyorix-postgresql") {
			t.Errorf("postgresql.yaml render lost the database claim; the comparison above proves nothing:\n%s", off)
		}
	}
}

// A release installed before audit.anchorPublication existed, upgraded with
// --reuse-values, has no such key; the chart must still render (valuesDefaults).
func TestHelmAnchorPublication_ReuseValuesWithoutTheBlock(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed -- skipping chart render check")
	}
	chart := chartWithValues(t, filepath.Join("testdata", "helm-values-0.95.3.yaml"))
	if _, err := os.Stat(filepath.Join(chart, "values.yaml")); err != nil {
		t.Fatal(err)
	}
	docs := helmTemplateDocs(t, chart)
	if len(docs) == 0 {
		t.Fatal("no documents rendered")
	}
}
