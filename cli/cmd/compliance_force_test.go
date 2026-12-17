package cmd

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests pin the --force overwrite contract (#5605): an existing output file is
// replaced only by a plausible payload, and never truncated by an empty or junk 200.
// Each refusal test pre-creates a sentinel file and asserts its bytes are unchanged.
// They do NOT cover non-force behaviour (O_EXCL, tested in securefiles) or a server
// that returns a well-formed but wrong pack.

const forceSentinel = "SENTINEL-EXISTING-EVIDENCE\n"

func writeSentinel(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.WriteFile(p, []byte(forceSentinel), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func assertSentinel(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != forceSentinel {
			t.Fatalf("%s was modified: %q", filepath.Base(p), got)
		}
	}
}

func exportServer(t *testing.T, body string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/compliance/evidence" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	setComplianceCreds(t, srv)
}

func TestComplianceExportForce_RefusesImplausiblePayload(t *testing.T) {
	good := base64.StdEncoding.EncodeToString([]byte(`{"posture":{}}` + "\n"))
	cases := map[string]string{
		"empty object":           `{}`,
		"empty data_b64":         `{"data":{"filename":"e.json","data_b64":"","signature":"s","signed":true}}`,
		"empty data_b64 unsiged": `{"data":{"filename":"e.json","data_b64":"","signed":false}}`,
		"signed empty signature": fmt.Sprintf(`{"data":{"filename":"e.json","data_b64":"%s","signature":"","signed":true}}`, good),
		"signed empty filename":  fmt.Sprintf(`{"data":{"filename":"","data_b64":"%s","signature":"sig","signed":true}}`, good),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			exportServer(t, body)
			dir := t.TempDir()
			out := filepath.Join(dir, "evidence.json")
			writeSentinel(t, out, out+".sig")
			complianceExportOutput, complianceExportForce = out, true
			var err error
			captureStdout(t, func() { err = complianceExportCmd.RunE(complianceExportCmd, nil) })
			if err == nil {
				t.Fatal("export must refuse an implausible payload under --force")
			}
			assertSentinel(t, out, out+".sig")
			if left, _ := filepath.Glob(filepath.Join(dir, ".*tmp*")); len(left) != 0 {
				t.Fatalf("temp files left behind: %v", left)
			}
		})
	}
}

func TestComplianceExportForce_ValidPayloadReplacesPackAndSignature(t *testing.T) {
	pack := `{"posture":{}}` + "\n"
	exportServer(t, fmt.Sprintf(`{"data":{"filename":"e.json","data_b64":"%s","signature":"sig123","signed":true}}`,
		base64.StdEncoding.EncodeToString([]byte(pack))))
	dir := t.TempDir()
	out := filepath.Join(dir, "evidence.json")
	writeSentinel(t, out, out+".sig")
	complianceExportOutput, complianceExportForce = out, true
	captureStdout(t, func() {
		if err := complianceExportCmd.RunE(complianceExportCmd, nil); err != nil {
			t.Fatalf("export: %v", err)
		}
	})
	if got, _ := os.ReadFile(out); string(got) != pack {
		t.Fatalf("pack = %q", got)
	}
	if got, _ := os.ReadFile(out + ".sig"); string(got) != "e.json\nsig123\n" {
		t.Fatalf("sig = %q", got)
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
}

func controlsServer(t *testing.T, ctype, body string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/compliance/controls.csv" {
			http.NotFound(w, r)
			return
		}
		if ctype != "" {
			w.Header().Set("Content-Type", ctype)
		}
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	setComplianceCreds(t, srv)
}

func TestCSVDownloadForce_RefusesEmptyOrNonCSV(t *testing.T) {
	cases := map[string]struct{ ctype, body string }{
		"empty body":        {"text/csv", ""},
		"html page":         {"text/html; charset=utf-8", "<!DOCTYPE html><html><body>Please log in, guest</body></html>"},
		"html no ctype":     {"", "<html><body>captive portal</body></html>"},
		"html with comma":   {"text/html", "<html>a,b</html>"},
		"no header columns": {"text/plain", "Service unavailable\n"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			controlsServer(t, c.ctype, c.body)
			out := filepath.Join(t.TempDir(), "controls.csv")
			writeSentinel(t, out)
			complianceControlsCSV, complianceControlsOutput, complianceControlsForce = true, out, true
			defer func() { complianceControlsCSV, complianceControlsOutput, complianceControlsForce = false, "", false }()
			var err error
			captureStdout(t, func() { err = complianceControlsCmd.RunE(complianceControlsCmd, nil) })
			if err == nil {
				t.Fatal("must refuse a non-CSV body under --force")
			}
			assertSentinel(t, out)
		})
	}
}

func TestCSVDownloadForce_ValidCSVReplacesFile(t *testing.T) {
	csv := "id,name,area\nc1,mfa,identity\n"
	controlsServer(t, "text/csv; charset=utf-8", csv)
	out := filepath.Join(t.TempDir(), "controls.csv")
	writeSentinel(t, out)
	complianceControlsCSV, complianceControlsOutput, complianceControlsForce = true, out, true
	defer func() { complianceControlsCSV, complianceControlsOutput, complianceControlsForce = false, "", false }()
	captureStdout(t, func() {
		if err := complianceControlsCmd.RunE(complianceControlsCmd, nil); err != nil {
			t.Fatalf("controls: %v", err)
		}
	})
	if got, _ := os.ReadFile(out); string(got) != csv {
		t.Fatalf("csv = %q", got)
	}
}

func TestCryptoInventoryForce_RefusesEmptyOrJunkCBOM(t *testing.T) {
	for name, body := range map[string]string{
		"empty":    "",
		"html":     "<html>captive</html>",
		"not json": "Bad Gateway",
		"null":     "null",
		// #5621: valid JSON objects that lack the CycloneDX marker must not replace the file.
		"empty object":         `{}`,
		"no bomFormat":         `{"specVersion":"1.6","components":[]}`,
		"wrong bomFormat":      `{"bomFormat":"SPDX","specVersion":"1.6"}`,
		"bomFormat not string": `{"bomFormat":1,"specVersion":"1.6"}`,
		"no specVersion":       `{"bomFormat":"CycloneDX"}`,
		"empty specVersion":    `{"bomFormat":"CycloneDX","specVersion":""}`,
		"specVersion not str":  `{"bomFormat":"CycloneDX","specVersion":16}`,
		"error envelope":       `{"error":"upstream unavailable"}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/compliance/crypto-inventory" {
					http.NotFound(w, r)
					return
				}
				_, _ = fmt.Fprint(w, body)
			}))
			t.Cleanup(srv.Close)
			setComplianceCreds(t, srv)
			out := filepath.Join(t.TempDir(), "cbom.json")
			writeSentinel(t, out)
			if _, err := runCryptoInventory(t, "cbom", out, true); err == nil {
				t.Fatal("must refuse junk CBOM under --force")
			}
			assertSentinel(t, out)
		})
	}
}

func TestCryptoInventoryForce_ValidCBOMReplacesFile(t *testing.T) {
	cryptoServer(t, nil)
	out := filepath.Join(t.TempDir(), "cbom.json")
	writeSentinel(t, out)
	if _, err := runCryptoInventory(t, "cbom", out, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); !strings.Contains(string(got), "CycloneDX") {
		t.Fatalf("cbom = %q", got)
	}
}
