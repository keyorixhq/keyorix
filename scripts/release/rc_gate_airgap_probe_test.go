package release_test

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// rc-gate-selftest.sh drives the airgap.server leg with a stub server that
// models no boot refusals, so a refusal added to the real server (the
// encryption-at-rest one of #6210) breaks the probe's throwaway configs and
// only a real release candidate shows it. This test boots the real air-gap
// build through the probe: airgap_probe must exit 0 and report "ok starts".
// The netns/egress part needs Linux and is not exercised (RC_GATE_AIRGAP_NETNS=none).
func TestRCGateAirgapProbe_RealBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the real air-gap server; skipped in -short")
	}
	for _, tool := range []string{"bash", "curl", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}

	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("rc-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "keyorix-server-airgap")

	build := exec.Command("go", "build", "-tags", "noaws,noazure,nogcp", "-o", bin, "./server")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the air-gap server: %v\n%s", err, out)
	}

	// a free loopback port: the probe refuses to start when the port already answers
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(tmp, "probe")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// rc-gate.sh runs main only when executed, so sourcing it defines airgap_probe
	cmd := exec.Command("bash", "-c", `source "$1" && airgap_probe "$2" "$3"`, "bash", script, bin, dir)
	cmd.Env = append(os.Environ(),
		"RC_GATE_AIRGAP_NETNS=none",
		"RC_GATE_AIRGAP_DWELL=1",
		"RC_GATE_AIRGAP_PORT="+strconv.Itoa(port),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("airgap_probe against the real air-gap server: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "ok\tstarts\t") {
		t.Fatalf("airgap_probe printed no \"ok\\tstarts\" line:\n%s", out)
	}
	t.Logf("%s", out)
}
