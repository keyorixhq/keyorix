package docsdrift

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// pilotInstallDoc is the page a pilot customer follows literally
// (PILOT-INSTALL-TRUTH-DEC-1, R1.10). The checks below pin the steps that were
// wrong when READINESS-AUDIT-3 walked the page against main.
const pilotInstallDoc = "docs/operations/pilot-install.md"

// composeCpFromTmp matches `docker compose cp <service>:/tmp/...`. In the shipped
// docker-compose.yml /tmp of the backend is a tmpfs, which `docker cp` cannot
// read ("Could not find the file /tmp/... in container"); the archive has to be
// streamed out with `exec -T <service> cat`.
var composeCpFromTmp = regexp.MustCompile(`compose\s+cp\s+\S+:/tmp\b`)

func pilotInstallComposeCpFindings(rel, doc string) []string {
	var out []string
	for i, line := range strings.Split(doc, "\n") {
		if composeCpFromTmp.MatchString(line) {
			out = append(out, rel+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
		}
	}
	return out
}

func TestPilotInstallBackupDoesNotCopyFromTmpfs(t *testing.T) {
	doc := readDoc(t, pilotInstallDoc)
	for _, f := range pilotInstallComposeCpFindings(pilotInstallDoc, doc) {
		t.Errorf("%s\n\t`compose cp` cannot read the backend's /tmp tmpfs: stream with `docker compose exec -T backend cat ... > file` (docs/SELF_HOSTING.md section 5)", f)
	}
	if !strings.Contains(doc, "exec -T backend cat /tmp/") {
		t.Errorf("%s no longer shows the streamed backup form `exec -T backend cat /tmp/...`", pilotInstallDoc)
	}
}

func TestPilotInstallComposeCpScanner_Calibration(t *testing.T) {
	bad := "docker compose cp backend:/tmp/keyorix-backup-$(date +%F).tar.gz ./\n"
	if got := pilotInstallComposeCpFindings("x.md", bad); len(got) != 1 {
		t.Errorf("the old pilot-install line was not flagged: %v", got)
	}
	good := "(umask 077 && docker compose exec -T backend cat /tmp/b.tar.gz > ./b.tar.gz)\n" +
		"docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt\n"
	if got := pilotInstallComposeCpFindings("x.md", good); len(got) != 0 {
		t.Errorf("a streamed backup or a cp from a volume was flagged: %v", got)
	}
}
