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

// stackWideCompose matches a Compose subcommand that acts on every service of the
// project. caddy and caddy-init carry `profiles: ["tls"]` in docker-compose.yml, so
// these only reach Caddy with `--profile tls` (or COMPOSE_PROFILES). Commands that
// name one service (stop/start/run/exec/logs backend) are unaffected.
var stackWideCompose = regexp.MustCompile(`docker compose\s+((?:-\S+\s+(?:[^-\s]\S*\s+)?)*)(up|ps|pull)\b`)

func pilotInstallProfileFindings(rel, doc string) []string {
	var out []string
	for i, line := range strings.Split(doc, "\n") {
		for seg := range strings.SplitSeq(line, "&&") {
			m := stackWideCompose.FindStringSubmatch(seg)
			if m == nil || strings.Contains(m[1], "--profile") {
				continue
			}
			out = append(out, rel+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(seg))
		}
	}
	return out
}

func TestPilotInstallStackWideComposeUsesTLSProfile(t *testing.T) {
	doc := readDoc(t, pilotInstallDoc)
	for _, f := range pilotInstallProfileFindings(pilotInstallDoc, doc) {
		t.Errorf("%s\n\tcaddy is in the tls profile: add `--profile tls` (docker-compose.yml)", f)
	}
	compose := readDoc(t, "docker-compose.yml")
	if strings.Count(compose, `profiles: ["tls"]`) < 2 {
		t.Errorf("docker-compose.yml no longer puts caddy and caddy-init in the tls profile: re-derive the profile rule in %s", pilotInstallDoc)
	}
}

func TestPilotInstallProfileScanner_Calibration(t *testing.T) {
	bad := "docker compose ps\n`docker compose pull && docker compose up -d`\ndocker compose -f x.yml up -d\n"
	if got := pilotInstallProfileFindings("x.md", bad); len(got) != 4 {
		t.Errorf("want 4 findings (ps, pull, up, up -f), got %v", got)
	}
	good := "docker compose --profile tls up -d\ndocker compose stop backend\n" +
		"docker compose run --rm backend ./keyorix-server admin validate --posture\n" +
		"`docker compose --profile tls pull && docker compose --profile tls up -d`\n"
	if got := pilotInstallProfileFindings("x.md", good); len(got) != 0 {
		t.Errorf("profiled or single-service commands were flagged: %v", got)
	}
}
