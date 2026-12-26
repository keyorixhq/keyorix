package deploy

import (
	"testing"
)

// HELM-GUARD-TESTS-1, keyorix chart: the `fail` / `required` guards that had no test
// naming their message (the inventory is in the PR body), plus the ones whose existing
// test only checked a non-zero exit or only reached the values.schema.json check that
// fires before the template does. A guard that the schema shadows is rendered with
// --skip-schema-validation, so the template's own `fail` is what the test exercises
// (helm install/upgrade of a chart whose schema is skipped, or a schema loosened by a
// refactor, would otherwise leave that `fail` unproven).
//
// Every refusal is paired with the allowed shape next to it, so a guard cannot pass by
// refusing too much.

// The `required` for externalDatabase.host (templates/_helpers.tpl, keyorix.database.host).
func TestHelmGuard_ExternalDatabaseHostRequired(t *testing.T) {
	out, err := hgMain(t, hgSets("postgresql.enabled=false")...)
	hgRefused(t, out, err, "externalDatabase.host is required when postgresql.enabled is false")

	out, err = hgMain(t, hgSets("postgresql.enabled=false", "externalDatabase.host=db.example", "externalDatabase.password=x")...)
	hgRendered(t, out, err)
}

// server-config.yaml: server.accessLog.onSinkStall is block or drop.
func TestHelmGuard_AccessLogOnSinkStall(t *testing.T) {
	for _, bad := range []string{"bogus", "Block", "ignore"} {
		t.Run("refused "+bad, func(t *testing.T) {
			out, err := hgMain(t, hgSets("server.accessLog.onSinkStall="+bad)...)
			hgRefused(t, out, err, "server.accessLog.onSinkStall:", "must be block or drop")
		})
	}
	for _, ok := range []string{"block", "drop"} {
		t.Run("accepted "+ok, func(t *testing.T) {
			out, err := hgMain(t, hgSets("server.accessLog.onSinkStall="+ok)...)
			hgRendered(t, out, err)
		})
	}
}

// _helpers.tpl keyorix.web.hsts: the four guards of the web HSTS / trusted-proxy block.
func TestHelmGuard_WebHSTS(t *testing.T) {
	refused := []struct {
		name string
		sets []string
		want string
	}{
		{"mode not auto/on/off", []string{"web.hsts.mode=bogus"}, "web.hsts.mode must be auto, on or off"},
		{"negative maxAge", []string{"web.hsts.maxAge=-5"}, "web.hsts.maxAge must be a number of seconds"},
		{"trusted proxy that is not an IP or CIDR", []string{"web.trustedProxies={not-an-ip}"}, `web.trustedProxies: "not-an-ip" is not an IP or CIDR`},
		{"trusted proxy that injects nginx syntax", []string{"web.trustedProxies={10.0.0.1;deny all}"}, "is not an IP or CIDR"},
		{"mode on without trusted proxies", []string{"web.hsts.mode=on"}, "web.hsts.mode=on needs web.trustedProxies"},
	}
	for _, tc := range refused {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			out, err := hgMain(t, hgSets(tc.sets...)...)
			hgRefused(t, out, err, tc.want)
		})
	}

	allowed := []struct {
		name string
		sets []string
	}{
		{"defaults", nil},
		{"mode auto", []string{"web.hsts.mode=auto"}},
		{"mode off", []string{"web.hsts.mode=off"}},
		{"mode on with a trusted proxy", []string{"web.hsts.mode=on", "web.trustedProxies={10.0.0.0/8}"}},
		{"IPv6 trusted proxy", []string{"web.trustedProxies={fd00::/8}"}},
		{"maxAge one year", []string{"web.hsts.maxAge=31536000"}},
	}
	for _, tc := range allowed {
		t.Run("accepted: "+tc.name, func(t *testing.T) {
			out, err := hgMain(t, hgSets(tc.sets...)...)
			hgRendered(t, out, err)
		})
	}
}

// _helpers.tpl keyorix.server.keysSecretMode: the Secret name must be a DNS-1123
// subdomain. values.schema.json refuses a bad name first, so the template's own guard
// is exercised with the schema skipped.
func TestHelmGuard_KeysSecretNameMustBeValid(t *testing.T) {
	keys := []string{"server.keysSecret.enabled=true", "server.keysPersistence.enabled=false"}
	for _, bad := range []string{"Keys_1", "-lead", "trail-", "has space"} {
		t.Run("refused "+bad, func(t *testing.T) {
			sets := append([]string{"server.keysSecret.name=" + bad}, keys...)
			args := append(hgSets(sets...), "--skip-schema-validation")
			out, err := hgMain(t, args...)
			hgRefused(t, out, err, "server.keysSecret.name:", "is not a valid Secret name")
		})
	}
	for _, ok := range []string{"keys", "kx.keys-1"} {
		t.Run("accepted "+ok, func(t *testing.T) {
			args := append(hgSets(append([]string{"server.keysSecret.name=" + ok}, keys...)...), "--skip-schema-validation")
			out, err := hgMain(t, args...)
			hgRendered(t, out, err)
		})
	}
}

// server-config.yaml: auditDurability is strict or standard (or empty). The schema
// refuses first (helm_audit_durability_test.go); this proves the template's own guard.
func TestHelmGuard_AuditDurabilityTemplateGuard(t *testing.T) {
	out, err := hgMain(t, append(hgSets("auditDurability=relaxed"), "--skip-schema-validation")...)
	hgRefused(t, out, err, `auditDurability: "relaxed" must be strict or standard`)

	for _, ok := range []string{"strict", "standard", ""} {
		t.Run("accepted "+ok, func(t *testing.T) {
			out, err := hgMain(t, append(hgSets("auditDurability="+ok), "--skip-schema-validation")...)
			hgRendered(t, out, err)
		})
	}
}

// server-config.yaml: server.trustedProxies entries are IPs or CIDRs (the existing
// test asserts only that the field is named).
func TestHelmGuard_ServerTrustedProxiesMessage(t *testing.T) {
	out, err := hgMain(t, hgSets("server.trustedProxies={nope}")...)
	hgRefused(t, out, err, `server.trustedProxies: "nope" is not an IP or CIDR`)

	out, err = hgMain(t, hgSets("server.trustedProxies={10.42.0.0/16,192.0.2.7}")...)
	hgRendered(t, out, err)
}

// secret.yaml: auth.adminPassword length and personal-info guards (the complexity
// classes are in helm_admin_password_test.go).
func TestHelmGuard_AdminPasswordLengthAndPersonalInfo(t *testing.T) {
	render := func(t *testing.T, sets ...string) (string, error) {
		t.Helper()
		var args []string
		for _, s := range sets {
			args = append(args, "--set-string", s)
		}
		return hgMain(t, append(args, "-s", "templates/secret.yaml")...)
	}
	// Distinct identities, so each case can only trip the guard it names.
	id := []string{"auth.adminUsername=ops", "auth.adminEmail=jdoe@example.com"}

	refused := []struct {
		name string
		sets []string
		want []string
	}{
		{"shorter than 16", []string{"auth.adminPassword=Ab1-short"}, []string{"auth.adminPassword must be at least 16 characters"}},
		{"contains the username", []string{"auth.adminUsername=ops", "auth.adminEmail=jdoe@example.com", "auth.adminPassword=Zq9-Strong-OPS-pass"}, []string{"auth.adminPassword must not contain auth.adminUsername", `"ops"`}},
		{"contains the email local part", append([]string{"auth.adminPassword=Zq9-Strong-Jdoe-pw!"}, id...), []string{"must not contain the local part of auth.adminEmail", `"jdoe"`}},
		{"contains the display name", append([]string{"auth.adminPassword=Zq9-Administrator-1x"}, id...), []string{`must not contain the display name "Administrator"`}},
		{"default username inside the password", []string{"auth.adminPassword=Zq9-Strong-ADMIN-pw"}, []string{"must not contain auth.adminUsername", `"admin"`}},
	}
	for _, tc := range refused {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			out, err := render(t, tc.sets...)
			hgRefused(t, out, err, tc.want...)
		})
	}

	t.Run("accepted: 16 characters, none of the identities", func(t *testing.T) {
		out, err := render(t, append([]string{"auth.adminPassword=Zq9-Strong-pass!!"}, id...)...)
		hgRendered(t, out, err)
	})
	t.Run("accepted: identities shorter than 3 are not compared", func(t *testing.T) {
		out, err := render(t, "auth.adminUsername=ab", "auth.adminEmail=ab@example.com", "auth.adminPassword=Zq9-Strong-ab-pw!!")
		hgRendered(t, out, err)
	})
}

// _helpers.tpl keyorix.postgresql.settings: the existing test asserts a non-zero exit
// only; these name each of the four refusals (name syntax, baseline override, replica
// role, non-durable value) and keep the allowed profile rendering.
func TestHelmGuard_PostgresSettingsMessages(t *testing.T) {
	render := func(t *testing.T, skipSchema bool, set string) (string, error) {
		t.Helper()
		args := []string{"--set-string", set, "-s", "templates/postgresql.yaml"}
		if skipSchema {
			args = append(args, "--skip-schema-validation")
		}
		return hgMain(t, args...)
	}
	refused := []struct {
		name       string
		set        string
		skipSchema bool
		want       []string
	}{
		{"not a setting name", `postgresql.settings.bad\;key=1`, false, []string{`postgresql.settings: "bad;key" is not a PostgreSQL setting name`}},
		{"overrides the secure baseline", "postgresql.settings.ssl=off", false, []string{"postgresql.settings.ssl is not settable here", "secure baseline"}},
		{"runs a command", "postgresql.settings.archive_command=sh", false, []string{"postgresql.settings.archive_command is not settable here"}},
		// values.schema.json refuses this one first; skip it to reach the template guard.
		{"replica role, template guard", "postgresql.settings.session_replication_role=replica", true, []string{"postgresql.settings.session_replication_role is not settable here", "#3361"}},
		{"non-durable synchronous_commit", "postgresql.settings.synchronous_commit=off", false, []string{`postgresql.settings.synchronous_commit="off" is refused: only`, "keep a committed audit entry"}},
		{"non-durable fsync", "postgresql.settings.fsync=off", false, []string{`postgresql.settings.fsync="off" is refused: only`}},
	}
	for _, tc := range refused {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			out, err := render(t, tc.skipSchema, tc.set)
			hgRefused(t, out, err, tc.want...)
		})
	}
	for _, ok := range []string{"postgresql.settings.shared_buffers=256MB", "postgresql.settings.synchronous_commit=on", "postgresql.settings.fsync=on"} {
		t.Run("accepted: "+ok, func(t *testing.T) {
			out, err := render(t, false, ok)
			hgRendered(t, out, err)
		})
	}
}
