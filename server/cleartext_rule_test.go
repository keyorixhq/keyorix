// cleartext_rule_test.go -- ADR-126 2.7/2.8 (PR-6): a listener without TLS on a
// non-loopback address refuses to start outside source proxy; an upgraded
// deployment is warned instead until it starts clean once or this build is
// release v0.100.0 or later; a non-loopback bind with loopback-only names is
// refused in every mode.
package main

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

// cleartextConfig is an adr112GraceConfig (local SQLite in a temp dir, no
// database yet) whose HTTP listener serves cleartext on host.
func cleartextConfig(t *testing.T, host string) *config.Config {
	t.Helper()
	cfg := adr112GraceConfig(t)
	cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: host, Port: "8080"}
	setCleartextBuildVersion(t, "v0.98.0")
	t.Cleanup(func() { cleartextRuleSoftened.Store(false) })
	return cfg
}

func setCleartextBuildVersion(t *testing.T, v string) {
	t.Helper()
	prev := cleartextBuildVersion
	cleartextBuildVersion = func() string { return v }
	t.Cleanup(func() { cleartextBuildVersion = prev })
}

func TestEnforceCleartextRule(t *testing.T) {
	t.Run("fresh install refuses cleartext on all interfaces", func(t *testing.T) {
		cfg := cleartextConfig(t, "0.0.0.0")
		err := enforceCleartextRule(cfg)
		if err == nil || !strings.Contains(err.Error(), "HTTP listener on 0.0.0.0") || !strings.Contains(err.Error(), "server.certificates.source: proxy") {
			t.Fatalf("want the cleartext refusal, got %v", err)
		}
		if cleartextRuleSoftened.Load() {
			t.Fatal("a refusal must not be recorded as softened")
		}
	})
	t.Run("fresh install refuses cleartext on a LAN IP and on ::", func(t *testing.T) {
		for _, host := range []string{"10.20.0.5", "::"} {
			cfg := cleartextConfig(t, host)
			if err := enforceCleartextRule(cfg); err == nil {
				t.Fatalf("host %s: cleartext on the network must be refused", host)
			}
		}
	})
	t.Run("gRPC cleartext on the network is refused too", func(t *testing.T) {
		cfg := cleartextConfig(t, "127.0.0.1")
		cfg.Server.GRPC = config.ServerInstanceConfig{Enabled: true, Host: "0.0.0.0", Port: "9090"}
		err := enforceCleartextRule(cfg)
		if err == nil || !strings.Contains(err.Error(), "gRPC listener on 0.0.0.0") {
			t.Fatalf("want the gRPC cleartext refusal, got %v", err)
		}
	})
	t.Run("loopback cleartext starts", func(t *testing.T) {
		for _, host := range []string{"", "127.0.0.1", "::1", "localhost"} {
			cfg := cleartextConfig(t, host)
			if err := enforceCleartextRule(cfg); err != nil {
				t.Fatalf("host %q: loopback cleartext must start: %v", host, err)
			}
		}
	})
	t.Run("TLS on the network starts", func(t *testing.T) {
		cfg := cleartextConfig(t, "0.0.0.0")
		cfg.Server.HTTP.TLS.Enabled = true
		if err := enforceCleartextRule(cfg); err != nil {
			t.Fatalf("TLS on 0.0.0.0 must start: %v", err)
		}
	})
	t.Run("proxy mode allows cleartext on the network", func(t *testing.T) {
		cfg := cleartextConfig(t, "0.0.0.0")
		cfg.Server.Certificates.Source = config.CertSourceProxy
		cfg.Server.HTTP.TrustedProxies = []string{"10.0.0.5"}
		if err := enforceCleartextRule(cfg); err != nil {
			t.Fatalf("proxy mode must start: %v", err)
		}
	})
	t.Run("upgraded deployment in the grace period warns and starts", func(t *testing.T) {
		cfg := cleartextConfig(t, "0.0.0.0")
		migrateADR112DB(t, cfg, 1)
		logs := captureSCIMLog(t)
		if err := enforceCleartextRule(cfg); err != nil {
			t.Fatalf("release N, upgraded deployment: must only warn, got %v", err)
		}
		out := logs.String()
		for _, want := range []string{"WARNING", "HTTP listener on 0.0.0.0", "grace period", "v0.100.0"} {
			if !strings.Contains(out, want) {
				t.Fatalf("grace start must log %q: %q", want, out)
			}
		}
		if !cleartextRuleSoftened.Load() {
			t.Fatal("a softened start must be recorded so it does not end the grace period")
		}
		recordADR112Markers(cfg)
		cleartextRuleSoftened.Store(false)
		if err := enforceCleartextRule(cfg); err != nil {
			t.Fatalf("a softened start must not end the grace period: %v", err)
		}
	})
	t.Run("grace ends after one start without cleartext on the network", func(t *testing.T) {
		cfg := cleartextConfig(t, "127.0.0.1")
		migrateADR112DB(t, cfg, 1)
		if err := enforceCleartextRule(cfg); err != nil {
			t.Fatalf("loopback: %v", err)
		}
		recordADR112Markers(cfg)
		cfg.Server.HTTP.Host = "0.0.0.0"
		if err := enforceCleartextRule(cfg); err == nil {
			t.Fatal("after a clean start the deployment is enforced: cleartext on the network must be refused")
		}
	})
	t.Run("release N+2 refuses an upgraded deployment", func(t *testing.T) {
		for _, v := range []string{"v0.100.0", "v0.100.0-rc.1", "v1.0.0"} {
			cfg := cleartextConfig(t, "0.0.0.0")
			migrateADR112DB(t, cfg, 1)
			setCleartextBuildVersion(t, v)
			if err := enforceCleartextRule(cfg); err == nil {
				t.Fatalf("%s: the grace period ends at release v0.100.0, the start must be refused", v)
			}
		}
	})
	t.Run("a build without a release version is enforced", func(t *testing.T) {
		cfg := cleartextConfig(t, "0.0.0.0")
		migrateADR112DB(t, cfg, 1)
		setCleartextBuildVersion(t, "dev")
		if err := enforceCleartextRule(cfg); err == nil {
			t.Fatal("dev build: the grace period must not apply (fail closed)")
		}
	})
	t.Run("loopback-only names on a network bind are refused, also in the grace period", func(t *testing.T) {
		cfg := cleartextConfig(t, "0.0.0.0")
		cfg.Server.HTTP.TLS.Enabled = true
		cfg.Server.Certificates.Source = config.CertSourcePrivateCA
		cfg.Server.Certificates.Names = []string{"localhost"}
		migrateADR112DB(t, cfg, 1)
		err := enforceCleartextRule(cfg)
		if err == nil || !strings.Contains(err.Error(), "server.certificates.names") {
			t.Fatalf("want the loopback-names refusal, got %v", err)
		}
	})
}
