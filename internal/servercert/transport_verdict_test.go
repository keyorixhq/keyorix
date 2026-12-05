package servercert

import (
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/config"
)

func verdictConfig(host string) *config.Config {
	cfg := &config.Config{}
	cfg.Server.HTTP = config.ServerInstanceConfig{Enabled: true, Host: host, Port: "8080"}
	return cfg
}

func TestJudgeCleartextRule(t *testing.T) {
	grace := func(ok bool) func() (bool, string) {
		return func() (bool, string) { return ok, "this is an upgraded deployment" }
	}
	called := false
	spy := func() (bool, string) { called = true; return true, "spy" }

	t.Run("nothing to judge never consults the grace period", func(t *testing.T) {
		called = false
		for _, host := range []string{"127.0.0.1", "localhost", "::1"} {
			v := JudgeCleartextRule(verdictConfig(host), "v0.98.0", spy)
			if v.Refusal != nil || v.RuleErr != nil || v.NamesErr != nil || v.Softened || v.Warning != "" || v.Info != "" {
				t.Fatalf("%s: want an empty verdict, got %+v", host, v)
			}
		}
		if called {
			t.Fatal("the grace lookup (a database read) must not run when the rule is not violated")
		}
	})
	t.Run("refused with the rule's own text", func(t *testing.T) {
		cfg := verdictConfig("0.0.0.0")
		v := JudgeCleartextRule(cfg, "v0.98.0", grace(false))
		want := CleartextRuleError(CleartextOnNetwork(cfg))
		if v.Refusal == nil || v.Refusal.Error() != want.Error() || v.Softened {
			t.Fatalf("want the rule's refusal, got %+v", v)
		}
	})
	t.Run("grace softens on a grace release", func(t *testing.T) {
		v := JudgeCleartextRule(verdictConfig("0.0.0.0"), "v0.98.0", grace(true))
		if v.Refusal != nil || !v.Softened || !strings.Contains(v.Warning, "HTTP listener on 0.0.0.0") || !strings.Contains(v.Warning, CleartextGraceEndsRelease) {
			t.Fatalf("want a softened verdict, got %+v", v)
		}
		if v.RuleErr == nil {
			t.Fatal("the rule's own error stays visible next to the softening")
		}
	})
	t.Run("grace is not consulted from the end release or on a dev build", func(t *testing.T) {
		for _, ver := range []string{CleartextGraceEndsRelease, "v1.0.0", "dev", ""} {
			called = false
			v := JudgeCleartextRule(verdictConfig("0.0.0.0"), ver, spy)
			if v.Refusal == nil || v.Softened || v.Info == "" || called {
				t.Fatalf("%q: want a refusal with an Info line and no grace lookup, got %+v (lookup=%v)", ver, v, called)
			}
		}
	})
	t.Run("a nil grace reports the rule's verdict", func(t *testing.T) {
		v := JudgeCleartextRule(verdictConfig("0.0.0.0"), "v0.98.0", nil)
		if v.Refusal == nil || v.RuleErr == nil || v.Softened {
			t.Fatalf("got %+v", v)
		}
	})
	t.Run("loopback-only names are refused in every mode and never softened", func(t *testing.T) {
		cfg := verdictConfig("0.0.0.0")
		cfg.Server.HTTP.TLS.Enabled = true
		cfg.Server.Certificates.Names = []string{"localhost"}
		v := JudgeCleartextRule(cfg, "v0.98.0", grace(true))
		if v.NamesErr == nil || v.Refusal == nil || v.Refusal.Error() != v.NamesErr.Error() || v.Softened {
			t.Fatalf("got %+v", v)
		}
	})
}
