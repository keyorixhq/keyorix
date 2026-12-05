package servercert

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/config"
)

// CleartextVerdict is the one judgment of ADR-126 2.7's listener rules that
// server start-up (server/cleartext_rule.go), `admin validate --posture`
// (server/admin collectTLSPosture) and `admin diagnose` (server/admin
// diagnoseTransport) all take, so the three cannot drift.
// TestCleartextVerdict_EveryCallSiteUsesJudge fails when one stops calling
// JudgeCleartextRule.
type CleartextVerdict struct {
	// NamesErr is LoopbackNamesOnNetwork's refusal (no grace period, every mode).
	NamesErr error
	// RuleErr is the cleartext refusal before any upgrade grace is applied.
	RuleErr error
	// Refusal is what start-up does: NamesErr, else RuleErr unless the upgrade
	// grace period softened it. nil means this does not stop the boot.
	Refusal error
	// Softened is true when the upgrade grace turned RuleErr into Warning.
	Softened bool
	// Warning is the start-up warning text of a softened refusal (without the
	// "WARNING: " prefix); Info says why no grace applies when RuleErr stands
	// because of the release or the build. Both are "" otherwise.
	Warning, Info string
}

// JudgeCleartextRule applies LoopbackNamesOnNetwork and the cleartext rule to
// cfg. buildVersion is the release this binary is (internal/version.Version);
// grace is called only when the rule is violated and the release still allows a
// grace period, and reports whether the deployment is an upgrade inside it
// (internal/upgradegrace) with the reason. A nil grace never softens: posture
// uses that to report the rule's own verdict.
func JudgeCleartextRule(cfg *config.Config, buildVersion string, grace func() (bool, string)) CleartextVerdict {
	v := CleartextVerdict{NamesErr: LoopbackNamesOnNetwork(cfg)}
	v.RuleErr = CleartextRuleError(CleartextOnNetwork(cfg))
	switch {
	case v.NamesErr != nil:
		v.Refusal = v.NamesErr
		return v
	case v.RuleErr == nil:
		return v
	}
	v.Refusal = v.RuleErr
	if grace == nil {
		return v
	}
	open, releaseWhy := CleartextGraceOpen(buildVersion)
	if !open {
		v.Info = fmt.Sprintf("the ADR-126 cleartext rule has no upgrade grace period here: %s.", releaseWhy)
		return v
	}
	if ok, why := grace(); ok {
		v.Softened = true
		v.Refusal = nil
		v.Warning = fmt.Sprintf("%v. ADR-126 upgrade grace period: %s, so this only warns for now (%s). The first start without cleartext on the network ends the grace period for good; from then on, and for every deployment from release %s, this refuses to start.",
			v.RuleErr, why, releaseWhy, CleartextGraceEndsRelease)
	}
	return v
}
