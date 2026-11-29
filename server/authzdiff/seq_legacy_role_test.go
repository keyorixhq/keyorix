package authzdiff

import "testing"

// TestSeq_LegacyRoleAtProjectIsNotACandidate pins the sequence driver against the shape fuzz
// alert FuzzAuthzSeq 2026-11-29 05:15 found: a grant of the legacy role "editor" at a project.
// Every layer answers it with the same 400 (legacy roles are install-wide only,
// LEGACY-ROLES-GLOBAL-1) while the model reads it as an allowed grant, so the verdict was
// O-S:other-client. The single-step ops already skip it through legacyRoleAtProject.
func TestSeq_LegacyRoleAtProjectIsNotACandidate(t *testing.T) {
	steps := []seqStep{
		{Kind: skGrant, Actor: pkGlobalAdmin, Subject: pkNone, T: tB, Role: 2, Bit: 44},
		{Kind: skGrant, Actor: pkNone, Subject: pkNone, T: tB, Role: 3, Bit: 57},
	}
	if n, _ := grantRole(nil, steps[1].Role); n != "editor" {
		t.Fatalf("role index 3 is %q, not the legacy role the pin is about: update the steps", n)
	}
	if v := seqVerdict(t, steps, nil, nil); v.kind != seqClean {
		t.Fatalf("a legacy role granted at a project came back as verdict=%d key=%s", v.kind, v.key)
	}
}
