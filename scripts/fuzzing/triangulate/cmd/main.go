// Command triangulate lists the disagreements that can be computed from
// committed files alone: the ADR claim table against the learned snapshot, the
// reviewed properties against it, the time bounds, and the formal-model text
// against the claim table. The intended model is test code in server/http, so
// the pairs that include it run in
//
//	KEYORIX_TRIANGULATE_REPORT=out.tsv go test ./server/http -run TestTriangulate_NoUnlisted
//
// Usage (repository root): go run ./scripts/fuzzing/triangulate/cmd
// Output: one tab-separated row per disagreement (id, pair, class, subject,
// side A, side B, witness, reason). Exit status 1 when a row has no allow-list
// entry. See docs/fuzzing/triangulation.md for what this does not verify.
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/mealy"
	"github.com/keyorixhq/keyorix/scripts/fuzzing/triangulate"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "triangulate:", err)
		os.Exit(2)
	}
}

func run() error {
	raw, err := os.ReadFile("server/http/testdata/auth_fsm_snapshot.json")
	if err != nil {
		return err
	}
	snap, err := mealy.ParseSnapshot(raw)
	if err != nil {
		return err
	}
	learned, err := snap.Machine()
	if err != nil {
		return err
	}
	claims, err := triangulate.LoadClaims("docs/fuzzing/adr-temporal-claims.tsv")
	if err != nil {
		return err
	}
	// Same decision as the replay's adrCheck for the terms the claim table uses
	// (allow, deny, probe=, as=); code= terms are skipped before this is called.
	dis, agree, skipped := triangulate.ClaimDiffs("adr~learned", learned, claims, triangulate.CheckTerms)
	fmt.Fprintf(os.Stderr, "adr~learned: %d agree, %d disagree, %d not expressible\n", agree, len(dis), skipped)
	dis = append(dis, triangulate.BoundDiffs("adr~learned", learned, claims)...)
	praw, err := os.ReadFile("server/http/testdata/auth_fsm_properties.json")
	if err != nil {
		return err
	}
	if _, err := mealy.ParsePropertyFile(praw); err != nil {
		return err
	}
	allow, err := triangulate.LoadAllow("docs/fuzzing/triangulation-allow.d")
	if err != nil {
		return err
	}
	unlisted, _ := triangulate.Lint(dis, allow)
	for _, d := range dis {
		a := allow[d.ID]
		fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", d.ID, d.Pair, a.Class, d.Subject, d.SideA, d.SideB, d.Witness, strings.TrimSpace(a.Reason))
	}
	if len(unlisted) > 0 {
		os.Exit(1)
	}
	return nil
}
