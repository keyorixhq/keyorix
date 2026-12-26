package cmd

import (
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/migrate/internal/accessplan"
	"github.com/keyorixhq/keyorix/migrate/internal/accesstarget"
	"github.com/keyorixhq/keyorix/migrate/internal/healthscan"
)

// A policy Vault lists but answers 403 on may hold a deny. plan-access (and apply-access and
// audit-access, which read the same inputs) must not migrate the role's other policies without
// it: the allow is refused, the unreadable policy is reported, and the warning names it.
func TestBuildFreshAccessPlan_UnreadableAttachedPolicyRefusesTheAllow(t *testing.T) {
	for _, forbidden := range []bool{true, false} {
		vault := &fakeAccessVault{
			forbidden: map[string]bool{},
			extra: map[string]string{
				"LIST /v1/sys/policies/acl":           `{"data":{"keys":["deny-prod","team-a-prod-ro"]}}`,
				"/v1/sys/policies/acl/deny-prod":      `{"data":{"name":"deny-prod","policy":"path \"secret/data/team-a/prod/db\" { capabilities = [\"deny\"] }"}}`,
				"/v1/auth/approle/role/ci":            `{"data":{"token_policies":["team-a-prod-ro","deny-prod"]}}`,
				"/v1/sys/policies/acl/team-a-prod-ro": `{"data":{"name":"team-a-prod-ro","policy":"path \"secret/data/team-a/prod/*\" { capabilities = [\"read\"] }"}}`,
			},
		}
		if forbidden {
			vault.forbidden["/v1/sys/policies/acl/deny-prod"] = true
		}
		vsrv := httptest.NewServer(vault)
		ksrv := httptest.NewServer(&fakeAccessKeyorix{})
		ctx := context.Background()
		vc, err := healthscan.New(ctx, healthscan.Config{Addr: vsrv.URL, Token: "vault-token"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		api, err := newAPIClient(ksrv.URL, "pat")
		if err != nil {
			t.Fatal(err)
		}
		plan, warnings, err := buildFreshAccessPlan(ctx, vc, accesstarget.New(api), "", nil)
		vsrv.Close()
		ksrv.Close()
		if err != nil {
			t.Fatal(err)
		}
		creates, refused := 0, 0
		for _, it := range plan.Items {
			if it.Kind == accessplan.KindRole && it.Outcome == accessplan.Create {
				creates++
			}
			if it.Outcome == accessplan.Unmappable && it.Category == accessplan.CategoryDenyOverlap {
				refused++
			}
		}
		warned := strings.Contains(strings.Join(warnings, "\n"), "policy deny-prod")
		if forbidden {
			if creates != 0 || refused != 2 || !warned {
				t.Fatalf("deny-prod unreadable: creates=%d deny-overlap refusals=%d warned=%v, want 0 / 2 (the allow and the policy) / true; items %+v", creates, refused, warned, plan.Items)
			}
			continue
		}
		// Control: readable, the deny covers part of the allow's subtree, so the allow is refused
		// by the ordinary overlap check and nothing is reported unreadable.
		if creates != 0 || refused != 1 || warned {
			t.Fatalf("deny-prod readable (control): creates=%d refusals=%d warned=%v, want 0 / 1 / false", creates, refused, warned)
		}
	}
}

// An AppRole role LIST Vault refuses must stop plan-access (and apply-access, audit-access, which
// share the read) with an error naming the path and the capability, not yield an empty plan that
// reads as "nothing to migrate" (#6104).
func TestBuildFreshAccessPlan_DeniedAppRoleListIsAnError(t *testing.T) {
	vault := &fakeAccessVault{forbidden: map[string]bool{"LIST /v1/auth/approle/role": true}}
	vsrv := httptest.NewServer(vault)
	defer vsrv.Close()
	ksrv := httptest.NewServer(&fakeAccessKeyorix{})
	defer ksrv.Close()
	ctx := context.Background()
	vc, err := healthscan.New(ctx, healthscan.Config{Addr: vsrv.URL, Token: "vault-token"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	api, err := newAPIClient(ksrv.URL, "pat")
	if err != nil {
		t.Fatal(err)
	}
	plan, _, err := buildFreshAccessPlan(ctx, vc, accesstarget.New(api), "", nil)
	if err == nil {
		t.Fatalf("denied AppRole role LIST built a plan with %d items and no error", len(plan.Items))
	}
	for _, want := range []string{"auth/approle/role/", `"list"`} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q lacks %q", err, want)
		}
	}
}
