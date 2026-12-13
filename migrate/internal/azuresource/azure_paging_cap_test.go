package azuresource

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

// linkCanary stands for a server-supplied next-page link; it must never reach the error.
const linkCanary = "https://kx-link-canary-3f9a.invalid/secrets?api-version=7.5&token=kx"

// loopingAz serves a next-page chain that never ends; link(n) is the link on page n.
type loopingAz struct {
	fakeAz
	link  func(n int) string
	pages int
}

func (f *loopingAz) NewListSecretPropertiesPager(_ *azsecrets.ListSecretPropertiesOptions) *runtime.Pager[azsecrets.ListSecretPropertiesResponse] {
	return runtime.NewPager(runtime.PagingHandler[azsecrets.ListSecretPropertiesResponse]{
		More: func(cur azsecrets.ListSecretPropertiesResponse) bool {
			return f.pages == 0 || (cur.NextLink != nil && *cur.NextLink != "")
		},
		Fetcher: func(ctx context.Context, _ *azsecrets.ListSecretPropertiesResponse) (azsecrets.ListSecretPropertiesResponse, error) {
			if err := ctx.Err(); err != nil {
				return azsecrets.ListSecretPropertiesResponse{}, err
			}
			f.pages++
			next := f.link(f.pages)
			return azsecrets.ListSecretPropertiesResponse{
				SecretPropertiesListResult: azsecrets.SecretPropertiesListResult{NextLink: &next},
			}, nil
		},
	})
}

// TestList_HostilePaginationIsBounded feeds List a next-link chain that never ends, once with a
// fresh link on every page and once with the same link on every page. List must stop with an
// error naming the source (and the limit for the page cap) without echoing the link. The
// context is cancelled after maxListPages*3 fetches so the pre-fix loop fails instead of
// spinning forever.
func TestList_HostilePaginationIsBounded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		link      func(n int) string
		wantInErr string
		maxPages  int
	}{
		{"endless-fresh-links", func(n int) string { return fmt.Sprintf("%s&n=%d", linkCanary, n) }, fmt.Sprintf("more than %d pages", maxListPages), maxListPages},
		{"repeated-link", func(int) string { return linkCanary }, "repeated a next-page link", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f := &loopingAz{link: func(n int) string {
				if n > maxListPages*3 {
					cancel() // pre-fix safety stop
				}
				return tc.link(n)
			}}
			_, _, err := New(Config{VaultURL: "https://fake.vault.azure.net/"}).withAPI(f).List(ctx)
			if err == nil {
				t.Fatal("List returned success on a pagination chain that never ends")
			}
			if !strings.Contains(err.Error(), tc.wantInErr) || !strings.Contains(err.Error(), "azure-key-vault") {
				t.Fatalf("error does not name the source and the limit (want %q): %v", tc.wantInErr, err)
			}
			if strings.Contains(err.Error(), "kx-link-canary") {
				t.Fatalf("a server-supplied next-page link was echoed into the error: %v", err)
			}
			if f.pages > tc.maxPages {
				t.Fatalf("List fetched %d pages, want at most %d", f.pages, tc.maxPages)
			}
		})
	}
}

// withAPI swaps the client's API seam (test helper).
func (c *Client) withAPI(api azAPI) *Client {
	c.newClient = func(context.Context) (azAPI, error) { return api, nil }
	return c
}
