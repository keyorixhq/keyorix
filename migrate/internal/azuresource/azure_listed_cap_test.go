package azuresource

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

// bigListFake returns a fakeAz that serves `pages` pages of `pageSize` entries named other-N and
// answers every GetSecret with a value. The entries are not named like the NamePrefix used below.
func bigListFake(pageSize, pages int) *fakeAz {
	page := make([]*azsecrets.SecretProperties, pageSize)
	for i := range page {
		page[i] = &azsecrets.SecretProperties{ID: idProp(fmt.Sprintf("other-%d", i))}
	}
	f := &fakeAz{secrets: map[string]azsecrets.GetSecretResponse{}}
	for i := range pageSize {
		v := "v"
		f.secrets[fmt.Sprintf("other-%d", i)] = azsecrets.GetSecretResponse{Secret: azsecrets.Secret{Value: &v}}
	}
	for range pages {
		f.pages = append(f.pages, page)
	}
	return f
}

// TestList_ListedItemCeiling serves 6 pages of 100,000 entries (600,000, above the 500,000
// ceiling, far below the page cap) that all fall outside NamePrefix. List must stop with a fixed
// error naming the source and the limit. The ceiling is written as a literal so the test compiles
// at the pre-fix commit and fails there.
func TestList_ListedItemCeiling(t *testing.T) {
	const ceiling = 500_000
	f := bigListFake(100_000, 6)
	_, _, err := New(Config{VaultURL: "https://fake.vault.azure.net/", NamePrefix: "team-"}).withAPI(f).List(t.Context())
	if err == nil {
		t.Fatal("List returned success on 600000 listed items")
	}
	want := fmt.Sprintf("azure-key-vault: list secrets: more than %d secrets listed", ceiling)
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want it to contain %q", err, want)
	}
	if strings.Contains(err.Error(), "other-") {
		t.Fatalf("a server-supplied name was echoed into the error: %v", err)
	}
}

// TestList_ListedItemCeilingReadsMatchingUpToLimit checks the ceiling counts every listed item:
// with all entries matching the prefix, exactly the ceiling's worth of values is read first.
func TestList_ListedItemCeilingReadsMatchingUpToLimit(t *testing.T) {
	f := bigListFake(100_000, 6)
	_, _, err := New(Config{VaultURL: "https://fake.vault.azure.net/", NamePrefix: "other-"}).withAPI(f).List(t.Context())
	if err == nil || !strings.Contains(err.Error(), "secrets listed") {
		t.Fatalf("want the listed-secrets ceiling error, got %v", err)
	}
	if len(f.getCalls) != 500_000 {
		t.Fatalf("List read %d values before refusing, want exactly 500000", len(f.getCalls))
	}
}
