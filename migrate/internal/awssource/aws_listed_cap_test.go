package awssource

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
)

// bigListSM serves a few pages that each hold many entries and counts every value read. The
// entries are not named like the NamePrefix, so a ceiling that counted only after the prefix
// filter would never trip.
type bigListSM struct {
	pageSize, pages int
	page            []types.SecretListEntry
	gets            int
}

func (f *bigListSM) ListSecrets(_ context.Context, in *secretsmanager.ListSecretsInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
	idx := 0
	if in.NextToken != nil {
		if _, err := fmt.Sscanf(*in.NextToken, "tok-%d", &idx); err != nil {
			return nil, err
		}
	}
	if f.page == nil {
		f.page = make([]types.SecretListEntry, f.pageSize)
		for i := range f.page {
			f.page[i] = types.SecretListEntry{Name: aws.String(fmt.Sprintf("other/s%d", i))}
		}
	}
	out := &secretsmanager.ListSecretsOutput{SecretList: f.page}
	if idx+1 < f.pages {
		out.NextToken = aws.String(fmt.Sprintf("tok-%d", idx+1))
	}
	return out, nil
}

func (f *bigListSM) GetSecretValue(context.Context, *secretsmanager.GetSecretValueInput, ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	f.gets++
	return &secretsmanager.GetSecretValueOutput{SecretString: aws.String("v")}, nil
}

// TestList_ListedItemCeiling serves 6 pages of 100,000 entries (600,000, above the 500,000
// ceiling, far below the page cap) that all fall outside NamePrefix. List must stop with a fixed
// error naming the source and the limit, and must not have read more than the ceiling's worth.
// The ceiling is written as a literal so the test compiles at the pre-fix commit and fails there.
func TestList_ListedItemCeiling(t *testing.T) {
	const ceiling = 500_000
	f := &bigListSM{pageSize: 100_000, pages: 6}
	c := New(Config{Region: "us-east-1", NamePrefix: "team/"})
	c.newClient = func(context.Context) (smAPI, error) { return f, nil }
	_, _, err := c.List(t.Context())
	if err == nil {
		t.Fatalf("List returned success on %d listed items (read %d values)", 600_000, f.gets)
	}
	want := fmt.Sprintf("aws-secrets-manager: list secrets: more than %d secrets listed", ceiling)
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want it to contain %q", err, want)
	}
	if strings.Contains(err.Error(), "other/") || strings.Contains(err.Error(), "tok-") {
		t.Fatalf("a server-supplied name or token was echoed into the error: %v", err)
	}
	if f.gets > ceiling {
		t.Fatalf("List read %d values, want at most %d", f.gets, ceiling)
	}
}

// TestList_ListedItemCeilingReadsMatchingUpToLimit checks the ceiling counts every listed item,
// not only the ones read: with all entries matching the prefix, exactly the ceiling's worth of
// values is read before the error.
func TestList_ListedItemCeilingReadsMatchingUpToLimit(t *testing.T) {
	f := &bigListSM{pageSize: 100_000, pages: 6}
	c := New(Config{Region: "us-east-1", NamePrefix: "other/"})
	c.newClient = func(context.Context) (smAPI, error) { return f, nil }
	if _, _, err := c.List(t.Context()); err == nil || !strings.Contains(err.Error(), "secrets listed") {
		t.Fatalf("want the listed-secrets ceiling error, got %v", err)
	}
	if f.gets != 500_000 {
		t.Fatalf("List read %d values before refusing, want exactly 500000", f.gets)
	}
}
