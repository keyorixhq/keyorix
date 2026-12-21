package core

import (
	"fmt"
	"math"
	"math/big"
	"testing"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/arithcheck"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// Arithmetic oracle for in-memory pagination (ARITH-1).
//
// pageSecrets turns (page, pageSize) into a slice window over a list:
// start = (page-1)*pageSize, end = start+pageSize, totalPages = ceil(n/pageSize).
// The oracle recomputes the window and the page count with math/big and
// requires the returned slice, Total, Page, PageSize and TotalPages to match,
// and that the call does not panic.
//
// Domain: what the callers can pass. The HTTP list clamps page to
// [1, maxListPage] and page_size to [1, 100]; the gRPC list takes page from an
// int32 and clamps page_size to [1, 100]; internal callers pass 1 and
// unionPageSize (at most maxUnionPageSize). pageSecrets itself has no upper
// bound, so a caller that later passes an unclamped value is outside this
// harness: the arithmetic is only judged where a caller can reach it.
//
// It does not verify the ordering of the list, which rows the caller may see,
// or the storage-level LIMIT/OFFSET (see internal/storage/store clampPage).

const (
	pageDomainMaxPage     = math.MaxInt32
	pageDomainMaxPageSize = maxUnionPageSize
)

func pageSecretsViolation(page, pageSize int, n int, paged func([]*models.SecretWithSharingInfo, int, int) *models.SecretListResponse) (err error) {
	all := make([]*models.SecretWithSharingInfo, n)
	for i := range all {
		all[i] = &models.SecretWithSharingInfo{}
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("page %d pageSize %d over %d rows panicked: %v", page, pageSize, n, r)
		}
	}()
	out := paged(all, page, pageSize)

	start := new(big.Int).Mul(big.NewInt(int64(page-1)), big.NewInt(int64(pageSize)))
	end := new(big.Int).Add(start, big.NewInt(int64(pageSize)))
	nBig := big.NewInt(int64(n))
	lo, hi := int(min64(start, nBig)), int(min64(end, nBig))
	if len(out.Secrets) != hi-lo {
		return fmt.Errorf("page %d pageSize %d over %d rows: got %d rows, want %d", page, pageSize, n, len(out.Secrets), hi-lo)
	}
	for i, s := range out.Secrets {
		if s != all[lo+i] {
			return fmt.Errorf("page %d pageSize %d over %d rows: row %d is not all[%d]", page, pageSize, n, i, lo+i)
		}
	}
	wantPages := new(big.Int).Add(nBig, big.NewInt(int64(pageSize-1)))
	wantPages.Div(wantPages, big.NewInt(int64(pageSize)))
	if wantPages.Sign() == 0 {
		wantPages.SetInt64(1)
	}
	if arithcheck.Big(out.TotalPages).Cmp(wantPages) != 0 {
		return fmt.Errorf("page %d pageSize %d over %d rows: TotalPages %d, want %s", page, pageSize, n, out.TotalPages, wantPages)
	}
	if out.Total != int64(n) || out.Page != page || out.PageSize != pageSize {
		return fmt.Errorf("page %d pageSize %d over %d rows: echoed Total %d Page %d PageSize %d", page, pageSize, n, out.Total, out.Page, out.PageSize)
	}
	return nil
}

func min64(a, b *big.Int) int64 {
	if a.Cmp(b) < 0 {
		return a.Int64()
	}
	return b.Int64()
}

func pageSeeds() []int {
	return arithcheck.Values[int]()
}

// FuzzPageSecretsArithmetic compares pageSecrets with the math/big window.
func FuzzPageSecretsArithmetic(f *testing.F) {
	for _, p := range pageSeeds() {
		for _, ps := range []int{1, 20, 100, 1 << 16, maxUnionPageSize} {
			f.Add(p, ps, uint8(0))
			f.Add(p, ps, uint8(7))
		}
		f.Add(3, p, uint8(5))
	}
	f.Fuzz(func(t *testing.T, page, pageSize int, n uint8) {
		if page < 1 || page > pageDomainMaxPage || pageSize < 1 || pageSize > pageDomainMaxPageSize {
			t.Skip("outside the range the callers pass to pageSecrets")
		}
		if err := pageSecretsViolation(page, pageSize, int(n%16), pageSecrets); err != nil {
			t.Fatal(err)
		}
	})
}

// plantedPageSecrets narrows the window to 32 bits, the defect the oracle is
// meant to find (an int32 offset in a hand-rolled pager).
func plantedPageSecrets(all []*models.SecretWithSharingInfo, page, pageSize int) *models.SecretListResponse {
	total := len(all)
	start := int(int32((page - 1) * pageSize)) // #nosec G115 -- planted defect
	if start < 0 || start > total {
		start = total
	}
	end := min(start+pageSize, total)
	pages := max((total+pageSize-1)/pageSize, 1)
	return &models.SecretListResponse{Secrets: all[start:end], Total: int64(total), Page: page, PageSize: pageSize, TotalPages: pages}
}

// TestPageSecretsOracleKillsPlantedNarrowing: ordinary pages (the ones the
// existing tests and clients use) pass the planted pager, a boundary page does not.
func TestPageSecretsOracleKillsPlantedNarrowing(t *testing.T) {
	for _, c := range [][2]int{{1, 20}, {2, 20}, {5, 100}, {10000, 100}} {
		if err := pageSecretsViolation(c[0], c[1], 7, plantedPageSecrets); err != nil {
			t.Errorf("ordinary page %v: planted pager reported: %v", c, err)
		}
	}
	var kills int
	for _, p := range pageSeeds() {
		if p >= 1 && p <= pageDomainMaxPage && pageSecretsViolation(p, 1<<16, 7, plantedPageSecrets) != nil {
			kills++
		}
	}
	if kills == 0 {
		t.Fatal("no boundary page exposed the planted 32-bit offset")
	}
}

// TestPageSecretsOracleQuietOnProduction runs the boundary grid by name.
func TestPageSecretsOracleQuietOnProduction(t *testing.T) {
	for _, p := range pageSeeds() {
		for _, ps := range []int{1, 100, maxUnionPageSize} {
			if p < 1 || p > pageDomainMaxPage {
				continue
			}
			for _, n := range []int{0, 1, 7} {
				if err := pageSecretsViolation(p, ps, n, pageSecrets); err != nil {
					t.Error(err)
				}
			}
		}
	}
}
