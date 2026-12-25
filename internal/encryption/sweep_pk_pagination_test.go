package encryption

import (
	"slices"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/testutil/fuzzworld"
	"gorm.io/gorm"
)

// pkPaginationIDs are the secret_versions primary keys the test inserts, in this
// (deliberately unsorted) insertion order. On PostgreSQL a heap scan without ORDER BY
// returns rows in physical order, which starts out as this insertion order, so a
// sweep that lost its ORDER BY id would visit them out of key order.
var pkPaginationIDs = []uint{105, 102, 107, 101, 106, 103, 104}

// TestSweep_PaginatesByPrimaryKey is the evidence for KEY-6 ("sweep ordered by
// primary key"): with a batch size smaller than the table, the DEK rotation sweep of
// secret_versions visits every row exactly once, in ascending primary-key order, and
// each batch starts after the last key of the previous batch. The same is checked for
// the keyset reader the pre-commit verify pass uses (readSweptSecretVersions, id >
// after). Runs on SQLite always and on PostgreSQL when KEYORIX_TEST_PG_DSN is set.
//
// What it does not show: on SQLite an INTEGER PRIMARY KEY table is stored in key
// order, so a sweep without ORDER BY id still happens to visit rows in key order
// there; only the PostgreSQL run catches a lost ORDER BY. A reversed or wrong order
// fails on both.
func TestSweep_PaginatesByPrimaryKey(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		checkSweepPaginatesByPrimaryKey(t, newTestDB(t))
	})
	t.Run("Postgres", func(t *testing.T) {
		db := fuzzworld.OpenPostgres(t, "sweeppk")
		if db == nil {
			t.Skip("KEYORIX_TEST_PG_DSN not set: the PostgreSQL half of the primary-key order check was NOT run")
		}
		fuzzworld.Bootstrap(t, db)
		t.Cleanup(func() {
			if s, err := db.DB(); err == nil {
				_ = s.Close()
			}
		})
		checkSweepPaginatesByPrimaryKey(t, db)
	})
}

func checkSweepPaginatesByPrimaryKey(t *testing.T, db *gorm.DB) {
	svc, _ := newTestService(t, "test-passphrase")
	t.Cleanup(svc.Shutdown)

	orig := sweepBatchSize
	sweepBatchSize = 2
	t.Cleanup(func() { sweepBatchSize = orig })

	const projectID = uint(1)
	nodeID := seedSecretNode(t, db, projectID)
	for i, id := range pkPaginationIDs {
		versionNumber := i + 1
		enc, meta, err := svc.EncryptSecretWithAAD([]byte("v"), SecretAAD(nodeID, projectID, versionNumber))
		if err != nil {
			t.Fatalf("EncryptSecretWithAAD: %v", err)
		}
		row := &models.SecretVersion{
			ID: id, SecretNodeID: nodeID, VersionNumber: versionNumber,
			EncryptedValue: enc, EncryptionMetadata: models.JSON(meta),
		}
		if err := db.Create(row).Error; err != nil {
			t.Fatalf("insert secret_version %d: %v", id, err)
		}
	}
	want := slices.Clone(pkPaginationIDs)
	slices.Sort(want)

	// The verify pass's keyset reader: each call returns the rows with id > after,
	// in id order, and the next call resumes after the last key returned. Checked
	// before the sweep below: the sweep rewrites every row in id order, which on
	// PostgreSQL leaves the heap in id order and would hide a reader without ORDER BY.
	read := readSweptSecretVersions(map[uint]uint{nodeID: projectID})
	var readerBatches [][]uint
	var after uint
	for range len(want) + 2 {
		rows, last, err := read(db, after, sweepBatchSize)
		if err != nil {
			t.Fatalf("readSweptSecretVersions(after=%d): %v", after, err)
		}
		if last == 0 {
			break
		}
		ids := make([]uint, 0, len(rows))
		for _, r := range rows {
			ids = append(ids, r.id)
		}
		if len(ids) == 0 || ids[len(ids)-1] != last {
			t.Fatalf("readSweptSecretVersions(after=%d) returned last=%d for ids %v", after, last, ids)
		}
		readerBatches = append(readerBatches, ids)
		after = last
	}
	checkKeyOrderedBatches(t, "readSweptSecretVersions", readerBatches, want)

	// Record the batches the sweep reads: each Find into []models.SecretVersion.
	var batches [][]uint
	if err := db.Callback().Query().After("gorm:query").Register("test:record_sweep_batches", func(tx *gorm.DB) {
		rows, ok := tx.Statement.Dest.(*[]models.SecretVersion)
		if !ok || tx.Error != nil {
			return
		}
		ids := make([]uint, 0, len(*rows))
		for _, r := range *rows {
			ids = append(ids, r.ID)
		}
		batches = append(batches, ids)
	}); err != nil {
		t.Fatalf("register query callback: %v", err)
	}

	es := svc.encryptionService
	var swept int
	if err := db.Transaction(func(tx *gorm.DB) error {
		var err error
		swept, _, err = sweepSecretVersions(tx, es, es, svc.keyManager.GetKeyVersion(), false)
		return err
	}); err != nil {
		t.Fatalf("sweepSecretVersions: %v", err)
	}
	if err := db.Callback().Query().Remove("test:record_sweep_batches"); err != nil {
		t.Fatalf("remove query callback: %v", err)
	}
	if swept != len(want) {
		t.Errorf("sweep re-encrypted %d rows, want %d", swept, len(want))
	}
	checkKeyOrderedBatches(t, "sweepSecretVersions", batches, want)
}

// checkKeyOrderedBatches fails unless batches, concatenated, are exactly want (every
// key once, ascending), no batch is larger than sweepBatchSize, and every batch starts
// after the last key of the batch before it.
func checkKeyOrderedBatches(t *testing.T, who string, batches [][]uint, want []uint) {
	t.Helper()
	var all []uint
	var prevLast uint
	for i, b := range batches {
		if len(b) == 0 {
			continue
		}
		if len(b) > sweepBatchSize {
			t.Errorf("%s: batch %d has %d rows, more than the batch size %d", who, i, len(b), sweepBatchSize)
		}
		if b[0] <= prevLast {
			t.Errorf("%s: batch %d %v does not start after the previous batch's last key %d", who, i, b, prevLast)
		}
		prevLast = b[len(b)-1]
		all = append(all, b...)
	}
	if !slices.Equal(all, want) {
		t.Errorf("%s visited %v (batches %v), want every key once in primary-key order %v", who, all, batches, want)
	}
}
