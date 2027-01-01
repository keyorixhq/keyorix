package main

import (
	"context"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/core"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/keyorixhq/keyorix/internal/version"
)

// startReplicaHeartbeat registers this process before anything is served: one
// row, carrying this binary's version and schema epoch, and a second replica's
// row is not confused with it (#6330).
func TestStartReplicaHeartbeat_RegistersThisReplica(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open in-memory db: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&models.ServerReplica{}); err != nil {
		t.Fatal(err)
	}
	c := core.NewKeyorixCore(store.NewLocalStorage(db))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	startReplicaHeartbeat(ctx, c)

	var rows []models.ServerReplica
	if err := db.Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("want one registry row after start, got %d", len(rows))
	}
	got := rows[0]
	if got.BuildVersion != version.Version || got.SchemaEpoch != appstorage.CurrentSchemaEpoch() {
		t.Fatalf("row says build %q epoch %d, this binary is %q epoch %d",
			got.BuildVersion, got.SchemaEpoch, version.Version, appstorage.CurrentSchemaEpoch())
	}
	if len(got.ReplicaID) != 32 || time.Since(got.LastHeartbeat) > time.Minute {
		t.Fatalf("unexpected row: id %q, last heartbeat %s", got.ReplicaID, got.LastHeartbeat)
	}
	a, err := newReplicaID()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newReplicaID()
	if a == b {
		t.Fatal("two replica ids collided")
	}
}
