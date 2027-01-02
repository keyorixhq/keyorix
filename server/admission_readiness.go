package main

// admission_readiness.go — ADR-142 section 8: with server.admission on, run the
// limiter's readiness loop so /readyz can report this replica overloaded. On
// PostgreSQL the loop writes this replica's presence row and asks the cluster
// cap before switching; on SQLite (single node by design) there is no cap and
// /readyz never reports overloaded. With server.admission off nothing runs.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"os"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
)

// startAdmissionReadiness starts the readiness loop for the server's limiter
// (the instance the /api/v1 middleware and /readyz share); it stops with ctx.
func startAdmissionReadiness(ctx context.Context, cfg *config.Config, coreService *core.KeyorixCore) {
	l := admission.For(&cfg.Server.Admission)
	if l == nil {
		return
	}
	var db *gorm.DB
	if h, ok := coreService.Storage().(interface{ DB() *gorm.DB }); ok {
		db = h.DB()
	}
	c := readinessCap(db, replicaID())
	if c == nil {
		log.Printf("Admission readiness: /readyz never reports this server overloaded: it needs PostgreSQL and at least one other live replica (ADR-142 section 8)")
		return
	}
	log.Printf("Admission readiness: /readyz reports this replica overloaded after sustained refusals, while fewer than half of the live replicas are (ADR-142 section 8)")
	go l.Readiness().Run(ctx, c, log.Printf)
}

// readinessCap is the cluster cap for db, or nil when db is not PostgreSQL. It
// never returns a typed nil inside the interface.
func readinessCap(db *gorm.DB, id string) admission.ClusterCap {
	if p := appstorage.NewReplicaPresence(db, id); p != nil {
		return p
	}
	return nil
}

// replicaID is the host name plus a random suffix, so two processes on one
// host (or a restarted one) never share a presence row.
func replicaID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "replica"
	}
	if len(host) > 100 {
		host = host[:100]
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return host + "-" + hex.EncodeToString(b)
}
