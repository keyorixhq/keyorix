// Package upgradegrace reads what the database says about whether a deployment
// is a fresh install, an upgraded one still inside an ADR-112/ADR-126 grace
// period, or already enforced. It is the one reader the start-up path
// (server/adr112_grace.go, cleartext_rule.go, scim_token_strength.go) and
// `admin diagnose` share, so the two cannot disagree about a grace period.
//
// The decision is a ratchet recorded in system_metadata: no database, or a
// database with no users, is a fresh install (enforced); a present marker means
// the deployment has been enforced once (enforced); users and no marker is an
// upgrade inside the grace period. Any error while deciding fails closed (no
// grace).
package upgradegrace

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/sqlitepath"
	appstorage "github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
	"gorm.io/gorm"
)

// State is what the database says about this deployment.
type State struct {
	Fresh                             bool
	FileMarker, MFAMarker, SCIMMarker string // the marker's value, "" when absent
	CleartextMarker                   string // ADR-126 cleartext rule (servercert.JudgeCleartextRule)
	Why                               string // fresh / undecidable reason, or "" for an upgrade
	FailClosed                        bool
}

// Grace reports whether a key whose marker is marker gets the grace period.
func (st State) Grace(marker string) (bool, string) {
	switch {
	case st.FailClosed || st.Fresh:
		return false, st.Why
	case marker != "":
		return false, "this deployment has been enforced since " + marker
	default:
		return true, "this is an upgraded deployment (its database already has users)"
	}
}

// Inspect reads the database facts. It never creates the database: a local
// SQLite file that does not exist yet is a fresh install, and is left for the
// normal boot path to create with its own permissions.
func Inspect(cfg *config.Config) State {
	switch cfg.Storage.Type {
	case "postgres", "postgresql":
	default: // "local", "sqlite", ""
		// The file the server opens, not the raw string: a DSN suffix or a
		// "file:" URI stats as NotExist and made a live database look fresh.
		dbPath := cfg.Storage.Database.Path
		if dbPath == "" {
			dbPath = "./secrets.db"
		}
		file, isRealFile := sqlitepath.DatabaseFile(dbPath)
		if !isRealFile {
			return State{Fresh: true, Why: "this is a fresh install (no database yet)"}
		}
		if _, err := os.Stat(file); errors.Is(err, os.ErrNotExist) {
			return State{Fresh: true, Why: "this is a fresh install (no database yet)"}
		} else if err != nil {
			return State{FailClosed: true, Why: "could not inspect the database file (" + err.Error() + "), failing closed"}
		}
	}
	db, err := appstorage.OpenGormDB(cfg)
	if err != nil {
		return State{FailClosed: true, Why: "could not open the database to tell a fresh install from an upgrade (" + err.Error() + "), failing closed"}
	}
	defer closeGormDB(db)
	return FromDB(db)
}

// FromDB is Inspect's database half.
func FromDB(db *gorm.DB) State {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db = db.WithContext(ctx)
	switch hasUsers, err := tableprobe.Exists(db, &models.User{}); {
	case err != nil:
		return State{FailClosed: true, Why: "could not tell whether the database has a schema (" + err.Error() + "), failing closed"}
	case !hasUsers:
		return State{Fresh: true, Why: "this is a fresh install (no schema yet)"}
	}
	var users int64
	if err := db.Unscoped().Model(&models.User{}).Count(&users).Error; err != nil {
		return State{FailClosed: true, Why: "could not count users (" + err.Error() + "), failing closed"}
	}
	if users == 0 {
		return State{Fresh: true, Why: "this is a fresh install (no users yet)"}
	}
	st := State{}
	switch hasMetadata, err := tableprobe.Exists(db, &models.SystemMetadata{}); {
	case err != nil:
		// Not "no markers": that would grant the grace period to a deployment
		// already enforced.
		return State{FailClosed: true, Why: "could not read the ADR-112 enforcement markers (" + err.Error() + "), failing closed"}
	case !hasMetadata:
		return st
	}
	for key, dst := range map[string]*string{config.ADR112FilePermEnforcedMarker: &st.FileMarker, config.ADR112RequireMFAEnforcedMarker: &st.MFAMarker, config.ADR112SCIMTokenEnforcedMarker: &st.SCIMMarker, config.ADR126CleartextEnforcedMarker: &st.CleartextMarker} {
		var row models.SystemMetadata
		err := db.Where("key = ?", key).Take(&row).Error
		switch {
		case err == nil:
			*dst = row.Value
		case !errors.Is(err, gorm.ErrRecordNotFound):
			return State{FailClosed: true, Why: "could not read the ADR-112 enforcement markers (" + err.Error() + "), failing closed"}
		}
	}
	return st
}

func closeGormDB(db *gorm.DB) {
	if sqlDB, err := db.DB(); err == nil {
		_ = sqlDB.Close()
	}
}

// ImplicitDefaults reports which ADR-112 keys are on through their secure
// default rather than written in the config. Boot reads the database (Inspect)
// to decide their grace periods when either is, before its startup validation;
// `admin diagnose` follows the same condition so it validates what boot does.
func ImplicitDefaults(cfg *config.Config) (filePerm, requireMFA bool) {
	sec := cfg.Security
	return sec.EnableFilePermissionCheck && sec.EnableFilePermissionCheckImplicitDefault,
		sec.RequireMFA && sec.RequireMFAImplicitDefault
}

// FilePermissionGrace reports whether this boot is an upgraded deployment
// inside the enable_file_permission_check grace period, with a reason either
// way. Only a key left at its implicit ADR-112 default gets it; a key the
// config set explicitly never does.
func FilePermissionGrace(cfg *config.Config) (bool, string) {
	sec := cfg.Security
	if !sec.EnableFilePermissionCheck || !sec.EnableFilePermissionCheckImplicitDefault {
		return false, "the key is set explicitly"
	}
	st := Inspect(cfg)
	return st.Grace(st.FileMarker)
}
