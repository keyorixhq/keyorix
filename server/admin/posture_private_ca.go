package admin

import (
	"context"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
)

// collectPrivateCAExpiryPosture is the posture half of the private CA expiry
// notice (ADR-126 2.3): from privateca.ExpiryNoticeWithin (180 days) before the
// CA's end it is a deviation, and so is a CA that already ended (the server
// refuses to start on it). Outside that window the end date is informational.
// A database it cannot read is a deviation too: the check was not made.
func collectPrivateCAExpiryPosture(cfg *config.Config, report *postureReport) {
	collectPrivateCAExpiryPostureAt(context.Background(), cfg, report, time.Now())
}

func collectPrivateCAExpiryPostureAt(ctx context.Context, cfg *config.Config, report *postureReport, now time.Time) {
	if cfg.Server.Certificates.Source != config.CertSourcePrivateCA {
		return
	}
	notEvaluated := func(err error) {
		report.deviate("tls-certificate", fmt.Sprintf("the private CA's expiry was NOT evaluated: %v", err))
	}
	db, err := storage.OpenGormDB(cfg)
	if err != nil {
		notEvaluated(err)
		return
	}
	defer closeGormDB(db)
	exists, err := tableprobe.Exists(db, &models.TLSCA{})
	if err != nil {
		notEvaluated(err)
		return
	}
	if !exists {
		report.info("TLS certificate: no private CA exists yet; the first server start creates it")
		return
	}
	end, notice, ok, err := privateca.ExpiryNoticeOf(ctx, &privateca.GormStore{DB: db, Cfg: cfg}, now)
	switch {
	case err != nil:
		notEvaluated(err)
	case !ok:
		report.info("TLS certificate: no private CA exists yet; the first server start creates it")
	case notice != "":
		report.deviate("tls-certificate", notice)
	default:
		report.info(fmt.Sprintf("TLS certificate: the private CA expires on %s; the expiry notice starts %d days before", end.Format(time.RFC3339), int(privateca.ExpiryNoticeWithin.Hours()/24)))
	}
}
