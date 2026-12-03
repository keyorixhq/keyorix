package admin

import (
	"errors"
	"fmt"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/servercert"
	"github.com/keyorixhq/keyorix/internal/version"
)

// collectServerCertificatePosture reports the server's own TLS certificate
// (ADR-126 2.12), judged by servercert.Inspect the way the server judges it at
// start. Under source byo a pair the server would refuse, or one with fewer
// than 30 days left (ADR-126 2.5), is a deviation; the legacy configuration
// (block absent) is informational in this release (ADR-126 2.8), so its
// certificate problems are warnings that do not count.
func collectServerCertificatePosture(cfg *config.Config, report *postureReport) {
	applyCertificateReport(servercert.Inspect(cfg, version.BuildDate, time.Now()), report)
}

func applyCertificateReport(r servercert.Report, report *postureReport) {
	for _, f := range r.Findings {
		switch f.Kind {
		case servercert.KindRefused, servercert.KindExpiring:
			report.deviate("tls-certificate", f.Text)
		case servercert.KindAdvisory:
			report.warn("TLS certificate: " + f.Text)
		default:
			report.info("TLS certificate: " + f.Text)
		}
	}
}

// diagnoseTLS is `admin diagnose`'s tls section (ADR-126 2.11): the same
// findings as posture, as [INFO]/[SKIP]/[WARN]/[FAIL] lines (facts such as the
// fingerprint are [INFO], never [ OK ]: they are printed for a refused
// certificate too). It returns an error when the server would refuse to start
// on the certificate.
func diagnoseTLS(cfg *config.Config) error {
	return printCertificateReport(servercert.Inspect(cfg, version.BuildDate, time.Now()))
}

func printCertificateReport(r servercert.Report) error {
	var refused []error
	for _, f := range r.Findings {
		tag := "[INFO]"
		switch f.Kind {
		case servercert.KindNotChecked:
			tag = "[SKIP]"
		case servercert.KindAdvisory, servercert.KindExpiring:
			tag = "[WARN]"
		case servercert.KindRefused:
			tag = "[FAIL]"
			refused = append(refused, errors.New(f.Text))
		}
		fmt.Printf("%s tls: %s\n", tag, f.Text)
	}
	if len(refused) > 0 {
		return fmt.Errorf("tls certificate: %w", errors.Join(refused...))
	}
	return nil
}
