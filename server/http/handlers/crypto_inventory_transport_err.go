package handlers

import (
	"errors"
	"log"

	"github.com/keyorixhq/keyorix/internal/servercert"
)

// transportSourceErrText is what the inventory says about a listener whose
// certificate could not be read. "No certificate registered" and a source's
// UnobservableError (a state such as no ACME certificate obtained yet, fixed
// text naming no secret) are passed on without a log line, since a report reads
// them every time; any other source error stays in the server log, and the
// response gets a fixed phrase instead of the source's own text.
func transportSourceErrText(listener string, err error) string {
	if errors.Is(err, servercert.ErrNoServedCertificate) || errors.As(err, new(*servercert.UnobservableError)) {
		return err.Error()
	}
	log.Printf("crypto inventory: the %s listener's certificate source failed: %v", listener, err)
	return "the certificate source returned an error (cause in the server log)"
}
