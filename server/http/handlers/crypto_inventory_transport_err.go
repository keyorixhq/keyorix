package handlers

import (
	"errors"
	"log"

	"github.com/keyorixhq/keyorix/internal/servercert"
)

// transportSourceErrText is what the inventory says about a listener whose
// certificate could not be read. "No certificate registered" is a fixed phrase
// and is passed on; any other source error stays in the server log, and the
// response gets a fixed phrase instead of the source's own text.
func transportSourceErrText(listener string, err error) string {
	if errors.Is(err, servercert.ErrNoServedCertificate) {
		return err.Error()
	}
	log.Printf("crypto inventory: the %s listener's certificate source failed: %v", listener, err)
	return "the certificate source returned an error (cause in the server log)"
}
