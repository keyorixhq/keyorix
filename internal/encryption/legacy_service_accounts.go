// legacy_service_accounts.go — refuse a DEK rotation or AAD upgrade on a
// database that still has the retired service-account tables (#2541, ADR-113).
//
// Until #2541 the rotation swept api_clients.encrypted_client_secret and
// api_tokens.encrypted_token. This binary no longer knows those tables, and
// the rotation commands open the database without migrating it
// (storage.OpenGormDB), so on a database the previous release last served the
// sweep would leave any row there sealed under a DEK the rotation then wipes.
// The migration that drops the tables (storage.dropLegacyServiceAccountTables)
// runs when a server of this release starts or `keyorix-server admin migrate` runs;
// until then these commands refuse, before any key file or row is written.
package encryption

import (
	"errors"
	"fmt"

	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/storage/tableprobe"
)

// legacyServiceAccountTables are the tables storage drops at upgrade.
var legacyServiceAccountTables = []string{"api_clients", "api_tokens"}

// ErrLegacyServiceAccountTables refuses a rotation on a database this
// release has not migrated yet.
var ErrLegacyServiceAccountTables = errors.New("the database still has the retired service-account tables")

// refuseLegacyServiceAccountTables fails when api_clients or api_tokens exists,
// and when the catalog cannot be read (fail closed: a failed probe is not "no table").
// verb names what is refused ("rotate the DEK", "upgrade AAD").
func refuseLegacyServiceAccountTables(db *gorm.DB, verb string) error {
	for _, t := range legacyServiceAccountTables {
		present, err := tableprobe.Exists(db, t)
		if err != nil {
			return fmt.Errorf("refusing to %s (nothing was changed): cannot check for the retired table %s: %w", verb, t, err)
		}
		if present {
			return fmt.Errorf("refusing to %s (nothing was changed): %w (%s). This release removed them "+
				"and no longer re-encrypts them, so rotating first could leave rows there sealed under a deleted key. "+
				"Upgrade the database first: start a server of this release once, or run `keyorix-server admin migrate`, then run this command again",
				verb, ErrLegacyServiceAccountTables, t)
		}
	}
	return nil
}
