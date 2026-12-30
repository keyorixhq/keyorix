package admin

// restore_retired_tables.go -- what restore says about archive tables this
// release retired (#2541, ADR-113).
//
// An archive made before #2541 carries api_clients and api_tokens. The loader
// skips both (backupfmt.RetiredTablesIn); this prints which ones and how many
// rows, before restore writes anything, so an operator restoring an old backup
// sees what is left behind instead of finding out from the final row count.

import (
	"fmt"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
)

// printRetiredArchiveTables names each retired table in manifest and its row
// count. Prints nothing for an archive without one.
func printRetiredArchiveTables(manifest backupfmt.Manifest) {
	for _, te := range backupfmt.RetiredTablesIn(manifest) {
		fmt.Printf("Not restoring table %s (%d row(s)): this release removed it (#2541, ADR-113); "+
			"the legacy service-account credentials it held have not authenticated anything since v0.87.0.\n",
			te.Name, te.RowCount)
	}
}
