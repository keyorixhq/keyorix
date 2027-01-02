// Command cmd runs hookcheck over every model in a binary built like a
// release (CGO_ENABLED=0 -trimpath -ldflags "-s -w"), where the linker drops
// methods it cannot prove are used. TestHookRegistration_ReleaseBuild builds
// and runs it; it prints one line per model with a hook and exits 1 on any
// mismatch or when no hook was found at all.
package main

import (
	"fmt"
	"os"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/models/hookcheck"
)

func main() {
	res, err := hookcheck.Check(models.AllTestModels())
	hooks := 0
	for _, r := range res {
		if len(r.Implemented) > 0 {
			hooks += len(r.Implemented)
			fmt.Printf("%s %v\n", r.Model, r.Registered)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if hooks == 0 {
		fmt.Fprintln(os.Stderr, "hookcheck: no model implements a GORM hook; the check proves nothing")
		os.Exit(1)
	}
	fmt.Printf("hookcheck: ok, %d hooks registered\n", hooks)
}
