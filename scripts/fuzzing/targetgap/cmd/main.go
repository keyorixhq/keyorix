// Command targetgap prints one TSV row per Fuzz function in the tree:
// pkg, name, module, tags, listed(yes/no), files. Run from the repo root.
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/keyorixhq/keyorix/scripts/fuzzing/targetgap"
)

func main() {
	tree, err := targetgap.Scan(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	list, err := targetgap.ReadList(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	have := map[string]bool{}
	for _, l := range list {
		have[l.Dir+"|"+l.Name] = true
	}
	for _, t := range tree {
		yn := "no"
		if have[t.Key()] {
			yn = "yes"
		}
		fmt.Printf("%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.Dir, t.Name, t.Module, t.Tags(), strings.Join(t.ExtraTagged(), ","), yn, strings.Join(t.Files, ","))
	}
}
