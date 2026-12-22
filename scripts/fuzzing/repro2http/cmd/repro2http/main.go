// Command repro2http prints the inventory of committed fuzz corpus directories
// by HTTP reachability, as the markdown that docs/fuzzing/repro-to-http.md embeds.
//
//	go run ./scripts/fuzzing/repro2http/cmd/repro2http inventory [repo-root]
//
// Conversion of an entry is not a command: the decoding of an entry belongs to the
// harness that owns it, so the converting tests live next to each harness (see the
// doc). The command reads directory listings only, never entry content.
package main

import (
	"fmt"
	"os"

	"github.com/keyorixhq/keyorix/scripts/fuzzing/repro2http"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "inventory" {
		fmt.Fprintln(os.Stderr, "usage: repro2http inventory [repo-root]")
		os.Exit(2)
	}
	root := "."
	if len(os.Args) > 2 {
		root = os.Args[2]
	}
	inv, err := repro2http.Walk(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "repro2http:", err)
		os.Exit(1)
	}
	fmt.Print(inv.Markdown())
	for _, u := range inv.Unclassified {
		fmt.Fprintln(os.Stderr, "unclassified corpus directory:", u)
	}
}
