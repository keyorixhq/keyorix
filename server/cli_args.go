package main

import (
	"flag"
	"fmt"
	"io"
)

// exitUsage is the status for a command line this binary does not accept, the
// same one the flag package uses for an unknown flag.
const exitUsage = 2

// printCommandUsage lists how to run the binary: the plain server, the `admin`
// command tree (dispatched before flag parsing) and `--version` (handled before
// flag parsing too, so the flag package cannot list it).
func printCommandUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  keyorix-server [flags]          start the server
  keyorix-server admin <command>  offline administration (keyorix-server admin --help)
  keyorix-server --version        print the version, commit, build date and Go version
`)
}

// serverUsage is flag.Usage, shown by -h and after an unknown flag.
func serverUsage() {
	w := flag.CommandLine.Output()
	printCommandUsage(w)
	fmt.Fprintln(w, "\nFlags:")
	flag.PrintDefaults()
}

// rejectPositionalArgs refuses a command line that carries words after the
// flags. The server has no subcommand besides `admin` (dispatched before flag
// parsing): without this, `keyorix-server version` booted a whole server and
// failed on its first dependency. Returns 0 when args is empty, else exitUsage
// after writing the reason and the usage to w.
func rejectPositionalArgs(args []string, w io.Writer) int {
	if len(args) == 0 {
		return 0
	}
	fmt.Fprintf(w, "keyorix-server: unknown command %q\n", args[0])
	if args[0] == "version" {
		fmt.Fprintln(w, "To print the version run `keyorix-server --version` (or `keyorix-server admin version`).")
	}
	fmt.Fprintln(w)
	printCommandUsage(w)
	fmt.Fprintln(w, "\nRun `keyorix-server -h` for the flags.")
	return exitUsage
}
