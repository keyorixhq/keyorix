// Command judge turns one replay's snapshots and -test.v output into TSV verdicts
// (pkg, oracle, class, detail, reason). It always exits 0 on a completed judgement; the
// runner decides what an unclassified verdict means.
package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/keyorixhq/keyorix/internal/fuzzutil/retrofit"
)

func main() {
	pkg := flag.String("pkg", "", "package path")
	metrics := flag.String("metrics", "", "snapshot file")
	verbose := flag.String("verbose", "", "-test.v output file")
	exit := flag.Int("exit", 0, "exit code of the replay")
	allowFile := flag.String("allow", "", "allowlist TSV")
	flag.Parse()

	var allow []retrofit.AllowRow
	if *allowFile != "" {
		b, err := os.ReadFile(*allowFile)
		fatal(err)
		allow, err = retrofit.ParseAllow(string(b))
		fatal(err)
	}
	snaps, err := retrofit.ReadSnapshots(*metrics)
	if err != nil && !os.IsNotExist(err) {
		fatal(err)
	}
	vb, err := os.ReadFile(*verbose)
	fatal(err)
	lim := retrofit.Limits{}
	if v, e := strconv.ParseFloat(os.Getenv("KX_RETROFIT_TIME_FACTOR"), 64); e == nil {
		lim.TimeFactor = v
	}
	if v, e := strconv.ParseUint(os.Getenv("KX_RETROFIT_MEM_GROWTH_MIB"), 10, 64); e == nil {
		lim.MemGrowth = v << 20
	}
	for _, v := range retrofit.Judge(*pkg, snaps, string(vb), *exit, os.Getenv("KX_RETROFIT_ORACLES"), lim, allow) {
		fmt.Printf("%s\t%s\t%s\t%s\t%s\n", v.Pkg, v.Oracle, v.Class, oneLine(v.Detail), oneLine(v.Reason))
	}
	inputs := len(retrofit.InputTimes(string(vb)))
	fmt.Printf("%s\t#stats\tinputs=%d\tpasses=%d\t\n", *pkg, inputs, len(snaps))
}

func oneLine(s string) string { return strings.NewReplacer("\t", " ", "\n", " ").Replace(s) }

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "judge:", err)
		os.Exit(2)
	}
}
