package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// writeJSON renders the scan as indented JSON. The output is deterministic:
// every list is sorted and nothing in it depends on the host, the clock or the
// working directory.
func writeJSON(res *Result) ([]byte, error) {
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	if s == "" {
		return "-"
	}
	return s
}

// writeMarkdown renders the digest: one row per enum-like type and one row per
// state variable. Individual assignment sites stay in the JSON.
func writeMarkdown(res *Result, b *strings.Builder) {
	assigned := map[string]int{}
	for _, s := range res.Sites {
		assigned[s.Type]++
	}
	b.WriteString("# State vocabulary scan\n\n")
	fmt.Fprintf(b, "%d enum-like types, %d state variables, %d assignment sites (%d into local variables).\n\n",
		len(res.Types), len(res.StateVars), len(res.Sites), res.LocalSites)

	b.WriteString("## Enum-like types\n\n")
	b.WriteString("| type | origin | constants | sites | unreferenced or comment-only values |\n|---|---|---|---|---|\n")
	for _, t := range res.Types {
		var dead []string
		for _, c := range t.Consts {
			if c.Uses == 0 {
				dead = append(dead, c.Name)
			}
		}
		fmt.Fprintf(b, "| %s | %s | %d | %d | %s |\n", cell(t.Key), t.Origin, len(t.Consts), assigned[t.Key], cell(strings.Join(dead, ", ")))
	}

	b.WriteString("\n## State variables\n\n")
	b.WriteString("| type | field or variable | values | assignments | distinct constants assigned |\n|---|---|---|---|---|\n")
	for _, v := range res.StateVars {
		fmt.Fprintf(b, "| %s | %s | %d | %d | %d |\n", cell(v.Type), cell(v.Target), v.Values, v.Assignments, len(v.Assigned))
	}
	if len(res.BelowThreshold) > 0 || len(res.UnresolvedUpdates) > 0 {
		fmt.Fprintf(b, "\n%d state-named string fields have fewer than %d values and %d status/state Update calls have no resolvable model; both lists are in the JSON.\n",
			len(res.BelowThreshold), minBlockConsts, len(res.UnresolvedUpdates))
	}
	if len(res.LoadErrors) > 0 {
		fmt.Fprintf(b, "\n%d package load errors (listed in the JSON); the tables above are incomplete for those packages.\n", len(res.LoadErrors))
	}
}
