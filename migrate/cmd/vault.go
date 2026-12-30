package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/migrate/internal/plan"
	"github.com/keyorixhq/keyorix/migrate/internal/report"
	"github.com/keyorixhq/keyorix/migrate/internal/target"
	"github.com/keyorixhq/keyorix/migrate/internal/vaultsource"
)

var (
	vaultServer        string
	keyorixToken       string
	keyorixTokenFile   string
	vaultProjectID     int
	vaultEnvironmentID int
	vaultApply         bool
	vaultForce         bool
	vaultReportPath    string

	vaultAddr         string
	vaultToken        string
	vaultTokenFile    string
	vaultRoleID       string
	vaultSecretID     string
	vaultSecretIDFile string
	vaultNamespace    string
	vaultMount        string
	vaultRootPath     string
	vaultAllVersions  bool
	vaultCACert       string
	vaultCAPath       string
)

var vaultCmd = &cobra.Command{
	Use:   "vault",
	Short: "Import secrets from a HashiCorp Vault (or OpenBao) KV tree",
	Long: `Import secrets from a HashiCorp Vault (or OpenBao) KV v1/v2 tree into Keyorix.

  keyorix-migrate vault --vault-addr https://vault.example.com:8200 \
    --vault-mount secret --vault-path team-a \
    --server https://keyorix.example.com --project 7 --environment 3

Defaults to a dry run: prints the mapping plan (source path -> Keyorix secret
name, and create/update/skip/conflict for each) without writing anything. A dry
run that found errors ends with "N errors, nothing written" and exits non-zero.
Pass --apply to execute it; an apply in which items failed lists them and ends
with "N items failed, M written" and exits non-zero. Before printing the plan (and again before
executing it), the Keyorix token is checked: valid, not revoked, not
expiring within the next hour, and scoped to write in the target
project/environment.

Vault auth: --vault-token/$VAULT_TOKEN, or --vault-role-id/--vault-secret-id
(AppRole, or $VAULT_ROLE_ID/$VAULT_SECRET_ID). --vault-namespace/$VAULT_NAMESPACE
selects a Vault Enterprise / OpenBao namespace. --vault-cacert/$VAULT_CACERT
(a PEM file) or --vault-capath/$VAULT_CAPATH (a directory of PEM files) trusts
a private/internal CA -- there is no option to skip TLS verification.

Credentials (--token, --vault-token, --vault-secret-id) can also be passed
via the sibling --*-file flag (a path, or "-" for stdin) instead of directly
on the command line, which is visible via ps/proc and shell history.`,
	SilenceUsage: true,
	RunE:         runVault,
}

func init() {
	vaultCmd.Flags().StringVar(&vaultServer, "server", "", "Keyorix server URL (or $KEYORIX_SERVER)")
	vaultCmd.Flags().StringVar(&keyorixToken, "token", "", "Keyorix Personal Access Token (or $KEYORIX_TOKEN)")
	vaultCmd.Flags().StringVar(&keyorixTokenFile, "token-file", "", "read the Keyorix token from this file (\"-\" for stdin)")
	vaultCmd.Flags().IntVar(&vaultProjectID, "project", 0, "target Keyorix project ID (required)")
	vaultCmd.Flags().IntVar(&vaultEnvironmentID, "environment", 0, "target Keyorix environment ID (required)")
	vaultCmd.Flags().BoolVar(&vaultApply, "apply", false, "execute the plan (default: dry run, print the plan only)")
	vaultCmd.Flags().BoolVar(&vaultForce, "force", false, "overwrite a conflicting secret this tool did not create (requires --apply)")
	vaultCmd.Flags().StringVar(&vaultReportPath, "report", "", "write the JSON per-item report to this path (optional)")

	vaultCmd.Flags().StringVar(&vaultAddr, "vault-addr", "", "Vault server address (or $VAULT_ADDR)")
	vaultCmd.Flags().StringVar(&vaultToken, "vault-token", "", "Vault token (or $VAULT_TOKEN)")
	vaultCmd.Flags().StringVar(&vaultTokenFile, "vault-token-file", "", "read the Vault token from this file (\"-\" for stdin)")
	vaultCmd.Flags().StringVar(&vaultRoleID, "vault-role-id", "", "Vault AppRole role-id (or $VAULT_ROLE_ID)")
	vaultCmd.Flags().StringVar(&vaultSecretID, "vault-secret-id", "", "Vault AppRole secret-id (or $VAULT_SECRET_ID)")
	vaultCmd.Flags().StringVar(&vaultSecretIDFile, "vault-secret-id-file", "", "read the Vault AppRole secret-id from this file (\"-\" for stdin)")
	vaultCmd.Flags().StringVar(&vaultNamespace, "vault-namespace", "", "Vault Enterprise / OpenBao namespace (or $VAULT_NAMESPACE)")
	vaultCmd.Flags().StringVar(&vaultMount, "vault-mount", "secret", "KV mount path")
	vaultCmd.Flags().StringVar(&vaultRootPath, "vault-path", "", "KV path to import, recursively (empty = the whole mount)")
	vaultCmd.Flags().BoolVar(&vaultAllVersions, "all-versions", false, "import every KV v2 version, not just the latest (not yet supported — see docs/design-keyorix-migrate.md)")
	vaultCmd.Flags().StringVar(&vaultCACert, "vault-cacert", "", "PEM file for a private/internal Vault CA (or $VAULT_CACERT)")
	vaultCmd.Flags().StringVar(&vaultCAPath, "vault-capath", "", "directory of PEM files for a private/internal Vault CA (or $VAULT_CAPATH)")

	rootCmd.AddCommand(vaultCmd)
}

func runVault(cmd *cobra.Command, _ []string) error {
	if vaultProjectID == 0 || vaultEnvironmentID == 0 {
		return fmt.Errorf("--project and --environment are both required")
	}
	if vaultForce && !vaultApply {
		return fmt.Errorf("--force requires --apply")
	}

	ctx := cmd.Context()

	serverURL, err := resolveServer(vaultServer)
	if err != nil {
		return err
	}
	keyorixTok, err := resolveCredential(cmd, "token", keyorixToken, keyorixTokenFile, "KEYORIX_TOKEN")
	if err != nil {
		return err
	}
	if keyorixTok == "" {
		return fmt.Errorf("no token configured: use --token, --token-file, or $KEYORIX_TOKEN (a Keyorix Personal Access Token)")
	}
	apiClient, err := newAPIClient(serverURL, keyorixTok)
	if err != nil {
		return err
	}
	tgt := target.New(apiClient, vaultProjectID, vaultEnvironmentID)

	// Preflight before any Vault traffic (docs/design-keyorix-migrate.md's "Pre-flight
	// check"): a bad Keyorix token fails here, not after walking a potentially large Vault
	// tree. Run for both dry-run and --apply.
	if err := tgt.Preflight(ctx, keyorixTok); err != nil {
		return err
	}

	vaultTok, err := resolveCredential(cmd, "vault-token", vaultToken, vaultTokenFile, "VAULT_TOKEN")
	if err != nil {
		return err
	}
	vaultSecretIDVal, err := resolveCredential(cmd, "vault-secret-id", vaultSecretID, vaultSecretIDFile, "VAULT_SECRET_ID")
	if err != nil {
		return err
	}

	vc, err := vaultsource.New(ctx, vaultsource.Config{
		Addr:       envDefault(vaultAddr, "VAULT_ADDR"),
		Namespace:  envDefault(vaultNamespace, "VAULT_NAMESPACE"),
		Mount:      vaultMount,
		Token:      vaultTok,
		RoleID:     envDefault(vaultRoleID, "VAULT_ROLE_ID"),
		SecretID:   vaultSecretIDVal,
		CACertPath: envDefault(vaultCACert, "VAULT_CACERT"),
		CACertDir:  envDefault(vaultCAPath, "VAULT_CAPATH"),
	})
	if err != nil {
		return err
	}

	entries, skipped, err := vc.Walk(ctx, vaultRootPath, vaultAllVersions)
	if err != nil {
		return err
	}
	if len(entries) == 0 && len(skipped) == 0 {
		_, _ = fmt.Fprintln(os.Stderr, "no secrets found under the given Vault path")
		return nil
	}

	addr := envDefault(vaultAddr, "VAULT_ADDR")
	skippedItems := make([]plan.Item, 0, len(skipped))
	for _, s := range skipped {
		skippedItems = append(skippedItems, plan.Item{
			Entry:   plan.Entry{SourceKind: "vault", Path: "vault:" + vaultMount + "/" + s.Path},
			Outcome: plan.Skip,
			Reason:  s.Reason,
		})
	}

	planEntries, emptyNameSkips := buildVaultPlanEntries(addr, vaultMount, entries)
	skippedItems = append(skippedItems, emptyNameSkips...)
	// sanitizeSecretName is lossy: two distinct Vault paths can sanitize to the same Keyorix
	// name (e.g. "a/b/c" and "a/b-c" both become "a-b-c"), so this same intra-batch collision
	// guard cloud sources need for --split-json applies here too — plan.BuildPlan's independent
	// per-item lookups can't see two never-yet-created entries colliding with each other; see
	// splitIntraBatchNameCollisions's own doc comment (cmd/cloud_common.go).
	unique, collided := splitIntraBatchNameCollisions(planEntries)
	built, err := plan.BuildPlan(ctx, tgt, unique)
	if err != nil {
		return err
	}
	items := make([]plan.Item, 0, len(skippedItems)+len(collided)+len(built))
	items = append(items, skippedItems...)
	items = append(items, collided...)
	items = append(items, built...)
	// The three groups above arrive in no fixed order (a KV secret's fields come out of a map),
	// so the plan lines and the report would reorder between runs on identical input. Sorting
	// by the item's own key makes the output a property of the data. The apply order (built)
	// is left as planned; only what is printed and reported is sorted.
	sortItemsByKey(items)

	var reportFile *os.File
	jsonOut := io.Discard
	if vaultReportPath != "" {
		reportFile, err = os.Create(vaultReportPath) // #nosec G304 -- operator-supplied output path, a CLI flag, not user/network input
		if err != nil {
			return fmt.Errorf("create report file: %w", err)
		}
		defer reportFile.Close() //nolint:errcheck
		jsonOut = reportFile
	}
	w := report.New(jsonOut, os.Stdout)

	if !vaultApply {
		for _, item := range items {
			if err := w.PlanLine(item); err != nil {
				return fmt.Errorf("write report: %w", err)
			}
		}
		printJSONEncodedNote(entries)
		printSummary(items, nil)
		// A dry run that found errors must not look like a clean one to a script chaining it
		// with --apply (`migrate ... && migrate ... --apply`): exit non-zero, and end the output
		// on the count so a person reading only the last line sees it too.
		if n := report.Summary(items)[plan.Error]; n > 0 {
			_, _ = fmt.Fprintf(os.Stdout, "\n%s\n", dryRunErrorsLine(n))
			return fmt.Errorf("dry run found %s; fix them and run again before --apply", countNoun(n, "error"))
		}
		_, _ = fmt.Fprintln(os.Stdout, "\nDry run only — pass --apply to execute this plan.")
		return nil
	}

	// Re-check the token immediately before executing, not just at the top of the run — the
	// dry-run plan may have been shown seconds or minutes earlier (docs/design-keyorix-migrate.md's
	// "Pre-flight check": "run in dry-run and before --apply").
	if err := tgt.Preflight(ctx, keyorixTok); err != nil {
		return err
	}

	results := plan.Apply(ctx, tgt, built, vaultForce)
	allResults := make([]plan.Result, 0, len(skippedItems)+len(collided)+len(results))
	for _, item := range skippedItems {
		allResults = append(allResults, plan.Result{Item: item, Ran: false})
	}
	for _, item := range collided {
		allResults = append(allResults, plan.Result{Item: item, Ran: false})
	}
	allResults = append(allResults, results...)
	sortResultsByKey(allResults)
	for _, res := range allResults {
		if err := w.ResultLine(res); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
	}
	printJSONEncodedNote(entries)
	return finishApply(items, allResults)
}

// sortItemsByKey orders plan items by their human-readable key (Entry.Path, which carries the
// mount, the secret path and a "#field" suffix), then by the target name and source id so two
// items sharing a path still order the same way every run. The sort is stable.
func sortItemsByKey(items []plan.Item) {
	sort.SliceStable(items, func(i, j int) bool { return itemKeyLess(items[i].Entry, items[j].Entry) })
}

// sortResultsByKey is sortItemsByKey for apply results (the JSONL report's result lines).
func sortResultsByKey(results []plan.Result) {
	sort.SliceStable(results, func(i, j int) bool { return itemKeyLess(results[i].Item.Entry, results[j].Item.Entry) })
}

func itemKeyLess(a, b plan.Entry) bool {
	if a.Path != b.Path {
		return a.Path < b.Path
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.SourceID < b.SourceID
}

// printJSONEncodedNote tells the operator, once, how many Vault fields were not strings and are
// therefore planned and stored as their compact JSON text. It prints nothing when there are none.
func printJSONEncodedNote(entries []vaultsource.Entry) {
	n := 0
	for _, e := range entries {
		if e.JSONEncoded {
			n++
		}
	}
	if n == 0 {
		return
	}
	verb := "are"
	if n == 1 {
		verb = "is"
	}
	_, _ = fmt.Fprintf(os.Stdout, "\nnote: %s %s not a string (object, array, number or bool) and will be stored as JSON text\n", countNoun(n, "Vault field"), verb)
}

// finishApply is the end of every --apply run (vault, aws, gcp, azure): the summary counted from
// the write results, not the plan (#6118), then the failures. An apply that left items unwritten
// must not exit 0: a script chaining it with the next migration step would carry on as if
// everything had landed. List each failure (source path and reason, never a value) and end the
// output on the count, like the dry run does.
func finishApply(items []plan.Item, results []plan.Result) error {
	printSummary(items, results)
	if failed, written := applyOutcome(results); len(failed) > 0 {
		_, _ = fmt.Fprintln(os.Stdout, "\nFailed items:")
		for _, res := range failed {
			_, _ = fmt.Fprintf(os.Stdout, "  %s: %s\n", res.Item.Entry.Path, failureReason(res))
		}
		line := applyFailedLine(len(failed), written)
		_, _ = fmt.Fprintf(os.Stdout, "\n%s\n", line)
		return errors.New(line)
	}
	return nil
}

// applyOutcome splits apply results into the failed ones and the count of items actually written.
// A failure is a write that returned an error, or an item that planned as an error (a lookup that
// failed, a value over the size ceiling) and so was never attempted: both leave the item unwritten.
func applyOutcome(results []plan.Result) (failed []plan.Result, written int) {
	for _, res := range results {
		switch {
		case res.Error != "", res.Item.Outcome == plan.Error:
			failed = append(failed, res)
		case res.Ran:
			written++
		}
	}
	return failed, written
}

// failureReason is the value-free reason a failed result is listed with: the write error, or for
// an item that failed at plan time, its plan reason.
func failureReason(res plan.Result) string {
	if res.Error != "" {
		return res.Error
	}
	return res.Item.Reason
}

// applyFailedLine is the last line of an --apply run in which n items failed and written were
// written.
func applyFailedLine(n, written int) string {
	return fmt.Sprintf("%s failed, %d written", countNoun(n, "item"), written)
}

// dryRunErrorsLine is the last line of a dry run that found n errors.
func dryRunErrorsLine(n int) string {
	return countNoun(n, "error") + ", nothing written"
}

func countNoun(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// printSummary ends the run with the outcome counts. A dry run (nil results) counts the plan; an
// --apply run counts the write results, so a failed write is an error, not the create/update planned.
func printSummary(items []plan.Item, results []plan.Result) {
	counts := report.Summary(items)
	if results != nil {
		counts = report.ResultSummary(results)
	}
	_, _ = fmt.Fprintf(os.Stdout, "\n%d create, %d update, %d skip, %d conflict, %d error\n",
		counts[plan.Create], counts[plan.Update], counts[plan.Skip], counts[plan.Conflict], counts[plan.Error])
	if notice := report.ValueTooLargeNotice(items, results); notice != "" {
		_, _ = fmt.Fprintln(os.Stdout, notice)
	}
}

func envDefault(flagVal, envVar string) string {
	if flagVal != "" {
		return flagVal
	}
	return os.Getenv(envVar)
}

func valueOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// buildVaultPlanEntries maps walked Vault entries to plan entries. An entry whose path/field
// normalises to an empty Keyorix name (only separators/control chars) is returned as a Skip with
// emptyDerivedNameSkipReason instead of being planned under an empty name (the vault-side twin
// of buildCloudPlanEntries in cmd/cloud_common.go).
func buildVaultPlanEntries(addr, mount string, entries []vaultsource.Entry) ([]plan.Entry, []plan.Item) {
	planEntries := make([]plan.Entry, 0, len(entries))
	var skipped []plan.Item
	for _, e := range entries {
		name := sanitizeSecretName(e.Path)
		if e.Field != "" {
			name = sanitizeSecretName(e.Path + "-" + e.Field)
		}
		humanPath := "vault:" + mount + "/" + e.Path
		if e.Field != "" {
			humanPath += "#" + e.Field
		}
		if name == "" {
			skipped = append(skipped, plan.Item{
				Entry:   plan.Entry{SourceKind: "vault", Path: humanPath},
				Outcome: plan.Skip,
				Reason:  emptyDerivedNameSkipReason,
			})
			continue
		}
		version := ""
		if e.Version != 0 {
			version = strconv.Itoa(e.Version)
		}
		planEntries = append(planEntries, plan.Entry{
			SourceKind:      "vault",
			Path:            humanPath,
			Name:            name,
			Value:           e.Value,
			Metadata:        e.Metadata,
			SourceID:        plan.SourceID(addr, mount, e.Path, valueOr(e.Field, "value")),
			SourceVersion:   version,
			SourceCreatedAt: e.CreatedAt,
		})
	}
	return planEntries, skipped
}
