package admin

import (
	"fmt"
	"slices"
	"sort"
)

// BootStepCoverage says what `admin diagnose` does about one refusal the
// server's boot path can raise before its first listener binds (server/main.go
// from the start of main to startHTTPServer, plus each bootRefusals and
// coreWiringSteps entry). Exactly one of Check, Via and Skip is set:
//
//   - Check: the label of the diagnose line that runs it (DiagnoseCheckLabels);
//   - Via: the entries listed under their own keys carry the decision (the
//     bootRefusals loop);
//   - Skip: why diagnose cannot run it read-only. diagnose prints it as
//     "[SKIP] <name> (not checked by diagnose: <why>)": a skip that says so
//     beats a false "passed".
//
// Group, when set, merges the [SKIP] lines of several entries into one line.
//
// server.TestBootRefusalsAreCoveredByDiagnose fails when a boot step has no
// entry here, or an entry names nothing the boot path runs, so a new refusal
// is a decision made in review rather than a silent gap (#5161).
type BootStepCoverage struct {
	Check, Via, Skip, Group string
}

const (
	coreWiringGroup = "core wiring steps (initializeCoreService)"
	coreWiringSkip  = "they need the opened storage and core service, and opening storage runs migrations (writes); diagnose reports KEK access, database open and migration state read-only instead"
)

// BootCoverage is keyed by the boot step's name as the ratchet derives it:
// the called expression for a call in main() whose error is checked
// ("cfg.Validate", "runStartupValidation"), "bootRefusals/<name>" for each
// bootRefusals entry, and "coreWiringSteps/<function>" for each wiring step.
var BootCoverage = map[string]BootStepCoverage{
	"config.LoadConfig":           {Check: "config parse"},
	"cfg.Validate":                {Check: "config parse"},
	"logging.Setup":               {Skip: "it only opens the logger's output; the server.log.format value it applies is refused at config parse"},
	"encryption.BootFIPSSelfTest": {Check: "FIPS self-test"},
	"cfg.Storage.Encryption.CheckRelativeKeyPathBase": {Check: "relative key path base"},
	"runStartupValidation":                            {Check: "startup validation"},
	"hardening.ApplyMemoryHardening":                  {Skip: "it changes the process's own limits (core dumps off), nothing about the config or the files"},
	"i18n.Initialize":                                 {Check: "i18n"},
	"checkTransportTLSPosture":                        {Check: "transport security"},
	"enforceCleartextRule":                            {Check: "transport security"},
	"r.check":                                         {Via: "bootRefusals"},
	"bootRefusals/encryption at rest":                 {Check: "encryption at rest"},
	"bootRefusals/key file security":                  {Check: "key file security"},
	"bootRefusals/secret file security":               {Check: "secret file security"},
	"bootRefusals/scim":                               {Check: "scim"},
	"bootRefusals/key file consistency":               {Check: "key file consistency"},
	"appstorage.RefuseUndeclaredTransactionPooler":    {Skip: "it opens two sessions on the PostgreSQL server to see whether a connection pooler hides them (the network); reaching the database is the database open line"},
	"serverguard.AcquirePresence":                     {Skip: "it takes a shared lock on the database; diagnose takes the admin lock instead and refuses the same way while a server or another admin command holds the database"},
	"solewriter.Start":                                {Skip: "it takes the single-writer holder lock and writes the fence marker"},
	"solewriter.CheckOff":                             {Skip: "it may remove a fence marker an earlier single_writer server left (a write)"},
	"startPrivateCA":                                  {Skip: "it opens, and on a first start creates, the private CA in the database (a write)"},
	"startACME":                                       {Skip: "with server.certificates.source acme it opens the database, stores the ACME account and certificate keys (writes) and binds the HTTP-01 helper port; the settings it needs are refused at config parse"},
	"initializeCoreService":                           {Skip: "it opens storage and runs migrations (writes), initialises the key service and runs the core wiring steps; diagnose reports KEK access, database open and migration state read-only instead"},
	"swGuard.InstallFence":                            {Skip: "it installs database triggers (a write)"},
	"swGuard.Settle":                                  {Skip: "it waits on the single-writer holder lock"},
}

// registerCoreWiring records each coreWiringSteps entry as not run by diagnose;
// init fills them so each step is one name.
func registerCoreWiring(steps ...string) {
	for _, s := range steps {
		BootCoverage["coreWiringSteps/"+s] = BootStepCoverage{Skip: coreWiringSkip, Group: coreWiringGroup}
	}
}

func init() {
	registerCoreWiring(
		"wireSoftDeleteRetention", "wireAuditSkipReads", "wireRecoverAdminMode", "wireAuditDurabilityNotice",
		"wireAccessLogStallNotice", "wireSCIMJITNotice", "wireRBACPermissionCatalog", "wireAlertsWriteRole",
		"wireGlobalProjectRoleGrantsNotice", "wireBootstrapToken", "wireSecretEncryption", "wireNotificationURLBackfill",
		"wireDefaultIntegrations", "wirePasswordPolicy", "wireSecretValuePolicy", "wireMaxSecretSize",
		"wireSecretNamePolicy", "wireAuthRateLimitFallback", "wireOneTimePasswordExpiry", "wireLoginLockout",
		"wireSIEMForwarder", "wireNotificationChannels", "wireEvidenceTargets", "wireMembership",
		"wireSetupTokenTTL", "wireSessionTTLs", "wireDynamicSecretsStep", "wireBreakGlass",
		"wireDualControl", "wireClassification", "wireRetentionPolicy", "wireRecertificationCadence",
		"wireCredentialDelivery", "wireOIDCFederation", "wireAuditHighWaterWitness", "wireWebAuthn",
		"wireLicenseGate", "wireTransportCertificate", "wireSSODefaultRoleRefusal",
	)
}

// diagnoseFixedLabels are the diagnose lines that are not in diagnoseBootChecks.
var diagnoseFixedLabels = []string{"config parse", "startup validation", "transport security", "tls", "KEK/passphrase access", "database open", "migration state"}

// DiagnoseCheckLabels is every label a BootStepCoverage.Check may name: the
// fixed lines and each diagnoseBootChecks entry.
func DiagnoseCheckLabels() []string {
	out := slices.Clone(diagnoseFixedLabels)
	for _, c := range diagnoseBootChecks {
		out = append(out, c.name)
	}
	return out
}

// diagnoseSkipLines is one "[SKIP] <name> (not checked by diagnose: <why>)"
// line per distinct skipped boot step, entries of one Group merged, sorted.
func diagnoseSkipLines() []string {
	grouped := map[string]string{}
	var lines []string
	for key, c := range BootCoverage {
		if c.Skip == "" {
			continue
		}
		if c.Group != "" {
			grouped[c.Group] = c.Skip
			continue
		}
		lines = append(lines, fmt.Sprintf("[SKIP] %s (not checked by diagnose: %s)", key, c.Skip))
	}
	for g, why := range grouped {
		lines = append(lines, fmt.Sprintf("[SKIP] %s (not checked by diagnose: %s)", g, why))
	}
	sort.Strings(lines)
	return lines
}

// diagnoseReportSkips prints the skip lines, after the checks it did run.
func diagnoseReportSkips() {
	for _, l := range diagnoseSkipLines() {
		fmt.Println(l)
	}
}
