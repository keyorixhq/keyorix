package sdkdiff

import (
	"fmt"
	"strings"
)

// Row is one OpenAPI operation and what each SDK calls it ("" = the SDK has no
// such operation). The operation × SDK table in docs/fuzzing/sdk-diff.md is
// generated from Coverage (SDKDIFF_UPDATE_DOC=1 go test -run TestDocTable ...)
// and checked against it, and TestCoverageMatchesSDKSources checks every cell
// against the SDK sources when a checkout is present.
type Row struct {
	OperationID string
	Go          string
	Node        string
	Python      string
	Java        string
	Keyword     string // lower-case stem an absent cell must not match in any public method name
	Note        string
}

// Coverage lists the operations of the flows the generator emits plus every
// other operation the SDKs expose. Operations of the document that neither
// the flows nor any SDK touch are not listed (the document has several hundred).
var Coverage = []Row{
	{OperationID: "healthCheck", Go: "Health", Node: "health", Python: "health", Java: "health"},
	{OperationID: "listProjects", Go: "ListProjects", Node: "listProjects", Python: "list_projects", Java: "listProjects"},
	{OperationID: "createProject", Go: "CreateProject", Node: "createProject", Python: "create_project", Java: "createProject"},
	{OperationID: "listEnvironments", Go: "ListEnvironments", Node: "listEnvironments", Python: "list_environments", Java: "listEnvironments"},
	{OperationID: "listSecrets", Go: "ListSecretsScoped", Node: "listSecretsScoped", Python: "list_secrets_scoped", Java: "listSecretsScoped", Note: "differently named: the SDKs also have ListSecrets(env), which lists by environment name"},
	{OperationID: "listDeletedSecrets", Go: "ListDeletedSecrets", Node: "listDeletedSecrets", Python: "list_deleted_secrets", Java: "listDeletedSecrets"},
	{OperationID: "createSecret", Go: "CreateSecret", Node: "createSecret", Python: "create_secret", Java: "createSecret"},
	{OperationID: "getSecret", Go: "GetSecretScoped", Node: "getSecretScoped", Python: "get_secret_scoped", Java: "getSecretScoped", Note: "differently named: by name and scope; the SDKs also have GetSecret(id) and GetSecretIn(project, name)"},
	{OperationID: "getSecretValueByRef", Go: "GetSecretByRef", Node: "getSecretByRef", Python: "get_secret_by_ref", Java: "getSecretByRef"},
	{OperationID: "updateSecret", Go: "UpdateSecret", Node: "updateSecret", Python: "update_secret", Java: "updateSecret", Note: "by name; <name>ById takes the id"},
	{OperationID: "deleteSecret", Go: "DeleteSecret", Node: "deleteSecret", Python: "delete_secret", Java: "deleteSecret", Note: "by name; <name>ById takes the id"},
	{OperationID: "restoreSecret", Keyword: "restore"},
	{OperationID: "rotateSecret", Keyword: "rotate"},
	{OperationID: "rollbackSecret", Keyword: "rollback"},
	{OperationID: "createPAT", Keyword: "pat"},
	{OperationID: "revokePAT", Keyword: "revoke"},
	{OperationID: "addProjectMember", Keyword: "member"},
	{OperationID: "listProjectMembers", Keyword: "member"},
	{OperationID: "removeProjectMember", Keyword: "member"},
}

// SDKs in table order.
var SDKs = []string{"go", "node", "python", "java"}

func (r Row) Cell(sdk string) string {
	switch sdk {
	case "go":
		return r.Go
	case "node":
		return r.Node
	case "python":
		return r.Python
	case "java":
		return r.Java
	}
	return ""
}

// Has reports whether sdk has an operation for operationID.
func Has(sdk, operationID string) bool {
	for _, r := range Coverage {
		if r.OperationID == operationID {
			return r.Cell(sdk) != ""
		}
	}
	return false
}

// Table renders Coverage as the markdown table of the SDK diff document.
func Table() string {
	var sb strings.Builder
	sb.WriteString("| operationId | Go | Node | Python | Java | notes |\n|---|---|---|---|---|---|\n")
	for _, r := range Coverage {
		fmt.Fprintf(&sb, "| `%s` |", r.OperationID)
		for _, s := range SDKs {
			c := r.Cell(s)
			if c == "" {
				c = "absent"
			} else {
				c = "`" + c + "`"
			}
			fmt.Fprintf(&sb, " %s |", c)
		}
		note := r.Note
		if note == "" && r.Go == "" {
			note = "raw only: every leg runs it through the raw client"
		}
		fmt.Fprintf(&sb, " %s |\n", note)
	}
	return sb.String()
}
