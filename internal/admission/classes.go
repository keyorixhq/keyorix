package admission

// Class is a request's admission class (ADR-142 section 3).
type Class string

const (
	// Normal takes a normal slot. Every route and method not in the tables below.
	Normal Class = "normal"
	// Export takes a normal slot and one of the export sub-limit.
	Export Class = "export"
	// Narrowing is a restricting decision (revoke, suspend, remove, logout, end
	// impersonation): never waits, never refused, counted.
	Narrowing Class = "narrowing"
	// Emergency is break-glass: never waits, never refused, counted.
	Emergency Class = "emergency"
)

// Exempt reports whether the class goes around the limit.
func (c Class) Exempt() bool { return c == Narrowing || c == Emergency }

// Entry is one row of a class table. Reason is required for a Normal row: a
// Normal row exists only because the candidate rule
// (TestAdmissionClass_EveryCandidateRouteClassified) matched the route and a
// reviewer decided it is not narrowing.
type Entry struct {
	Class  Class
	Reason string
}

// ClassifyREST returns the class of a REST request by its method and its full
// chi route pattern ("DELETE", "/api/v1/auth/tokens/{id}"). A route not in the
// table is Normal.
func ClassifyREST(method, pattern string) Class {
	if e, ok := restClasses[method+" "+pattern]; ok {
		return e.Class
	}
	return Normal
}

// ClassifyGRPC returns the class of a gRPC call by its full method name
// ("/keyorix.v1.ShareService/RevokeShare"). A method not in the table is Normal.
func ClassifyGRPC(fullMethod string) Class {
	if e, ok := grpcClasses[fullMethod]; ok {
		return e.Class
	}
	return Normal
}

// RESTTable and GRPCTable return copies of the tables, for the guard tests.
func RESTTable() map[string]Entry { return copyTable(restClasses) }

// GRPCTable returns a copy of the gRPC table.
func GRPCTable() map[string]Entry { return copyTable(grpcClasses) }

func copyTable(m map[string]Entry) map[string]Entry {
	out := make(map[string]Entry, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

const (
	reasonDeleteData   = "deletes data, not an access grant; the emergency narrowing path for it is its suspend route"
	reasonWidens       = "removes a restriction, so it widens access and is not narrowing"
	reasonConfigDelete = "deletes configuration or a record, not an access grant"
	reasonRead         = "a read whose path names a narrowing operation; reads take a normal slot"
)

// restClasses is keyed by "METHOD /api/v1/pattern". Every route the candidate
// rule matches has a row (TestAdmissionClass_EveryCandidateRouteClassified);
// the export rows are ADR-142 section 3's export list.
var restClasses = map[string]Entry{
	// Narrowing: credential, session and impersonation.
	"DELETE /api/v1/auth/sessions/{id}":                                                     {Narrowing, ""},
	"DELETE /api/v1/auth/tokens/{id}":                                                       {Narrowing, ""},
	"DELETE /api/v1/auth/tokens/expired":                                                    {Narrowing, ""},
	"DELETE /api/v1/auth/webauthn/credentials/{id}":                                         {Narrowing, ""},
	"POST /api/v1/auth/end-impersonation":                                                   {Narrowing, ""},
	"POST /api/v1/users/{id}/suspend":                                                       {Narrowing, ""},
	"POST /api/v1/users/{id}/revoke-sessions":                                               {Narrowing, ""},
	"DELETE /api/v1/users/{id}":                                                             {Narrowing, ""},
	"DELETE /api/v1/projects/{id}/machine-identities/{machineId}/tokens/{tokenId}":          {Narrowing, ""},
	"DELETE /api/v1/projects/{id}/machine-identities/{machineId}/oidc-bindings/{bindingId}": {Narrowing, ""},
	// Narrowing: secret access.
	"POST /api/v1/secrets/{id}/suspend":                        {Narrowing, ""},
	"POST /api/v1/projects/{id}/secrets/suspend-all":           {Narrowing, ""},
	"DELETE /api/v1/secrets/{id}/acl/{aclId}":                  {Narrowing, ""},
	"DELETE /api/v1/secrets/{id}/self-share":                   {Narrowing, ""},
	"DELETE /api/v1/shares/{id}":                               {Narrowing, ""},
	"DELETE /api/v1/connect/ref-grants/{id}":                   {Narrowing, ""},
	"POST /api/v1/dynamic-secrets/leases/{leaseID}/revoke":     {Narrowing, ""},
	"POST /api/v1/dynamic-secrets/leases/{leaseID}/revoke-own": {Narrowing, ""},
	"POST /api/v1/dynamic-secrets/configs/{id}/revoke-all":     {Narrowing, ""},
	// Narrowing: role grants and membership.
	"POST /api/v1/projects/{id}/access-review/revoke":                            {Narrowing, ""},
	"DELETE /api/v1/projects/{id}/invitations/{invitationId}":                    {Narrowing, ""},
	"DELETE /api/v1/projects/{id}/members/{userId}":                              {Narrowing, ""},
	"DELETE /api/v1/projects/{id}/machine-identities/{machineId}/roles/{roleId}": {Narrowing, ""},
	"DELETE /api/v1/user-roles":                                                  {Narrowing, ""},
	"DELETE /api/v1/groups/{id}":                                                 {Narrowing, ""},
	"DELETE /api/v1/groups/{id}/members/{userId}":                                {Narrowing, ""},
	"DELETE /api/v1/groups/{id}/roles/{roleId}":                                  {Narrowing, ""},
	"DELETE /api/v1/roles/{id}":                                                  {Narrowing, ""},
	"DELETE /api/v1/roles/{id}/permissions/{permissionId}":                       {Narrowing, ""},

	// Emergency.
	"POST /api/v1/projects/{id}/break-glass":                       {Emergency, ""},
	"POST /api/v1/projects/{id}/break-glass/{activationId}/revoke": {Emergency, ""},

	// Export.
	"GET /api/v1/audit/export":                                                  {Export, ""},
	"GET /api/v1/audit/export.csv":                                              {Export, ""},
	"GET /api/v1/secrets/inventory.csv":                                         {Export, ""},
	"GET /api/v1/projects/{id}/secrets/inventory.csv":                           {Export, ""},
	"GET /api/v1/secrets/{id}/access-log/export":                                {Export, ""},
	"GET /api/v1/compliance/controls.csv":                                       {Export, ""},
	"GET /api/v1/compliance/permission-baseline.csv":                            {Export, ""},
	"GET /api/v1/machine-identities/audit.csv":                                  {Export, ""},
	"GET /api/v1/projects/{id}/access-review/campaigns/{campaignId}/export.csv": {Export, ""},

	// Normal: the candidate rule matched, a reviewer decided otherwise.
	"GET /api/v1/projects/{id}/break-glass":                                 {Normal, reasonRead},
	"POST /api/v1/projects/{id}/break-glass/{activationId}/review":          {Normal, "records the after-the-fact review of an activation; it changes no access"},
	"POST /api/v1/admin/jobs/suspend-inactive-users":                        {Normal, "runs the scheduled inactivity sweep on demand, a batch job; the targeted path is POST /users/{id}/suspend"},
	"POST /api/v1/users/{id}/unlock":                                        {Normal, reasonWidens},
	"DELETE /api/v1/legal-hold":                                             {Normal, reasonWidens},
	"DELETE /api/v1/sod/policies/{id}":                                      {Normal, reasonWidens},
	"DELETE /api/v1/projects/{id}":                                          {Normal, reasonDeleteData},
	"DELETE /api/v1/secrets/{id}":                                           {Normal, reasonDeleteData},
	"DELETE /api/v1/environments/{id}":                                      {Normal, reasonDeleteData},
	"DELETE /api/v1/folders/{id}":                                           {Normal, reasonDeleteData},
	"DELETE /api/v1/secrets/{id}/versions/{versionId}/comments/{commentId}": {Normal, reasonDeleteData},
	"DELETE /api/v1/secrets/{id}/dependencies/{depId}":                      {Normal, reasonConfigDelete},
	"DELETE /api/v1/secrets/{id}/schedule":                                  {Normal, reasonConfigDelete},
	"DELETE /api/v1/alert-escalation-policies/{id}":                         {Normal, reasonConfigDelete},
	"DELETE /api/v1/notification-channels/{id}":                             {Normal, reasonConfigDelete},
	"DELETE /api/v1/rejection-reason-templates/{id}":                        {Normal, reasonConfigDelete},
	"DELETE /api/v1/risk-exceptions/{id}":                                   {Normal, reasonConfigDelete},
	"DELETE /api/v1/rotation-policies/{id}":                                 {Normal, reasonConfigDelete},
	"DELETE /api/v1/secret-templates/{id}":                                  {Normal, reasonConfigDelete},
}

// grpcClasses is keyed by the full gRPC method name; the RPCs of the REST
// operations above are in the same class.
var grpcClasses = map[string]Entry{
	"/keyorix.v1.BreakGlassService/ActivateBreakGlass":        {Emergency, ""},
	"/keyorix.v1.BreakGlassService/RevokeBreakGlass":          {Emergency, ""},
	"/keyorix.v1.BreakGlassService/ListBreakGlassActivations": {Normal, reasonRead},
	"/keyorix.v1.ConnectService/DeleteRefGrant":               {Narrowing, ""},
	"/keyorix.v1.DynamicSecretService/RevokeAllLeases":        {Narrowing, ""},
	"/keyorix.v1.DynamicSecretService/RevokeLease":            {Narrowing, ""},
	"/keyorix.v1.GroupService/DeleteGroup":                    {Narrowing, ""},
	"/keyorix.v1.GroupService/RemoveGroupMember":              {Narrowing, ""},
	"/keyorix.v1.MachineIdentityService/RevokeMachineToken":   {Narrowing, ""},
	"/keyorix.v1.ProjectService/DeleteProject":                {Normal, reasonDeleteData},
	"/keyorix.v1.RoleService/DeleteRole":                      {Narrowing, ""},
	"/keyorix.v1.RoleService/RemoveRole":                      {Narrowing, ""},
	"/keyorix.v1.SecretService/DeleteSecret":                  {Normal, reasonDeleteData},
	"/keyorix.v1.SecretService/RevokeSecretACL":               {Narrowing, ""},
	"/keyorix.v1.ShareService/RevokeShare":                    {Narrowing, ""},
	"/keyorix.v1.UserService/DeleteUser":                      {Narrowing, ""},
}
