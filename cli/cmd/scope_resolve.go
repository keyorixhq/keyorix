package cmd

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
)

// scopeRefHelp is the sentence every --project / --env flag that takes a name or an ID
// ends with, so the rule is stated the same way in every --help.
const scopeRefHelp = "a name or a numeric ID; a value made only of digits is taken as an ID"

// resolveProjectIDRef turns a --project value (a project name or its numeric ID) into the
// numeric ID. A value that is a positive integer is an ID and is used as-is, with no
// lookup (so a caller who only holds a grant on that project, and cannot list projects,
// keeps working; a project whose name is all digits is therefore reached by ID, never by
// that name). Anything else is a name, resolved by resolveProjectRef -- the one resolver
// `secret list`, `machine` and `project` use -- whose "not found" error already points at
// `keyorix project list`.
func resolveProjectIDRef(ctx context.Context, client *apiclient.ClientWithResponses, ref string) (int, error) {
	ref = strings.TrimSpace(ref)
	if n, ok := parseProjectID(ref); ok {
		return n, nil
	}
	_, id, err := resolveProjectRef(ctx, client, ref, false)
	return id, err
}

// resolveEnvIDRef turns a --env value (an environment name within the project, or its
// numeric ID) into the numeric ID. A positive integer is an ID and is used as-is; anything
// else is matched against the project's environments with matchEnvironmentIndex (exact
// name first, then a unique case-insensitive match; two names differing only in case are
// an error, never a guess). projectRef is only used to word the error.
func resolveEnvIDRef(ctx context.Context, client *apiclient.ClientWithResponses, projectID int, projectRef, ref string) (int, error) {
	ref = strings.TrimSpace(ref)
	if n, err := strconv.ParseUint(ref, 10, 31); err == nil && n > 0 {
		return int(n), nil
	}
	envs, err := listEnvironments(ctx, client, uint(projectID)) // #nosec G115 -- projectID is a positive int from parseProjectID or the server
	if err != nil {
		return 0, err
	}
	names := make([]*string, len(envs))
	for i := range envs {
		names[i] = &envs[i].Name
	}
	i, err := matchEnvironmentIndex(names, ref)
	if err != nil {
		return 0, fmt.Errorf("%w (run 'keyorix project environments %d' to see ids)", err, projectID)
	}
	if i < 0 {
		return 0, fmt.Errorf("environment %q not found in project %q — run 'keyorix project environments %d' to see ids", ref, projectRef, projectID)
	}
	return int(envs[i].ID), nil // #nosec G115 -- server-issued positive ID
}
