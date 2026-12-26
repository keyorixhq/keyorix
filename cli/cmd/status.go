package cmd

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/keyorixhq/keyorix/cli/internal/apiclient"
	"github.com/keyorixhq/keyorix/cli/internal/cliout"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the configured server, login state, and API version",
	Long: `status shows which server the CLI talks to and whether you are logged in. It parses
GET /health's response body and reports the server's API version (GET /api/v1/version) against the one this CLI
was built for, naming the side to update; it never refuses because of a version.

status also prints the credential file it reads: keyorix/credentials.yaml under the OS user
config directory (~/.config on Linux, ~/Library/Application Support on macOS). The file is
per OS user, so two installs on one account share it. On Linux, XDG_CONFIG_HOME moves it
(a separate login, ca_file and token per value); macOS ignores XDG_CONFIG_HOME, so use a
different HOME there.`,
	RunE: runStatus,
}

func runStatus(cmd *cobra.Command, args []string) error {
	store, err := resolveCredStore()
	if err != nil {
		return fmt.Errorf("resolve credential store: %w", err)
	}
	// Before the server lookup, so it is also shown when no server is configured yet.
	fmt.Printf("Credentials file: %s\n", store.Path())
	serverURL, token, err := resolveServerAndToken(store)
	if err != nil {
		return err
	}

	fmt.Printf("Server: %s\n", serverURL)
	if token != "" {
		fmt.Println("Logged in: yes")
	} else {
		fmt.Println("Logged in: no (KEYORIX_TOKEN/credentials file has a server but no token)")
	}

	ctx := context.Background()
	client, err := newAPIClient(serverURL, token)
	if err != nil {
		return fmt.Errorf("build client: %w", err)
	}

	healthResp, err := client.HealthCheckWithResponse(ctx)
	if err != nil {
		return fmt.Errorf("contact %s: %w", serverURL, err)
	}
	switch {
	case healthResp.StatusCode() == http.StatusOK && healthResp.JSON200 != nil && healthResp.JSON200.Status != nil:
		fmt.Printf("Health: %s\n", cliout.SanitizeForTerminal(*healthResp.JSON200.Status))
	case healthResp.StatusCode() == http.StatusOK && strings.TrimSpace(string(healthResp.Body)) == "healthy":
		// The bundled web tier (nginx, compose :8088 / Helm web service) answers
		// /health itself with a plain-text "healthy" instead of proxying the
		// backend's JSON. That only proves the proxy is up, so say so; the
		// version check below goes through /api/v1/ and fails if the backend is down.
		fmt.Println("Health: ok (web proxy; backend is verified by the version check below)")
	default:
		fmt.Printf("Health: unreachable or unexpected response (HTTP %d)\n", healthResp.StatusCode())
	}

	// This command reports the API version itself, so the transport's one-line notice is
	// not printed as well.
	apiclient.SuppressVersionNotice()
	serverAPI, predates, err := serverAPIVersion(ctx, client)
	switch {
	case err != nil:
		return err
	case predates:
		fmt.Println("Version: the server predates GET /api/v1/version, so it is older than this CLI: update the server")
	default:
		verdict, _ := apiVersionVerdict(serverAPI)
		fmt.Printf("Version: %s: %s\n", apiVersionDetail(serverAPI), verdict)
	}

	if token != "" {
		profileResp, err := client.GetAuthProfileWithResponse(ctx)
		if err == nil && profileResp.StatusCode() == http.StatusUnauthorized {
			fmt.Println("Warning: stored token was rejected by the server (HTTP 401) -- run \"keyorix login\" again")
		}
	}

	return nil
}
