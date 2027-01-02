package main

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// runBootstrap prepares one freshly installed server: first admin, secret pool,
// machine identities with project_developer and one token each. The same
// calls as scripts/bench/prepilot/kxbench, over TLS and with several tokens,
// so the per-principal rate limit stays at its shipped default.
func runBootstrap(args []string) error {
	fs := flag.NewFlagSet("bootstrap", flag.ExitOnError)
	name := fs.String("name", "server", "target name used in file names and the report")
	base := fs.String("base", "", "server base URL, https://host:port")
	caFile := fs.String("ca", "", "the server's certificate (certs/server.crt from admin init)")
	statePath := fs.String("state", "", "state file to write (mode 0600)")
	tlsName := fs.String("tls-name", "", "certificate name to verify instead of the URL host (e.g. localhost)")
	stateBase := fs.String("state-base", "", "base URL the generator will use, written to the state (default -base)")
	nSecrets := fs.Int("secrets", 200, "secrets in the pool")
	nMachines := fs.Int("machines", 8, "machine identities, one token each")
	_ = fs.Parse(args)
	if *base == "" || *caFile == "" || *statePath == "" {
		return errors.New("-base, -ca and -state are required")
	}
	adminPass, bootTok := os.Getenv("KXS_ADMIN_PASSWORD"), os.Getenv("KXS_BOOTSTRAP_TOKEN")
	if adminPass == "" || bootTok == "" {
		return errors.New("KXS_ADMIN_PASSWORD and KXS_BOOTSTRAP_TOKEN must be set (install.sh generates them)")
	}
	keep, _, err := clients(*caFile, *tlsName, 60*time.Second, nil)
	if err != nil {
		return err
	}
	a := &api{base: strings.TrimRight(*base, "/"), client: keep}
	const user = "soakadmin"
	logf("bootstrap %s: system init", *name)
	if err := a.call("POST", "/system/init", map[string]string{
		"username": user, "email": user + "@example.invalid", "password": adminPass,
		"display_name": "Soak Admin", "bootstrap_token": bootTok,
	}, nil); err != nil {
		return err
	}
	if a.token, err = a.login(user, adminPass); err != nil {
		return err
	}
	var projects struct {
		Projects []struct {
			ID int64 `json:"id"`
		} `json:"projects"`
	}
	if err := a.call("GET", "/api/v1/projects", nil, &projects); err != nil {
		return err
	}
	if len(projects.Projects) == 0 {
		return errors.New("no project after init")
	}
	pid := projects.Projects[0].ID
	var envs struct {
		Environments []struct {
			ID int64 `json:"id"`
		} `json:"environments"`
	}
	if err := a.call("GET", fmt.Sprintf("/api/v1/environments?project_id=%d", pid), nil, &envs); err != nil {
		return err
	}
	if len(envs.Environments) == 0 {
		return errors.New("no environment in the default project")
	}
	eid := envs.Environments[0].ID

	st := state{Name: *name, BaseURL: cmp.Or(strings.TrimRight(*stateBase, "/"), a.base), CAFile: *caFile, TLSName: *tlsName, AdminUser: user, AdminPassword: adminPass, ProjectID: pid, EnvID: eid}
	logf("bootstrap %s: %d secrets", *name, *nSecrets)
	for i := range *nSecrets {
		v := "seed-" + randHex(12)
		var s struct {
			ID int64 `json:"id"`
		}
		body := map[string]any{"name": fmt.Sprintf("soak-pool-%05d", i), "value": v, "type": "generic", "project_id": pid, "environment_id": eid}
		if err := a.call("POST", "/api/v1/secrets", body, &s); err != nil {
			return err
		}
		st.Pool = append(st.Pool, poolSecret{ID: s.ID, Value: v})
	}
	roleID, err := roleByName(a, "project_developer")
	if err != nil {
		return err
	}
	logf("bootstrap %s: %d machine identities", *name, *nMachines)
	for i := range *nMachines {
		var mi struct {
			MachineIdentity struct {
				ID int64 `json:"id"`
			} `json:"machine_identity"`
		}
		if err := a.call("POST", fmt.Sprintf("/api/v1/projects/%d/machine-identities", pid),
			map[string]string{"name": fmt.Sprintf("soak-client-%02d", i), "identity_type": "ci"}, &mi); err != nil {
			return err
		}
		if err := a.call("POST", fmt.Sprintf("/api/v1/projects/%d/machine-identities/%d/roles", pid, mi.MachineIdentity.ID),
			map[string]int64{"role_id": roleID}, nil); err != nil {
			return err
		}
		var tok struct {
			Token string `json:"token"`
		}
		// 30 days outlasts the 14-day run; set explicitly rather than relying on the default.
		if err := a.call("POST", fmt.Sprintf("/api/v1/projects/%d/machine-identities/%d/tokens", pid, mi.MachineIdentity.ID),
			map[string]any{"name": "soak-token", "expires_in_days": 30}, &tok); err != nil {
			return err
		}
		if tok.Token == "" {
			return errors.New("machine token issue returned no token")
		}
		st.MachineTokens = append(st.MachineTokens, tok.Token)
	}
	b, _ := json.MarshalIndent(st, "", " ")
	tmp := *statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, *statePath); err != nil {
		return err
	}
	logf("bootstrap %s: done, state in %s", *name, *statePath)
	return nil
}

func roleByName(a *api, name string) (int64, error) {
	var roles struct {
		Roles []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"roles"`
	}
	if err := a.call("GET", "/api/v1/roles", nil, &roles); err != nil {
		return 0, err
	}
	for _, r := range roles.Roles {
		if r.Name == name {
			return r.ID, nil
		}
	}
	return 0, fmt.Errorf("role %s not found", name)
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand.Read does not fail on supported platforms
	}
	return hex.EncodeToString(b)
}
