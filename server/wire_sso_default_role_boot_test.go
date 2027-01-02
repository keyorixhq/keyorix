package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/sqlitedialect"
)

// #6526, driven through the real binary: an auto-provisioning provider with an
// administrator-tier default_role does not start, whether the role is a
// canonical name (refused by cfg.Validate) or a custom role with the
// admin-bypass flag (refused by the wireSSODefaultRoleRefusal step, which reads
// the database). The same provider with auto_provision off starts.
func TestBoot_SSODefaultRoleAdminTier_RefusesToStart(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the server")
	}
	bin := buildServerBinary(t)

	withProvider := func(t *testing.T, e *edgeInstall, autoProvision bool, role string) {
		t.Helper()
		cfgPath := filepath.Join(e.dir, "keyorix.yaml")
		raw, err := os.ReadFile(cfgPath) //nolint:gosec // test path
		require.NoError(t, err)
		ap := "false"
		if autoProvision {
			ap = "true"
		}
		sso := "\nsso:\n  enabled: true\n  providers:\n    - name: corp\n      issuer: \"https://127.0.0.1:1\"\n" +
			"      client_id: kx-test\n      client_secret: throwaway-sso-secret\n" +
			"      redirect_url: \"http://127.0.0.1/auth/sso/corp/callback\"\n" +
			"      auto_provision: " + ap + "\n      default_role: " + role + "\n"
		require.NoError(t, os.WriteFile(cfgPath, append(raw, sso...), 0o600))
	}
	refused := func(t *testing.T, e *edgeInstall, wants ...string) {
		t.Helper()
		p := e.start("")
		t.Cleanup(func() { e.kill9(p) })
		select {
		case <-p.exited:
		case <-time.After(45 * time.Second):
			t.Fatalf("the server did not refuse to start:\n%s", e.logTail())
		}
		assert.False(t, p.cmd.ProcessState.Success(), "the refusal must exit non-zero")
		logged, err := os.ReadFile(e.log) //nolint:gosec // test path
		require.NoError(t, err)
		out := string(logged)
		for _, want := range append(wants, `sso provider "corp"`, "auto_provision is on", "system_viewer",
			"auto_provision: false", "grant administrator roles to named accounts explicitly") {
			assert.True(t, strings.Contains(out, want), "log does not contain %q:\n%s", want, e.logTail())
		}
		assert.NotContains(t, out, "throwaway-sso-secret")
	}

	t.Run("canonical admin name", func(t *testing.T) {
		e := newEdgeInstall(t, bin, true)
		withProvider(t, e, true, "system_admin")
		refused(t, e, "Configuration is invalid", "default_role system_admin is an administrator-tier role")
	})

	t.Run("custom role with the admin-bypass flag", func(t *testing.T) {
		e := newEdgeInstall(t, bin, true)
		cfg, err := config.Load(filepath.Join(e.dir, "keyorix.yaml"))
		require.NoError(t, err)
		dbPath := cfg.Storage.Database.Path
		if !filepath.IsAbs(dbPath) {
			dbPath = filepath.Join(e.dir, dbPath)
		}
		db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
		require.NoError(t, err)
		require.NoError(t, db.Create(&models.Role{Name: "ops-root", NameFolded: "ops-root",
			BypassesPermissionChecks: true, AssignableScope: models.RoleAssignableGlobal}).Error)
		sqlDB, err := db.DB()
		require.NoError(t, err)
		require.NoError(t, sqlDB.Close())
		withProvider(t, e, true, "ops-root")
		refused(t, e, "default_role ops-root is an administrator-tier role")
	})

	t.Run("auto_provision off starts", func(t *testing.T) {
		e := newEdgeInstall(t, bin, true)
		withProvider(t, e, false, "system_admin")
		p := e.start("")
		t.Cleanup(func() { e.kill9(p) })
		e.waitHealthy(p)
	})
}
