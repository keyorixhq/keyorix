package admin

import (
	"fmt"

	yaml "go.yaml.in/yaml/v4"

	"github.com/keyorixhq/keyorix/configs"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/privateca"
)

// checkInitExportPath applies, at init, the rule the server applies at the first
// start: the root-key export may not be inside one of the server's own data
// directories, because it is the only copy of the root key and belongs off the box.
// The config init is about to write does not exist yet, so its paths come from the
// template (the same text generateAdminConfigFile renders); they are relative, so
// the data directories are the config file's, the working directory and the key
// directory beneath it, as the server sees them.
func checkInitExportPath(choice *certChoice, configPath string) error {
	if choice == nil || choice.Mode != config.CertSourcePrivateCA || choice.RootKey != config.CertRootKeyExport || choice.ExportPath == "" {
		return nil
	}
	var cfg config.Config
	if err := yaml.Unmarshal(configs.DefaultConfigTemplate, &cfg); err != nil {
		return fmt.Errorf("config template cannot be read to check --root-key-export-path: %w", err)
	}
	if err := privateca.CheckExportPath(choice.ExportPath, exportDataDirs(&cfg, configPath)); err != nil {
		return fmt.Errorf("--root-key-export-path refused, nothing was written: %w", err)
	}
	return nil
}
