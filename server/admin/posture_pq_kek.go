package admin

import (
	"github.com/keyorixhq/keyorix/internal/config"
)

// azureKMSQuantumWarning is the posture line for an Azure Key Vault KEK wrap
// (docs/design/pq-key-wrapping.md Q4, ADR-143). It is a warning, not a
// deviation: the provider is supported and the exit code does not change.
const azureKMSQuantumWarning = "encryption.key_provider azure-kms wraps the KEK with an RSA Key Vault key (RSA-OAEP-256), " +
	"which is not quantum-resistant: a copy of the wrapped KEK, including one inside a backup, could be unwrapped once RSA falls " +
	"(harvest now, decrypt later). The crypto inventory lists it as quantum-vulnerable; aws-kms and gcp-kms wrap with symmetric keys"

// collectPQKEKWrapPosture warns when encryption is on and the primary key
// provider or any fallback is azure-kms, the one provider whose KEK wrap is
// classical public-key cryptography.
func collectPQKEKWrapPosture(cfg *config.Config, report *postureReport) {
	enc := cfg.Storage.Encryption
	if !enc.Enabled {
		return
	}
	providers := append([]config.KeyProviderConfig{enc.KeyProvider}, enc.KeyProvider.Fallbacks...)
	for _, p := range providers {
		if p.Type == "azure-kms" {
			report.warn(azureKMSQuantumWarning)
			return
		}
	}
}
