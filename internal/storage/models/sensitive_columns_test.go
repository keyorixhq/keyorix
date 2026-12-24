package models_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// sensitiveColumnCandidate matches the field names TestSensitiveColumnRegistryIsComplete
// requires to be classified: hashes, ciphertexts and their metadata, tokens,
// passwords, DSNs and keys. The list was established by walking every
// string/[]byte/models.JSON field of storage.AllModels() with a wider pattern and
// keeping the suffixes under which a secret actually sits.
var sensitiveColumnCandidate = regexp.MustCompile(`(Hash|Enc|Meta|Metadata|Secret|Token|Password|DSN|Nonce|Seed|Salt|Key|Verifier)$|^Encrypted`)

// notSensitiveColumns are candidate fields that hold no secret, with the reason.
var notSensitiveColumns = map[string]string{
	"AuditEvent.PrevHash":               "audit hash chain: integrity data, verified by anyone holding the log",
	"AuditEvent.EntryHash":              "audit hash chain: integrity data, verified by anyone holding the log",
	"AuditCheckpoint.HeadHash":          "public chain head served by the checkpoint API",
	"AuditCheckpoint.AnchorToken":       "RFC 3161 timestamp token: a public proof, served by the checkpoint API",
	"SSOLoginState.Nonce":               "OIDC nonce: sent to the IdP in the authorization URL and echoed in the id_token",
	"SecretNode.Metadata":               "operator-supplied secret metadata (labels), not the secret value",
	"SecretMetadataHistory.OldMetadata": "history of SecretNode.Metadata",
	"SecretMetadataHistory.NewMetadata": "history of SecretNode.Metadata",
	"ExternalIdentity.Metadata":         "IdP profile metadata; no production code writes it",
	"Setting.Key":                       "setting name",
	"SystemMetadata.Key":                "metadata entry name",
}

func columnKey(model any, field string) string {
	return reflect.TypeOf(model).Elem().Name() + "." + field
}

// candidateFields returns the candidate fields of a model struct, embedded
// structs included.
func candidateFields(rt reflect.Type) []string {
	var out []string
	for f := range rt.Fields() {
		if f.Anonymous && f.Type.Kind() == reflect.Struct {
			out = append(out, candidateFields(f.Type)...)
			continue
		}
		k := f.Type.Kind()
		textual := k == reflect.String || (k == reflect.Slice && f.Type.Elem().Kind() == reflect.Uint8)
		if textual && sensitiveColumnCandidate.MatchString(f.Name) {
			out = append(out, f.Name)
		}
	}
	return out
}

// TestSensitiveColumnsAreNotJSONSerialized (F18, FABLE-INFOSEC-DATA-1): every
// registered sensitive field, set to a sentinel, stays out of the model's JSON,
// both as a value and as a key.
func TestSensitiveColumnsAreNotJSONSerialized(t *testing.T) {
	for _, c := range models.SensitiveColumns() {
		t.Run(columnKey(c.Model, c.Field), func(t *testing.T) {
			v := reflect.New(reflect.TypeOf(c.Model).Elem())
			f := v.Elem().FieldByName(c.Field)
			if !f.IsValid() {
				t.Fatalf("registry names %s, which does not exist", columnKey(c.Model, c.Field))
			}
			sentinel := "SENTINEL-" + c.Field
			switch {
			case f.Kind() == reflect.String:
				f.SetString(sentinel)
			case f.Kind() == reflect.Slice && f.Type().Elem().Kind() == reflect.Uint8:
				f.SetBytes([]byte(fmt.Sprintf("%q", sentinel))) // valid JSON for models.JSON
			default:
				t.Fatalf("%s is a %s; the guard handles string and []byte", columnKey(c.Model, c.Field), f.Type())
			}
			b, err := json.Marshal(v.Interface())
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			for _, s := range []string{sentinel, `"` + c.Field + `"`} {
				if strings.Contains(string(b), s) {
					t.Errorf("marshalled JSON must not contain %s, got: %s", s, b)
				}
			}
		})
	}
}

// TestSensitiveColumnRegistryIsComplete: every candidate field of every table
// model is either in models.SensitiveColumns() or in notSensitiveColumns, and
// neither list names a field that no longer exists or is no longer a candidate.
func TestSensitiveColumnRegistryIsComplete(t *testing.T) {
	registered := map[string]bool{}
	for _, c := range models.SensitiveColumns() {
		registered[columnKey(c.Model, c.Field)] = true
	}
	candidates := map[string]bool{}
	for _, m := range storage.AllModels() {
		for _, f := range candidateFields(reflect.TypeOf(m).Elem()) {
			k := columnKey(m, f)
			candidates[k] = true
			if !registered[k] && notSensitiveColumns[k] == "" {
				t.Errorf("%s looks secret-bearing: add it to models.SensitiveColumns() (and tag it json:\"-\") or to notSensitiveColumns with the reason", k)
			}
		}
	}
	for k := range notSensitiveColumns {
		if !candidates[k] {
			t.Errorf("notSensitiveColumns names %s, which is not a candidate field of a table model", k)
		}
	}
	for k := range registered {
		if !candidates[k] {
			t.Errorf("models.SensitiveColumns() names %s, which is not a candidate field of a table model", k)
		}
	}
}
