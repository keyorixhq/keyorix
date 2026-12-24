package siem

import (
	"encoding/json"
	"testing"

	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// A v3 row's hash covers hash_version and machine_identity_id, so the SIEM copy
// carries both; a legacy row (both NULL) leaves the keys out.
func TestToPayload_CarriesV3HashInputs(t *testing.T) {
	ev := sampleEvent()
	v, mid := int16(3), uint(9)
	ev.HashVersion, ev.MachineIdentityID = &v, &mid
	body, err := json.Marshal(toPayload(ev))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got["hash_version"] != float64(3) || got["machine_identity_id"] != float64(9) {
		t.Errorf("v3 hash inputs missing from the SIEM payload: %s", body)
	}

	legacy, err := json.Marshal(toPayload(&models.AuditEvent{ID: 1, EventType: "secret.read"}))
	if err != nil {
		t.Fatal(err)
	}
	var lg map[string]any
	if err := json.Unmarshal(legacy, &lg); err != nil {
		t.Fatal(err)
	}
	if _, ok := lg["hash_version"]; ok {
		t.Errorf("legacy row must omit hash_version: %s", legacy)
	}
	if _, ok := lg["machine_identity_id"]; ok {
		t.Errorf("legacy row must omit machine_identity_id: %s", legacy)
	}
}
