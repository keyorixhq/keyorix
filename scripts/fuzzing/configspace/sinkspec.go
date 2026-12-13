package configspace

import "github.com/keyorixhq/keyorix/internal/fuzzutil/sinkspec"

// StorageTypeSinkSpec declares the values config.Load/Validate accepts in
// storage.type for a server config: the model's `valid` and `empty` (defaulted)
// values, which TestStorageTypeSinkSpecAgreesWithLoader checks against the real
// loader. KFZ-2026-167: a value outside this list (the canary typed into the
// enum) is invalid input, so a refusal that repeats it is an expected rejection.
// The declaration is NOT consulted by the I4 leak verdict (i4Leak): whether
// the product should echo a rejected enum value is an open product question.
func StorageTypeSinkSpec(m *Model) sinkspec.Spec {
	var allowed []string
	if p := m.Param("storage.type"); p != nil {
		for _, v := range p.Values {
			s, ok := v.V.(string)
			if !ok || v.Absent || (v.Class != "valid" && v.Class != "empty") {
				continue
			}
			allowed = append(allowed, s)
		}
	}
	return sinkspec.Spec{Sink: "config.Load storage.type", Enums: map[string][]string{"storage.type": allowed}}
}
