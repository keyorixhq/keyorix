// config_posture_gen_test.go -- KPOSTURE-1: configuration generator.
//
// genConfigMap builds a YAML-shaped map from the REAL config structs by
// reflection over `yaml` tags (internal/config.Config), so a key added to the
// config appears in the generated space without a edit here. The choice of
// keys and values comes from a byte stream (deterministic: an exhausted stream
// reads as zeros), so the same generator serves a seeded table test and a fuzz
// target.
//
// What it does NOT generate: values whose validity depends on files that exist
// (cert/key/DEK/salt contents), cross-field arithmetic beyond what the value
// pools hit by chance, and Postgres-only settings that need a live server.
package http

import (
	"reflect"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
)

type byteSrc struct {
	b []byte
	i int
}

func (s *byteSrc) next() byte {
	if s.i >= len(s.b) {
		return 0
	}
	v := s.b[s.i]
	s.i++
	return v
}

func (s *byteSrc) pick(n int) int { return int(s.next()) % n }

var genStrings = []string{
	"", "*", "x", "local", "sqlite", "production", "development", "strict",
	"https://app.example.com", "http://app.example.com", "https://*", "0.0.0.0", "127.0.0.1",
	"10.0.0.0/8", "TLS_RC4_128_SHA", "../escape", "${HOME}", "${UNSET_POSTURE_VAR:-https://d.example}",
	"en", "enabled", "disabled", "true", "false", strings.Repeat("a", 64),
}
var genInts = []int64{0, 1, -1, 8080, 65535, 65536, 1 << 20, 300}
var genDurations = []string{"0s", "1s", "-1s", "24h", "bogus", ""}

var durationType = reflect.TypeOf(time.Duration(0))

// genBase is the minimal accepted configuration every generated one overlays,
// so a useful fraction of generated configurations survives Validate.
func genBase() map[string]any {
	return map[string]any{
		"storage": map[string]any{"type": "local", "database": map[string]any{"path": "posture.db"}},
		"locale":  map[string]any{"language": "en", "fallback_language": "en"},
		"server":  map[string]any{"http": map[string]any{"enabled": true, "port": "8080"}},
	}
}

func yamlName(f reflect.StructField) (string, bool) {
	tag := f.Tag.Get("yaml")
	if tag == "-" || !f.IsExported() {
		return "", false
	}
	name, opts, _ := strings.Cut(tag, ",")
	if strings.Contains(opts, "inline") {
		return "", false
	}
	if name == "" {
		name = strings.ToLower(f.Name)
	}
	return name, true
}

// genValue produces a value for type t; ok=false means "leave the key out".
func genValue(t reflect.Type, src *byteSrc, depth int) (any, bool) {
	if depth > 6 {
		return nil, false
	}
	if t == durationType {
		return genDurations[src.pick(len(genDurations))], true
	}
	switch t.Kind() {
	case reflect.Pointer:
		return genValue(t.Elem(), src, depth)
	case reflect.Bool:
		return src.next()&1 == 1, true
	case reflect.String:
		return genStrings[src.pick(len(genStrings))], true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return genInts[src.pick(len(genInts))], true
	case reflect.Float32, reflect.Float64:
		return []float64{0, 0.5, -1}[src.pick(3)], true
	case reflect.Slice:
		n := src.pick(3)
		out := make([]any, 0, n)
		for range n {
			if v, ok := genValue(t.Elem(), src, depth+1); ok {
				out = append(out, v)
			}
		}
		return out, true
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return nil, false
		}
		v, ok := genValue(t.Elem(), src, depth+1)
		if !ok {
			return nil, false
		}
		return map[string]any{genStrings[src.pick(len(genStrings))]: v}, true
	case reflect.Struct:
		return genStruct(t, src, depth+1, 4), true
	}
	return nil, false
}

// genStruct includes each field with probability 1/oneIn.
func genStruct(t reflect.Type, src *byteSrc, depth, oneIn int) map[string]any {
	m := map[string]any{}
	for i := range t.NumField() {
		f := t.Field(i)
		name, ok := yamlName(f)
		if !ok {
			continue
		}
		if src.pick(oneIn) != 0 {
			continue
		}
		if v, ok := genValue(f.Type, src, depth); ok {
			m[name] = v
		}
	}
	return m
}

// genConfigMap overlays a random subset of every key in config.Config onto
// genBase. The first byte selects how dense the overlay is.
func genConfigMap(src *byteSrc) map[string]any {
	density := 6 + src.pick(20) // 1 in 6 .. 1 in 25 keys per level
	over := genStruct(reflect.TypeOf(config.Config{}), src, 0, density)
	return mergeMaps(genBase(), over)
}

func mergeMaps(base, over map[string]any) map[string]any {
	for k, v := range over {
		bm, bok := base[k].(map[string]any)
		om, ook := v.(map[string]any)
		if bok && ook {
			base[k] = mergeMaps(bm, om)
			continue
		}
		base[k] = v
	}
	return base
}

// genEnv picks fixed-name secret variables to set, sometimes both the
// variable and its _FILE twin (a conflict the loader must refuse).
func genEnv(src *byteSrc) (env map[string]string, conflict bool) {
	env = map[string]string{}
	for _, n := range config.SecretEnvVars {
		if src.pick(10) == 0 {
			env[n] = "posture-secret-" + n
		}
	}
	// One configuration in eight also sets a _FILE twin of one variable.
	if src.pick(8) == 0 {
		n := config.SecretEnvVars[src.pick(len(config.SecretEnvVars))]
		env[n] = "posture-secret-" + n
		env[n+"_FILE"] = "/nonexistent/posture-secret-file"
		conflict = true
	}
	return env, conflict
}
