package config

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"

	yaml "go.yaml.in/yaml/v4"
)

// unknownFieldRE matches the YAML library's strict-decode message for a key the
// target struct has no field for: "field webauthn not found in type config.SecurityConfig".
var unknownFieldRE = regexp.MustCompile(`field (\S+) not found in type ([\w.]+)`)

// The YAML library's messages that quote an anchor or alias name. The name can contain a
// single quote (the scanner allows it), so the patterns are anchored on the fixed text around
// the name and match greedily to it, not up to the first quote.
var (
	unknownAnchorRE = regexp.MustCompile(`unknown anchor '.*' referenced`)
	selfAnchorRE    = regexp.MustCompile(`anchor '.*' value contains itself`)
)

// describeUnknownKeys rewrites the YAML library's "field X not found in type
// config.SomeGoType" into the YAML section an operator writes ("unknown key "X"
// under security"), keeping the "line N:" prefix (BOOT-REFUSALS-1 item 5: the Go
// type name made the operator guess which section was meant). Any other error, and
// any type this config does not reach, is returned unchanged.
func describeUnknownKeys(err error) error {
	le, ok := errors.AsType[*yaml.LoadErrors](err)
	if !ok {
		return err
	}
	sections := yamlSections()
	out := make([]*yaml.LoadError, len(le.Errors))
	changed := false
	for i, e := range le.Errors {
		// Built fresh, not copied: a copy keeps the library's unexported cause, which holds the
		// original "field X not found in type config.T" text one Unwrap below the rewritten one.
		msg := unknownFieldRE.ReplaceAllStringFunc(e.Message, func(m string) string {
			sm := unknownFieldRE.FindStringSubmatch(m)
			paths := sections[sm[2]]
			if len(paths) == 0 {
				return m
			}
			changed = true
			where := "at the top level of the file"
			if paths[0] != "" {
				where = "under " + strings.Join(paths, " or ")
			}
			return fmt.Sprintf("unknown key %q %s (check its spelling and section in docs/CONFIGURATION.md)", sm[1], where)
		})
		out[i] = rebuiltLoadError(e, msg)
	}
	if !changed {
		return err
	}
	return &yaml.LoadErrors{Errors: out}
}

var (
	yamlSectionsOnce sync.Once
	yamlSectionsMap  map[string][]string
)

// yamlSections maps each struct type reachable from Config (by its reflect name,
// e.g. "config.SecurityConfig") to the dotted YAML paths it is decoded at, sorted
// ("" is the top level). A slice of structs is written "path[]", a map of structs
// "path.<name>". Derived from the yaml tags, so it cannot drift from the struct.
func yamlSections() map[string][]string {
	yamlSectionsOnce.Do(func() {
		yamlSectionsMap = map[string][]string{}
		walkYAMLSections(reflect.TypeFor[Config](), "", nil)
		for k := range yamlSectionsMap {
			slices.Sort(yamlSectionsMap[k])
			yamlSectionsMap[k] = slices.Compact(yamlSectionsMap[k])
		}
	})
	return yamlSectionsMap
}

func walkYAMLSections(t reflect.Type, path string, stack []reflect.Type) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || slices.Contains(stack, t) {
		return // a recursive type (key_provider.fallbacks) is recorded at its first path only
	}
	yamlSectionsMap[t.String()] = append(yamlSectionsMap[t.String()], path)
	walkYAMLFields(t, path, append(stack, t))
}

// walkYAMLFields walks t's fields at path; an inlined struct's fields share it.
func walkYAMLFields(t reflect.Type, path string, stack []reflect.Type) {
	for f := range t.Fields() {
		if !f.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if name == "-" {
			continue
		}
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		if strings.Contains(opts, "inline") && ft.Kind() == reflect.Struct {
			walkYAMLFields(ft, path, stack)
			continue
		}
		if name == "" {
			name = strings.ToLower(f.Name)
		}
		child := name
		if path != "" {
			child = path + "." + name
		}
	unwrap:
		for {
			switch ft.Kind() {
			case reflect.Pointer:
			case reflect.Slice, reflect.Array:
				child += "[]"
			case reflect.Map:
				child += ".<name>"
			default:
				break unwrap
			}
			ft = ft.Elem()
		}
		walkYAMLSections(ft, child, stack)
	}
}

// yamlAliasError is a YAML error whose text no longer quotes an anchor, alias name, scalar or
// tag. Unwrap returns nil or an error that was itself built without the value: the library's
// original keeps the quoted text, so it must not stay reachable through errors.Unwrap. Only
// redactConstructValues sets cause, and only to a rebuiltLoadError, which has no cause itself.
type yamlAliasError struct {
	msg   string
	cause error
}

func (e *yamlAliasError) Error() string { return e.msg }
func (e *yamlAliasError) Unwrap() error { return e.cause }

// redactAnchorNames keeps a config value out of the load error. A plain YAML scalar that
// starts with '*' is an alias, so `password: *Hunter2xyz` fails with "unknown anchor
// 'Hunter2xyz' referenced", which put the secret (minus the '*') into the text the operator's
// log receives (fuzz-corpus FuzzConfigLoadValidate, 2026-11-28). The line number stays, and the
// text tells the operator how to fix it: quote the value.
func redactAnchorNames(err error) error {
	if err == nil {
		return err
	}
	text := err.Error()
	msg := unknownAnchorRE.ReplaceAllString(text, "unknown anchor (a value that starts with '*' is a YAML alias; quote it)")
	msg = selfAnchorRE.ReplaceAllString(msg, "anchor value contains itself")
	if msg == text {
		return err
	}
	return &yamlAliasError{msg: msg}
}

// standardYAMLTags are the tags the library resolves itself. Any other tag, including one
// written with the "!!" handle (`!!Hunter2`) or with escapes (`!Hunter2%20x`), is text the
// operator typed and can be a secret.
var standardYAMLTags = map[string]bool{
	"!!str": true, "!!int": true, "!!bool": true, "!!float": true, "!!null": true,
	"!!binary": true, "!!timestamp": true, "!!map": true, "!!seq": true, "!!merge": true, "!!set": true, "!!omap": true,
}

// redactConstructMessage rewrites one library message of the form
// "cannot construct <tag> `<value>` into <type>" or "... as a <!!type>" so that neither the
// value nor a custom tag is in it. The tag and value are not parsed with a pattern: the fixed
// words around them are, using the LAST "` into " / "` as a ", so a value or tag holding a
// backtick, a space, or the word "into" cannot end the match early. Any other message is
// returned as is.
func redactConstructMessage(msg string) string {
	const head = "cannot construct "
	if !strings.HasPrefix(msg, head) {
		return msg
	}
	rest := msg[len(head):]
	cut, sep := strings.LastIndex(rest, "` into "), " into "
	if as := strings.LastIndex(rest, "` as a "); as > cut {
		cut, sep = as, " as a "
	}
	if cut < 0 {
		// "cannot construct !!seq into string": no value is quoted, but the tag could be custom.
		if tag, _, ok := strings.Cut(rest, " "); ok && standardYAMLTags[tag] && !strings.Contains(rest, "`") {
			return msg
		}
		return head + "a value that is not shown"
	}
	tag, _, _ := strings.Cut(rest, " ")
	if !standardYAMLTags[tag] {
		tag = "a custom tag"
	}
	return head + tag + " value (not shown)" + sep + rest[cut+len("` ")+len(sep)-1:]
}

// redactConstructValues keeps the document's scalars and custom tags out of the load error.
// It builds each redacted LoadError fresh, with no cause: the library keeps the original
// "cannot construct ... `<value>` ..." error in an unexported field that errors.Unwrap returns,
// so a copy of the struct would still hand the value out one level down. The line number and
// field type stay, and errors.As still finds the library types (FuzzConfigLoadValidate I4,
// 2026-11-29).
func redactConstructValues(err error) error {
	if err == nil {
		return nil
	}
	if le, ok := errors.AsType[*yaml.LoadErrors](err); ok {
		out := make([]*yaml.LoadError, len(le.Errors))
		for i, e := range le.Errors {
			out[i] = rebuiltLoadError(e, redactConstructMessage(e.Message))
		}
		return &yaml.LoadErrors{Errors: out}
	}
	if e, ok := errors.AsType[*yaml.LoadError](err); ok {
		ne := rebuiltLoadError(e, redactConstructMessage(e.Message))
		// The library's "yaml: " prefix comes from an unexported formatter that a fresh
		// LoadError lacks, so take the text from a copy and keep the clean error as the cause.
		cp := *e
		cp.Message = ne.Message
		return &yamlAliasError{msg: cp.Error(), cause: ne}
	}
	return err
}

// rebuiltLoadError returns e's position and context with message msg and no cause. It is built
// even when msg equals e.Message: the library's own error keeps the original in an unexported
// cause that errors.Unwrap returns, so "nothing to redact" is decided on the text, but the
// chain never carries the library's object.
func rebuiltLoadError(e *yaml.LoadError, msg string) *yaml.LoadError {
	ne := yaml.NewLoadError(e.Stage, msg, e.Mark, nil)
	ne.ContextMark, ne.ContextMsg = e.ContextMark, e.ContextMsg
	return ne
}

// redactYAMLValues is the one call every config parse error goes through before it is wrapped.
func redactYAMLValues(err error) error {
	return redactAnchorNames(redactConstructValues(err))
}
