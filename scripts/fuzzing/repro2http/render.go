package repro2http

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v4"
)

// ID is the stable artefact id: derived from the reproducer's sha256 only.
func (o *Sanitised) ID() string {
	n := o.Source.SHA256
	if len(n) > 12 {
		n = n[:12]
	}
	return "kx-repro-" + n
}

type nucleiTemplate struct {
	ID   string       `yaml:"id"`
	Info nucleiInfo   `yaml:"info"`
	HTTP []nucleiHTTP `yaml:"http"`
}

type nucleiInfo struct {
	Name        string         `yaml:"name"`
	Author      string         `yaml:"author"`
	Severity    string         `yaml:"severity"`
	Description string         `yaml:"description"`
	Tags        string         `yaml:"tags"`
	Metadata    map[string]any `yaml:"metadata"`
}

type nucleiHTTP struct {
	Raw               []string        `yaml:"raw"`
	MatchersCondition string          `yaml:"matchers-condition"`
	Matchers          []nucleiMatcher `yaml:"matchers"`
}

type nucleiMatcher struct {
	Type     string   `yaml:"type"`
	Part     string   `yaml:"part,omitempty"`
	Negative bool     `yaml:"negative,omitempty"`
	Words    []string `yaml:"words,omitempty"`
	DSL      []string `yaml:"dsl,omitempty"`
}

// rawRequest is the request as text with the target left to the tool: the Host
// line is the tool's own built-in, never a host of ours.
func (o *Sanitised) rawRequest(host, eol string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1%s", o.Method, o.Target, eol)
	fmt.Fprintf(&b, "Host: %s%s", host, eol)
	for _, h := range o.Header {
		fmt.Fprintf(&b, "%s: %s%s", h.Name, h.Value, eol)
	}
	if o.Body != "" {
		fmt.Fprintf(&b, "Content-Length: %d%s", len(o.Body), eol)
	}
	b.WriteString(eol)
	b.WriteString(o.Body)
	return b.String()
}

// Nuclei renders the nuclei template: a status-class matcher for the fixed
// behaviour and, when the reproducer has a forbidden effect, a negative word
// matcher on the response (headers and body) for it.
func (o *Sanitised) Nuclei() ([]byte, error) {
	if o.ExpectClass < 2 || o.ExpectClass > 5 {
		return nil, fmt.Errorf("%s: no expected status class", o.ID())
	}
	ms := []nucleiMatcher{{
		Type: "dsl",
		DSL:  []string{fmt.Sprintf("status_code >= %d && status_code < %d", o.ExpectClass*100, o.ExpectClass*100+100)},
	}}
	if len(o.Forbid) > 0 {
		ms = append(ms, nucleiMatcher{Type: "word", Part: "all", Negative: true, Words: o.Forbid})
	}
	vars := make([]string, len(o.Classes))
	for i, c := range o.Classes {
		vars[i] = string(c)
	}
	t := nucleiTemplate{
		ID: o.ID(),
		Info: nucleiInfo{
			Name:        "internal regression request " + o.ID(),
			Author:      "keyorix",
			Severity:    "info",
			Description: "Internal. One committed reproducer request, sanitised. Supply a value for each variable in metadata.variables with -var <name>=<value>; the target is the tool's own.",
			Tags:        "internal,regression,repro2http",
			Metadata: map[string]any{
				"internal":      true,
				"source_path":   o.Source.Path,
				"source_sha256": o.Source.SHA256,
				"target":        o.Source.Target,
				"variables":     vars,
			},
		},
		HTTP: []nucleiHTTP{{
			Raw:               []string{o.rawRequest("{{Hostname}}", "\n")},
			MatchersCondition: "and",
			Matchers:          ms,
		}},
	}
	b, err := yaml.Marshal(t)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// ZAP renders the request as a raw HTTP message (CRLF line ends), the form ZAP's
// request editor and its message importers read. The host is the marker
// {{host_pat}}: the owner substitutes the target before sending.
func (o *Sanitised) ZAP() []byte {
	return []byte(o.rawRequest(ClassHost.Marker(), "\r\n"))
}

// SelfProof sanitises a request that carries planted secrets in every form the
// sanitiser handles and fails if any survives in either artefact. Generation of
// artefacts for real reproducers is gated on it, so a broken sanitiser writes
// nothing. The planted values are fixed fakes.
func SelfProof() error {
	const tok, key = "PLANTED-token-selfproof-0001", "PLANTED-key-selfproof-0002"
	s := &Sanitiser{Secrets: map[string]Class{tok: ClassToken, key: ClassKey}}
	h := map[string][]string{"Authorization": {"Bearer " + tok}}
	out, err := s.Sanitise(Request{
		Source: Source{SHA256: strings.Repeat("0", 64)}, Method: "POST",
		Target: "/proof?k=" + key, Header: h, ExpectClass: 4,
		Body: []byte(`{"value":"` + key + `","who":"planted.person@proof.example"}`),
	})
	if err != nil {
		return fmt.Errorf("sanitiser self-proof: %w", err)
	}
	nuc, err := out.Nuclei()
	if err != nil {
		return err
	}
	text := string(nuc) + string(out.ZAP())
	for _, v := range []string{tok, key, "planted.person@proof.example", "PLANTED"} {
		if strings.Contains(text, v) {
			return fmt.Errorf("sanitiser self-proof: a planted value survived")
		}
	}
	return nil
}

// WriteArtefacts writes <id>.yaml (nuclei) and <id>.http (ZAP) into dir, after
// SelfProof passed. It returns the written file names.
func WriteArtefacts(dir string, o *Sanitised) ([]string, error) {
	if err := SelfProof(); err != nil {
		return nil, err
	}
	nuc, err := o.Nuclei()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- template output directory for sanitised reproducers, no secret material
		return nil, err
	}
	names := []string{o.ID() + ".yaml", o.ID() + ".http"}
	if err := os.WriteFile(filepath.Join(dir, names[0]), nuc, 0o644); err != nil { // #nosec G306 -- sanitised template meant to be shared and committed, not secret
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, names[1]), o.ZAP(), 0o644); err != nil { // #nosec G306 -- sanitised request meant to be shared and committed, not secret
		return nil, err
	}
	return names, nil
}
