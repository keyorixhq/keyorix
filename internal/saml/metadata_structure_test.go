package saml

import (
	"strings"
	"testing"
)

const metaRoot = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"></EntityDescriptor>`

func TestValidateMetadataStructure(t *testing.T) {
	ok := map[string]string{
		"plain":               metaRoot,
		"xml decl":            `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + metaRoot,
		"whitespace around":   "  \n" + metaRoot + "\n\t ",
		"comment before root": "<!-- idp -->" + metaRoot,
		"empty CDATA in root": `<a><![CDATA[]]></a>`,
		"utf-8 BOM":           "\xEF\xBB\xBF" + metaRoot,
	}
	for name, in := range ok {
		if err := validateMetadataStructure([]byte(in)); err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}
	bad := map[string]struct{ in, want string }{
		"text after root":          {metaRoot + "junk", "after the root"},
		"comment after root":       {metaRoot + "<!-- x -->", "after the root"},
		"PI after root":            {metaRoot + "<?pi x?>", "after the root"},
		"second root":              {metaRoot + metaRoot, "more than one"},
		"text before root":         {"junk" + metaRoot, "before the root"},
		"doctype":                  {`<!DOCTYPE EntityDescriptor [<!ENTITY e "x">]>` + metaRoot, "DOCTYPE"},
		"no root":                  {"<!-- only a comment -->", "no root"},
		"unmatched end after root": {metaRoot + "</bogus>junk", "malformed"},
		"entity after root":        {metaRoot + "&bogus;", "malformed"},
	}
	for name, c := range bad {
		err := validateMetadataStructure([]byte(c.in))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", name, err, c.want)
		}
	}
}

func TestParseIDPMetadata_RejectsEpilogueAndDoctype(t *testing.T) {
	doctype := append([]byte("<!DOCTYPE x>"), minimalIDPMetadata...)
	for name, in := range map[string][]byte{
		"epilogue":                append(append([]byte{}, minimalIDPMetadata...), "trailing"...),
		"unmatched end then root": append(append([]byte{}, minimalIDPMetadata...), "</bogus><EntityDescriptor/>junk"...),
		"entity after root":       append(append([]byte{}, minimalIDPMetadata...), "&bogus;"...),
		"doctype":                 doctype,
	} {
		if _, err := parseIDPMetadata(in); err == nil || !strings.Contains(err.Error(), "structure check") {
			t.Errorf("%s: got %v, want structure-check error", name, err)
		}
	}
}

func TestParseIDPMetadata_AcceptsUTF8BOM(t *testing.T) {
	in := append([]byte("\xEF\xBB\xBF"), minimalIDPMetadata...)
	if _, err := parseIDPMetadata(in); err != nil {
		t.Fatalf("BOM-prefixed metadata rejected: %v", err)
	}
}
