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
	}
	for name, in := range ok {
		if err := validateMetadataStructure([]byte(in)); err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
		}
	}
	bad := map[string]struct{ in, want string }{
		"text after root":    {metaRoot + "junk", "after the root"},
		"comment after root": {metaRoot + "<!-- x -->", "after the root"},
		"PI after root":      {metaRoot + "<?pi x?>", "after the root"},
		"second root":        {metaRoot + metaRoot, "more than one"},
		"text before root":   {"junk" + metaRoot, "before the root"},
		"doctype":            {`<!DOCTYPE EntityDescriptor [<!ENTITY e "x">]>` + metaRoot, "DOCTYPE"},
		"no root":            {"<!-- only a comment -->", "no root"},
	}
	for name, c := range bad {
		err := validateMetadataStructure([]byte(c.in))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", name, err, c.want)
		}
	}
}

func TestParseIDPMetadata_RejectsEpilogueAndDoctype(t *testing.T) {
	for name, in := range map[string]string{
		"epilogue": metaRoot + "trailing",
		"doctype":  `<!DOCTYPE x>` + metaRoot,
	} {
		if _, err := parseIDPMetadata([]byte(in)); err == nil || !strings.Contains(err.Error(), "structure check") {
			t.Errorf("%s: got %v, want structure-check error", name, err)
		}
	}
}
