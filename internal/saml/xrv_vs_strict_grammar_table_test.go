package saml

import "testing"

// TestXRVvsStrictGrammar_KnownGapClasses pins, per known gap class, what xrv.Validate
// does TODAY (xrvAccepts, observed by running it against the pinned v0.1.0, not derived
// from its documentation) next to the strict checker's verdict. If xrv is upgraded and
// its behaviour changes, this fails and the owner learns the gap moved.
//
// Not verified: reachability of any row from a live Keyorix caller. Note that
// validatePostedResponseHasNoEpilogue (provider.go) already rejects every trailing-bytes
// row on the POST-binding response path; the metadata path (parseIDPMetadata) has no such
// guard, so those rows are the live exposure there.
func TestXRVvsStrictGrammar_KnownGapClasses(t *testing.T) {
	cases := []struct {
		name         string
		doc          string
		xrvAccepts   bool   // observed
		strictReason string // "" = strict accepts
	}{
		{"valid-single-root", `<a x="1"/>`, true, ""},
		{"xml-declaration-then-root", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<a/>", true, ""},
		{"trailing-text", `<a/>tail`, true, rsnTextAfter},
		{"trailing-comment-only (spec-legal Misc; strict accepts)", `<a/><!-- c -->`, true, ""},
		{"trailing-PI (spec-legal Misc; strict accepts)", `<a/><?p x?>`, true, ""},
		{"trailing-xml-declaration", "<a/><?xml version=\"1.0\"?>", true, rsnXMLDeclPos},
		{"leading-text-before-root", `junk<a/>`, true, rsnTextBefore},
		{"leading-UTF8-BOM", "\xef\xbb\xbf<a/>", true, rsnTextBefore}, // strict is deliberately stricter than the spec here
		{"text-between-two-roots", `<a/>junk<b/>`, true, rsnTextAfter},
		{"two-roots", `<a/><b/>`, true, rsnSecondRoot},
		{"text-only-no-root", `just text`, true, rsnTextBefore},
		{"unclosed-root", `<a>`, true, rsnUnbalanced},
		{"duplicate-attribute", `<a x="1" x="2"/>`, true, rsnDupAttr},
		{"DOCTYPE", `<!DOCTYPE a><a/>`, true, rsnDoctype},
		{"DOCTYPE-with-entity", `<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>`, true, rsnDoctype},
		{"mixed-encoding: declared UTF-16, UTF-8 bytes", "<?xml version=\"1.0\" encoding=\"UTF-16\"?><a/>", true, rsnSyntax},
		{"mixed-encoding: declared ISO-8859-1, raw 0xE9 byte", "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>\xe9</a>", false, rsnSyntax},
		{"raw UTF-16LE with BOM", "\xff\xfe<\x00a\x00/\x00>\x00", false, rsnSyntax},
		{"xrv-stricter: empty CDATA (valid XML; xrv false positive)", `<a><![CDATA[]]></a>`, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := judge([]byte(c.doc))
			if got := v.xrv == nil; got != c.xrvAccepts {
				t.Errorf("xrv accepts = %v, pinned observation %v (err=%v)", got, c.xrvAccepts, v.xrv)
			}
			if got := strictReason(v.strict); got != c.strictReason {
				t.Errorf("strict reason = %q, want %q (err=%v)", got, c.strictReason, v.strict)
			}
			if v.strict == nil && v.std != nil {
				t.Errorf("strict accepts but encoding/xml rejects: %v", v.std)
			}
		})
	}
}
