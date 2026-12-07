package libconformance

import "testing"

// TestXMLCompare_PrefixedXmlnsAttrIsData is the red/green proof for FZI-299. An attribute
// whose LOCAL name is `xmlns` but which carries a prefix (`n:xmlns`) is not a namespace
// declaration. The etree side of the oracle kept it while the encoding/xml side dropped it,
// so both parsers saw the same attribute and the oracle still reported attr-count-differs.
func TestXMLCompare_PrefixedXmlnsAttrIsData(t *testing.T) {
	agree := []string{
		// the shape: undeclared prefix, local name xmlns, empty value
		`<a n:xmlns=""><b></b></a>`,
		// non-empty value, and on a child element
		`<a><b n:xmlns="v"/></a>`,
		// prefix declared in scope: still an ordinary attribute
		`<a xmlns:n="urn:n" n:xmlns="v"/>`,
		// real declarations must still be skipped on both sides
		`<a xmlns="urn:d" xmlns:p="urn:p"><p:x/></a>`,
	}
	for _, doc := range agree {
		if m := xmlCompare([]byte(doc)); m != nil {
			t.Errorf("%q: oracle reported key=%s (%s)", doc, m.key, m.detail)
		}
	}

	// The shared predicate must stay narrow: widening it back to "any local name xmlns" is
	// the defect, dropping it to "nothing" would leak real declarations into the attr counts.
	if !isXMLNSDecl("xmlns", "p") || !isXMLNSDecl("", "xmlns") {
		t.Error("namespace declarations must be recognised")
	}
	if isXMLNSDecl("n", "xmlns") {
		t.Error("prefixed attribute with local name xmlns is not a declaration")
	}
}
