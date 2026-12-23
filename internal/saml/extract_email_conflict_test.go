package saml

// extract_email_conflict_test.go: regression for keyorix issue #5674. Two
// email-named attributes used to overwrite each other (last wins), so the
// identity handed to account linking depended on attribute order. An assertion
// whose email values disagree (after NFC + lowercase) is now refused; the same
// address repeated is accepted.
//
// Does NOT verify: that ParseResponse's signature path reaches this code with a
// real signed response (extractAssertion is unit-tested directly, as in
// provider_test.go), nor core's linking behaviour.

import (
	"testing"

	csaml "github.com/crewjam/saml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func emailAssertion(attrs ...[]string) *csaml.Assertion {
	var as []csaml.Attribute
	for _, vals := range attrs {
		var vs []csaml.AttributeValue
		for _, v := range vals {
			vs = append(vs, csaml.AttributeValue{Value: v})
		}
		as = append(as, csaml.Attribute{Name: defaultEmailAttr, Values: vs})
	}
	return &csaml.Assertion{
		Subject:             &csaml.Subject{NameID: &csaml.NameID{Value: "u1"}},
		AttributeStatements: []csaml.AttributeStatement{{Attributes: as}},
	}
}

func TestExtractAssertion_ConflictingEmailsRefused(t *testing.T) {
	cases := map[string][][]string{
		"two attributes, other then victim": {{"other@y.io"}, {"victim@x.io"}},
		"two attributes, victim then other": {{"victim@x.io"}, {"other@y.io"}},
		"two values in one attribute":       {{"other@y.io", "victim@x.io"}},
		"later value of first attribute":    {{"a@x.io", "b@x.io"}, {"a@x.io"}},
	}
	for name, attrs := range cases {
		t.Run(name, func(t *testing.T) {
			info, err := extractAssertion(emailAssertion(attrs...), defaultEmailAttr, defaultNameAttr, defaultGroupsAttr)
			require.Error(t, err, "conflicting email values must refuse the assertion")
			assert.Nil(t, info)
		})
	}
}

func TestExtractAssertion_RepeatedSameEmailAccepted(t *testing.T) {
	cases := map[string][][]string{
		"same address twice":             {{"user@x.io"}, {"user@x.io"}},
		"case differs":                   {{"User@X.io"}, {"user@x.io"}},
		"NFC differs (composed/decomp.)": {{"jürgen@x.io"}, {"jürgen@x.io"}},
		"repeated in one attribute":      {{"user@x.io", "user@x.io"}},
	}
	for name, attrs := range cases {
		t.Run(name, func(t *testing.T) {
			info, err := extractAssertion(emailAssertion(attrs...), defaultEmailAttr, defaultNameAttr, defaultGroupsAttr)
			require.NoError(t, err)
			assert.NotEmpty(t, info.Email)
		})
	}
}
