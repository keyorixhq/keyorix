package saml

import (
	"errors"
	"strings"
	"testing"

	csaml "github.com/crewjam/saml"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExtractAssertion_AmbiguousEmailRefused pins #5674: an assertion whose email
// attributes carry two values that differ after NFC and lower case is refused,
// across attributes and within one multi-valued attribute, whatever their order;
// equal values (case, NFC form, surrounding blanks) stay accepted and the first
// one is used. Attributes under another name never count.
func TestExtractAssertion_AmbiguousEmailRefused(t *testing.T) {
	vals := func(vs ...string) []csaml.AttributeValue {
		out := make([]csaml.AttributeValue, len(vs))
		for i, v := range vs {
			out[i] = csaml.AttributeValue{Value: v}
		}
		return out
	}
	email := func(vs ...string) csaml.Attribute {
		return csaml.Attribute{Name: defaultEmailAttr, Values: vals(vs...)}
	}
	friendly := func(vs ...string) csaml.Attribute { return csaml.Attribute{FriendlyName: "MAIL", Values: vals(vs...)} }
	const victim, other = "victim@x.io", "other@y.io"
	cases := []struct {
		name      string
		attrStmts [][]csaml.Attribute
		emailAttr string
		want      string // "" = refused
	}{
		{"two attributes, other then victim", [][]csaml.Attribute{{email(other), email(victim)}}, defaultEmailAttr, ""},
		{"two attributes, victim then other", [][]csaml.Attribute{{email(victim), email(other)}}, defaultEmailAttr, ""},
		{"one attribute, two values", [][]csaml.Attribute{{email(other, victim)}}, defaultEmailAttr, ""},
		{"two attribute statements", [][]csaml.Attribute{{email(other)}, {email(victim)}}, defaultEmailAttr, ""},
		{"matched by FriendlyName", [][]csaml.Attribute{{friendly(other), friendly(victim)}}, "mail", ""},
		{"blank value then two distinct", [][]csaml.Attribute{{email(" ", other), email(victim)}}, defaultEmailAttr, ""},
		{"case variants are one address", [][]csaml.Attribute{{email("Victim@X.io"), email(victim)}}, defaultEmailAttr, "Victim@X.io"},
		{"NFC variants are one address", [][]csaml.Attribute{{email("rémy@x.io", "rémy@x.io")}}, defaultEmailAttr, "rémy@x.io"},
		{"blanks around one address", [][]csaml.Attribute{{email(" "+victim+" ", victim)}}, defaultEmailAttr, victim},
		{"repeated value", [][]csaml.Attribute{{email(victim), email(victim, victim)}}, defaultEmailAttr, victim},
		{"other attribute name does not count", [][]csaml.Attribute{{email(victim), {Name: "mail", Values: vals(other)}}}, defaultEmailAttr, victim},
		{"name attribute does not count", [][]csaml.Attribute{{email(victim), {Name: defaultNameAttr, Values: vals(other)}}}, defaultEmailAttr, victim},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &csaml.Assertion{Subject: &csaml.Subject{NameID: &csaml.NameID{Value: "sub"}}}
			for _, attrs := range tc.attrStmts {
				a.AttributeStatements = append(a.AttributeStatements, csaml.AttributeStatement{Attributes: attrs})
			}
			info, err := extractAssertion(a, tc.emailAttr, defaultNameAttr, defaultGroupsAttr)
			if tc.want == "" {
				require.Error(t, err)
				assert.Nil(t, info)
				assert.True(t, errors.Is(err, errAmbiguousEmail))
				for _, addr := range []string{victim, other, "victim", "other"} {
					assert.False(t, strings.Contains(err.Error(), addr), "the refusal must not print an address: %q", err.Error())
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, info.Email)
		})
	}
}

// A refused value the identity profile cannot fold equals only an identical raw
// value, so an unfoldable value never merges with another address.
func TestEmailKey_UnfoldableValueStaysDistinct(t *testing.T) {
	bad := "a\u0000b@x.io" // a control character the freeform profile refuses
	assert.Equal(t, emailKey(bad), emailKey(bad))
	assert.NotEqual(t, emailKey(bad), emailKey("ab@x.io"))
	assert.Equal(t, emailKey("A@X.io"), emailKey("a@x.io"))
}
