package authzdiff

import (
	"context"

	"github.com/keyorixhq/keyorix/internal/core/ports"
)

// fakeConnectorName is the one connector the harness wires into every core (newCore).
const fakeConnectorName = "authzdiff-conn"

// fakeConnector returns a constant value for any ref: the harness checks who may reach
// the read, not what an external store holds.
type fakeConnector struct{}

func (fakeConnector) Name() string { return fakeConnectorName }
func (fakeConnector) Type() string { return "fake" }
func (fakeConnector) GetSecret(context.Context, string) (string, error) {
	return "synthetic-connector-value", nil
}

// fakeConnectors is the ports.ConnectorResolver holding the single fakeConnector.
type fakeConnectors struct{}

func (fakeConnectors) Get(name string) (ports.Connector, bool) {
	if name == fakeConnectorName {
		return fakeConnector{}, true
	}
	return nil, false
}
func (fakeConnectors) Names() []string { return []string{fakeConnectorName} }
