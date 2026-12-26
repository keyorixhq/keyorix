package admin

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/privateca"
	"github.com/stretchr/testify/require"
)

// TestPrivateCAExpiryPosture: on a real encrypted SQLite install with a private
// CA, posture shows the CA's end as information while more than 180 days
// remain, and a tls-certificate deviation naming the date from 180 days before
// the end and after it. Other certificate sources are not judged.
func TestPrivateCAExpiryPosture(t *testing.T) {
	in := newTLSInstall(t)
	cfg, err := config.Load(in.cfgPath)
	require.NoError(t, err)
	row := in.rows(t)[privateca.ActiveID]
	end, err := privateca.CAEnd(row.RootCertDER, row.IssuerCertDER)
	require.NoError(t, err)
	date := end.Format(time.RFC3339)
	ctx := context.Background()

	r := &postureReport{}
	collectPrivateCAExpiryPostureAt(ctx, cfg, r, end.Add(-privateca.ExpiryNoticeWithin-time.Hour))
	require.Empty(t, r.deviations, "more than 180 days left")
	require.Contains(t, strings.Join(r.informational, "\n"), "the private CA expires on "+date)

	for _, at := range []time.Duration{-privateca.ExpiryNoticeWithin + time.Hour, -time.Hour, time.Hour} {
		r := &postureReport{}
		collectPrivateCAExpiryPostureAt(ctx, cfg, r, end.Add(at))
		require.Len(t, r.deviations, 1, "end%+v", at)
		require.Equal(t, "tls-certificate", r.deviations[0].category)
		require.Contains(t, r.deviations[0].detail, date, "end%+v", at)
	}

	byo := *cfg
	byo.Server.Certificates.Source = config.CertSourceBYO
	r = &postureReport{}
	collectPrivateCAExpiryPostureAt(ctx, &byo, r, end)
	require.Empty(t, r.deviations)
	require.Empty(t, r.informational)
}
