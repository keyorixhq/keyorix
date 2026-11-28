package core

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/keyorixhq/keyorix/internal/storage/models"
	"github.com/keyorixhq/keyorix/internal/storage/store"
	"github.com/stretchr/testify/require"
)

// frequency_spike and cumulative_rate word their alerts as "reads", so they count
// the secret's value reads (action "read") and not the whole access log: a burst
// of creates, rotations or version listings is not a read spike (#4808).

type accessMix struct {
	action string
	n      int
}

// mixedNonReads is one row of every non-read access action the core writes.
var mixedNonReads = []accessMix{
	{"create", 1}, {"update", 1}, {"rotate", 1}, {"versions_list", 1}, {"metadata_read", 1},
}

// runVolumeRules seeds one secret with a trusted baseline plus the given access
// rows, spaced by gap going back from start (all alice@10.0.0.1, so no per-access
// rule fires), runs one detection pass and returns the alerts of alertType.
func runVolumeRules(t *testing.T, mix []accessMix, start, gap time.Duration, alertType string) []models.AnomalyAlert {
	t.Helper()
	return runVolumeRulesWithLookups(t, 0, mix, start, gap, alertType)
}

// runVolumeRulesWithLookups is runVolumeRules with lookupsPerDay value-less
// metadata_read rows added on each of the days 2-6 ago (older than the quarantine,
// inside the 7-day baseline window).
func runVolumeRulesWithLookups(t *testing.T, lookupsPerDay int, mix []accessMix, start, gap time.Duration, alertType string) []models.AnomalyAlert {
	t.Helper()
	now := time.Now().UTC()
	db := newAnomalyTestDB(t)
	secret := models.SecretNode{ID: 1, ProjectID: 1, Name: "vol", Status: "active", IsSecret: true}
	require.NoError(t, db.Create(&secret).Error)
	var logs []models.SecretAccessLog
	for d := 3; d <= 20; d += 3 { // steady history 3-20 days ago: dailyAvg < 1
		logs = append(logs, accessLog(1, "alice", "10.0.0.1", now.Add(-time.Duration(d)*24*time.Hour)))
	}
	for d := 2; d <= 6; d++ {
		for i := range lookupsPerDay {
			lg := accessLog(1, "alice", "10.0.0.1", now.Add(-time.Duration(d)*24*time.Hour-time.Duration(i)*time.Minute))
			lg.Action = AccessActionMetadataRead
			logs = append(logs, lg)
		}
	}
	i := 0
	for _, m := range mix {
		for range m.n {
			lg := accessLog(1, "alice", "10.0.0.1", now.Add(-start-time.Duration(i)*gap))
			lg.Action = m.action
			logs = append(logs, lg)
			i++
		}
	}
	require.NoError(t, db.CreateInBatches(&logs, 500).Error)

	d := newScenarioDetector(t, store.NewLocalStorage(db), now)
	require.NoError(t, d.RunDetection(context.Background(), []models.SecretNode{secret}))

	var alerts []models.AnomalyAlert
	require.NoError(t, db.Where("alert_type = ?", alertType).Find(&alerts).Error)
	return alerts
}

func reads(n int) accessMix { return accessMix{"read", n} }

func nonReads(each int) []accessMix {
	out := make([]accessMix, 0, len(mixedNonReads))
	for _, m := range mixedNonReads {
		out = append(out, accessMix{m.action, each})
	}
	return out
}

func TestFrequencySpike_CountsReadsOnly(t *testing.T) {
	cases := []struct {
		name      string
		mix       []accessMix
		wantReads int // 0: no alert
	}{
		{"5 mixed rows + 6 reads", append(nonReads(1), reads(6)), 0},
		{"10 reads", []accessMix{reads(10)}, 10},
		{"9 reads + 5 mixed rows", append(nonReads(1), reads(9)), 0},
		{"10 reads + 5 mixed rows", append(nonReads(1), reads(10)), 10},
		{"11 mixed rows, no reads", append(nonReads(2), accessMix{"create", 1}), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// All rows inside the live one-hour window, a minute apart.
			alerts := runVolumeRules(t, tc.mix, 2*time.Minute, time.Minute, "frequency_spike")
			if tc.wantReads == 0 {
				require.Empty(t, alerts)
				return
			}
			require.Len(t, alerts, 1)
			require.Contains(t, alerts[0].Description, fmt.Sprintf("%d reads in the last hour", tc.wantReads))
		})
	}
}

func TestCumulativeRate_CountsReadsOnly(t *testing.T) {
	cases := []struct {
		name      string
		mix       []accessMix
		wantReads int // 0: no alert
	}{
		{"5 mixed rows + 6 reads", append(nonReads(1), reads(6)), 0},
		{"15 mixed rows + 6 reads", append(nonReads(3), reads(6)), 0}, // 21 rows, 6 reads
		{"20 reads + 5 mixed rows", append(nonReads(1), reads(20)), 0},
		{"21 reads", []accessMix{reads(21)}, 21},
		{"21 reads + 5 mixed rows", append(nonReads(1), reads(21)), 21},
		{"26 mixed rows, no reads", append(nonReads(5), accessMix{"create", 1}), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// All rows 2-18h ago: inside the 24h rate window, outside the live hour.
			alerts := runVolumeRules(t, tc.mix, 2*time.Hour, 30*time.Minute, "cumulative_rate")
			if tc.wantReads == 0 {
				require.Empty(t, alerts)
				return
			}
			require.Len(t, alerts, 1)
			require.Contains(t, alerts[0].Description, fmt.Sprintf("%d reads in the last 24h", tc.wantReads))
		})
	}
}

// The volume rules' baseline (dailyAvg) counts the same class as their window:
// value reads only. Value-less lookups in the history must not raise the bar a
// read burst has to clear, since they can never trip either rule themselves
// (INV-CORE-volume-rules-read-class).
func TestVolumeRules_BaselineCountsReadsOnly(t *testing.T) {
	cases := []struct {
		name          string
		lookupsPerDay int
		reads         int
		gap           time.Duration
		alertType     string
	}{
		// 25 reads 50 min apart: below the hourly spike floor, above the 24h max.
		{"cumulative_rate control", 0, 25, 50 * time.Minute, "cumulative_rate"},
		{"cumulative_rate with 2 lookups/day in history", 2, 25, 50 * time.Minute, "cumulative_rate"},
		// 40 reads in the live hour.
		{"frequency_spike control", 0, 40, time.Minute, "frequency_spike"},
		{"frequency_spike with 480 lookups/day in history", 480, 40, time.Minute, "frequency_spike"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			alerts := runVolumeRulesWithLookups(t, tc.lookupsPerDay, []accessMix{reads(tc.reads)}, 2*time.Minute, tc.gap, tc.alertType)
			require.Len(t, alerts, 1)
		})
	}
}

// buildBaseline: non-read rows still teach knownIPs/knownUsers (the per-access
// rules learn from every action) but do not count toward dailyAvg.
func TestBuildBaseline_DailyAvgCountsReadsOnly(t *testing.T) {
	now := time.Now().UTC()
	var logs []models.SecretAccessLog
	for d := 2; d <= 4; d++ {
		for _, action := range []string{"create", "update", "rotate", "delete", AccessActionVersionsList, AccessActionMetadataRead} {
			logs = append(logs, models.SecretAccessLog{Action: action, IPAddress: "10.0.0.9", AccessedBy: "carol", AccessTime: now.Add(-time.Duration(d) * 24 * time.Hour)})
		}
	}
	b := buildBaseline(logs, now, now.Add(-time.Hour), 0)
	require.True(t, b.knownIPs["10.0.0.9"])
	require.True(t, b.knownUsers["carol"])
	require.Zero(t, b.dailyAvg)

	logs = append(logs, accessLog(1, "carol", "10.0.0.9", now.Add(-3*24*time.Hour)))
	b = buildBaseline(logs, now, now.Add(-time.Hour), 0)
	require.InDelta(t, 1.0/7.0, b.dailyAvg, 1e-9)
}
