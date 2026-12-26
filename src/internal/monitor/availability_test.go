package monitor

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/store"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

func TestAvailabilityGrades(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(minute int) time.Time { return start.Add(time.Duration(minute) * time.Minute) }
	span := func(from, to int) []time.Time {
		var out []time.Time
		for i := from; i < to; i++ {
			out = append(out, at(i))
		}
		return out
	}
	const (
		u = domain.StatusUnknown
		h = domain.StatusHealthy
		g = domain.StatusDegraded
		d = domain.StatusDown
	)
	tests := []struct {
		name     string
		reported []time.Time
		problems []problem
		now      int
		want     [4]domain.Status
		uptime   float64 // negative: nil
	}{
		{name: "nothing observed", now: 40, want: [4]domain.Status{u, u, u, u}, uptime: -1},
		{name: "not yet enrolled", reported: span(20, 40), now: 40, want: [4]domain.Status{u, u, h, h}, uptime: 100},
		{name: "core off is not downtime", reported: append(span(0, 10), span(30, 40)...), now: 40, want: [4]domain.Status{h, u, u, h}, uptime: 100},
		{
			name: "offline host counts without data", reported: span(0, 10), now: 40,
			problems: []problem{{at(10), at(30), true}},
			want:     [4]domain.Status{h, d, d, u}, uptime: 100.0 / 3,
		},
		{
			name: "warning degrades, critical wins", reported: span(0, 40), now: 40,
			problems: []problem{{at(5), at(15), false}, {at(12), at(14), true}},
			want:     [4]domain.Status{g, d, h, h}, uptime: 95,
		},
		{
			name: "an open warning does not observe", now: 40, reported: span(0, 5),
			problems: []problem{{at(0), at(40), false}},
			want:     [4]domain.Status{g, u, u, u}, uptime: 100,
		},
		{
			name: "clipped to the window and to now", now: 25, reported: span(0, 25),
			problems: []problem{{at(-60), at(1), true}, {at(24), at(100), true}},
			want:     [4]domain.Status{d, h, d, u}, uptime: 92,
		},
		{
			name: "a short outage takes its minute", reported: span(0, 40), now: 40,
			problems: []problem{{at(3), at(3).Add(time.Second), true}},
			want:     [4]domain.Status{d, h, h, h}, uptime: 97.5,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := availability(start, at(tt.now), 10*time.Minute, 4, tt.reported, tt.problems)
			for i, b := range got.Buckets {
				if b.Status != tt.want[i] || !b.At.Equal(at(i*10)) {
					t.Errorf("bucket %d = %s at %s, want %s", i, b.Status, b.At, tt.want[i])
				}
			}
			switch {
			case tt.uptime < 0:
				if got.UptimePercent != nil {
					t.Errorf("uptime = %v, want none", *got.UptimePercent)
				}
			case got.UptimePercent == nil || *got.UptimePercent-tt.uptime > 0.001 || tt.uptime-*got.UptimePercent > 0.001:
				t.Errorf("uptime = %v, want %v", got.UptimePercent, tt.uptime)
			}
		})
	}
}

func TestAvailabilityAndHistory(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	pool, err := database.Open(ctx, testdb.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := database.Migrate(ctx, pool, migrations.FS, log); err != nil {
		t.Fatal(err)
	}
	s := &Service{DB: pool, Pub: discardPub{}, Log: log}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	host := func(name string) string {
		t.Helper()
		var id string
		if err := pool.QueryRow(ctx, `WITH a AS (INSERT INTO agents (public_key, kind) VALUES ($1, 'linux') RETURNING id)
			INSERT INTO hosts (agent_id, name) SELECT id, $2 FROM a RETURNING id::text`, []byte(name), name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	up, silent := host("up"), host("silent")
	// One rolled up minute and one still raw.
	exec(`INSERT INTO metric_rollups (entity_id, resolution, at, min_values, avg_values, max_values)
		VALUES ($1, 60, date_bin('60 seconds', now() - interval '3 hours', 'epoch'), '{}', '{}', '{}')`, up)
	if err := s.Metrics(ctx, up, []domain.MetricSample{{Values: map[string]float64{domain.MetricCPUPercent: 1}}}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO incidents (fingerprint, host_id, title, severity, opened_at)
		VALUES ('offline:x', $1, 'x', 'critical', now() - interval '1 hour')`, silent)

	worst := func(hostID, window string) (map[domain.Status]int, *float64) {
		t.Helper()
		got, err := s.Availability(ctx, clientmsg.AvailabilityRequest{HostID: hostID, Window: window})
		if err != nil {
			t.Fatal(err)
		}
		if want := map[string]int{"24h": 48, "7d": 168}[window]; len(got.Buckets) != want {
			t.Fatalf("%s has %d buckets", window, len(got.Buckets))
		}
		out := map[domain.Status]int{}
		for _, b := range got.Buckets {
			out[b.Status]++
		}
		return out, got.UptimePercent
	}
	if got, uptime := worst(up, "24h"); got[domain.StatusHealthy] != 2 || got[domain.StatusDown] != 0 || uptime == nil || *uptime != 100 {
		t.Errorf("up host = %v %v", got, uptime)
	}
	if got, uptime := worst(silent, "24h"); got[domain.StatusDown] < 2 || got[domain.StatusHealthy] != 0 || uptime == nil || *uptime != 0 {
		t.Errorf("silent host = %v %v", got, uptime)
	}
	if got, uptime := worst("", "7d"); got[domain.StatusDown] < 1 || uptime == nil || *uptime >= 100 || *uptime <= 0 {
		t.Errorf("all hosts = %v %v", got, uptime)
	}
	// Cached for a minute.
	exec(`DELETE FROM incidents`)
	if got, _ := worst(silent, "24h"); got[domain.StatusDown] < 2 {
		t.Errorf("not cached: %v", got)
	}
	for _, req := range []clientmsg.AvailabilityRequest{{Window: "30d"}, {Window: "24h", HostID: "x"}} {
		if _, err := s.Availability(ctx, req); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%+v = %v", req, err)
		}
	}
	if _, err := s.Availability(ctx, clientmsg.AvailabilityRequest{Window: "24h", HostID: uuid.NewString()}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown host = %v", err)
	}

	// History retention.
	exec(`INSERT INTO incidents (fingerprint, title, severity, state, opened_at, resolved_at) VALUES
		('old', 'old', 'critical', 'resolved', now() - interval '200 days', now() - interval '100 days'),
		('recent', 'recent', 'critical', 'resolved', now() - interval '200 days', now() - interval '1 day'),
		('open', 'open', 'critical', 'open', now() - interval '200 days', NULL)`)
	exec(`INSERT INTO events (id, type, severity, occurred_at) SELECT id, 't', 'info', now() - interval '150 days'
		FROM unnest(ARRAY['of-old', 'of-recent', 'of-open', 'alone']) id`)
	exec(`INSERT INTO events (id, type, severity, occurred_at) VALUES ('new', 't', 'info', now())`)
	exec(`INSERT INTO incident_events SELECT id, 'of-' || fingerprint FROM incidents`)
	left := func() (incidents, events int) {
		t.Helper()
		if err := s.Cleanup(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		return count(t, pool, `SELECT count(*) FROM incidents`), count(t, pool, `SELECT count(*) FROM events`)
	}
	if i, e := left(); i != 3 || e != 5 {
		t.Errorf("unlimited history removed rows: %d incidents, %d events", i, e)
	}
	s.History = 90 * 24 * time.Hour
	if i, e := left(); i != 2 || e != 3 {
		t.Errorf("after cleanup: %d incidents, %d events, want 2 and 3", i, e)
	}
}
