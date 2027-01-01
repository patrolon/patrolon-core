package monitor

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/patrolon/patrolon-protocol/agentmsg"
	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/store"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

func TestSpeedtest(t *testing.T) {
	ctx := context.Background()
	pool, err := database.Open(ctx, testdb.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	log := slog.New(slog.DiscardHandler)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(database.Migrate(ctx, pool, migrations.FS, log))
	s := &Service{DB: pool, Pub: discardPub{}, Log: log}
	var agentID string
	must(pool.QueryRow(ctx, `INSERT INTO agents (public_key, kind) VALUES ('t', 'linux') RETURNING id::text`).Scan(&agentID))
	hostID, err := s.Hello(ctx, agentID, "10.0.0.4", agentmsg.Hello{Host: domain.Host{Name: "speed", OS: domain.OSSpeedtest}})
	must(err)

	result := func(status domain.Status, reason string) domain.Resource {
		return domain.Resource{
			Kind: domain.KindSpeedtest, ExternalID: domain.SpeedtestExternalID, Name: "speed", Status: status,
			Attributes: map[string]string{domain.SpeedtestReason: reason},
		}
	}
	system := func(status domain.Status) domain.Resource {
		return domain.Resource{Kind: domain.KindSystem, ExternalID: domain.SystemExternalID, Name: "speed", Status: status}
	}
	send := func(resources ...domain.Resource) {
		t.Helper()
		must(s.Inventory(ctx, hostID, agentmsg.InventorySnapshot{Resources: resources}))
	}
	active := func(fingerprint string) int {
		t.Helper()
		return count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved' AND severity = 'warning'
			AND fingerprint LIKE '`+fingerprint+`:%'`)
	}
	open := func() int {
		t.Helper()
		return count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved'`)
	}

	if err := s.Inventory(ctx, hostID, agentmsg.InventorySnapshot{Resources: []domain.Resource{
		result(domain.StatusHealthy, ""), result(domain.StatusHealthy, ""),
	}}); err == nil {
		t.Fatal("two speedtest resources accepted")
	}
	for _, c := range []struct {
		status         domain.Status
		reason, prefix string
	}{
		{domain.StatusDown, domain.SpeedtestReasonFailed, fpSpeedFailed},
		{domain.StatusDegraded, domain.SpeedtestReasonSlow, fpSpeedSlow},
		{domain.StatusDegraded, domain.SpeedtestReasonStale, fpSpeedStale},
	} {
		send(system(domain.StatusHealthy), result(c.status, c.reason))
		if active(c.prefix) != 1 || open() != 1 {
			t.Fatalf("%s not reported", c.reason)
		}
	}
	send(system(domain.StatusHealthy), result(domain.StatusHealthy, ""))
	if open() != 0 {
		t.Fatal("incidents stayed open")
	}
	counts, err := store.StatusCounts(ctx, pool, true)
	must(err)
	if len(counts) != 0 {
		t.Fatalf("counts = %v", counts)
	}

	var id string
	must(pool.QueryRow(ctx, `SELECT id::text FROM resources WHERE kind = 'speedtest'`).Scan(&id))
	now := time.Now()
	day := 24 * time.Hour
	var samples []domain.MetricSample
	for i, age := range []time.Duration{time.Hour, 3 * day, 20 * day, 40 * day} {
		samples = append(samples, domain.MetricSample{
			EntityID: domain.SpeedtestExternalID, At: now.Add(-age),
			Values: map[string]float64{domain.MetricDownloadBitsPerSec: float64(i+1) * 1e6},
		})
	}
	// A resend must not change anything.
	must(s.Metrics(ctx, hostID, samples))
	must(s.Metrics(ctx, hostID, samples))
	must(s.Rollup(ctx, now.Add(time.Minute)))
	for _, q := range []struct {
		span time.Duration
		want []float64
	}{{2 * time.Hour, []float64{1e6}}, {7 * day, []float64{2e6, 1e6}}, {30 * day, []float64{3e6, 2e6, 1e6}}} {
		got, err := s.Query(ctx, clientmsg.MetricsQueryRequest{EntityID: id, From: now.Add(-q.span), To: now})
		must(err)
		if len(got.Points) != len(q.want) {
			t.Fatalf("%v: points = %+v", q.span, got.Points)
		}
		for i, p := range got.Points {
			if p.Values[domain.MetricDownloadBitsPerSec] != q.want[i] {
				t.Fatalf("%v: points = %+v", q.span, got.Points)
			}
		}
	}

	// An unreadable tracker is the usual unreachable integration.
	send(system(domain.StatusDown))
	if count(t, pool, `SELECT count(*) FROM incident_states WHERE fingerprint LIKE 'system:%' AND pending`) != 1 {
		t.Fatal("unreachable tracker not pending")
	}
	send(system(domain.StatusHealthy), result(domain.StatusDown, domain.SpeedtestReasonFailed))
	send()
	if open() != 0 {
		t.Fatal("incidents of removed resources stayed open")
	}
}
