package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patrolon/patrolon-protocol/agentmsg"
	"github.com/patrolon/patrolon-protocol/domain"
	"github.com/patrolon/patrolon-protocol/envelope"

	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/store"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

// The fixtures ship with the protocol module: the version in go.mod, or the
// local copy when a go.work points at one.
func protocolDir(t *testing.T) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}",
		"github.com/patrolon/patrolon-protocol").Output()
	if err != nil {
		t.Fatalf("locate patrolon-protocol: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func example[T any](t *testing.T, name string) T {
	t.Helper()
	var v T
	var e envelope.Envelope
	raw, err := os.ReadFile(filepath.Join(protocolDir(t), "examples", name)) //nolint:gosec // fixed test files
	if err == nil {
		err = json.Unmarshal(raw, &e)
	}
	if err == nil {
		err = json.Unmarshal(e.Payload, &v)
	}
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNAS(t *testing.T) {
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
	s := &Service{DB: pool, Pub: discardPub{}, Log: log, Thresholds: Thresholds{Pool: 80, DriveTemperature: 55}}
	host := func(key string) string {
		var agentID string
		must(pool.QueryRow(ctx, `INSERT INTO agents (public_key, kind) VALUES ($1, 'linux') RETURNING id::text`, key).Scan(&agentID))
		id, err := s.Hello(ctx, agentID, "10.0.0.2", example[agentmsg.Hello](t, "truenas-hello.json"))
		must(err)
		return id
	}
	nas, other := host("a"), host("b")
	snap := example[agentmsg.InventorySnapshot](t, "truenas-inventory.json")
	metrics := example[agentmsg.MetricsBatch](t, "truenas-metrics.json").Samples
	must(s.Inventory(ctx, nas, snap))

	open := func(prefix string) int {
		t.Helper()
		return count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved' AND fingerprint LIKE '`+prefix+`:%'`)
	}
	if got := count(t, pool, `SELECT count(*) FROM resources WHERE removed_at IS NULL`); got != 4 {
		t.Fatalf("resources = %d", got)
	}
	if open("pool") != 1 || open("poolscan") != 1 || count(t, pool, `SELECT count(*) FROM incidents`) != 2 {
		t.Fatalf("pool %d, scan %d", open("pool"), open("poolscan"))
	}
	counts, err := store.StatusCounts(ctx, pool, true)
	must(err)
	if counts[domain.StatusDegraded] != 1 || counts[domain.StatusHealthy] != 1 || counts[domain.StatusDown] != 0 {
		t.Errorf("alerts or system counted: %v", counts)
	}

	// Full and hot, long enough.
	for _, ago := range []time.Duration{6 * time.Minute, 0} {
		for i := range metrics {
			metrics[i].At = time.Now().Add(-ago)
		}
		metrics[2].Values[domain.MetricTemperatureCelsius] = 60
		must(s.Metrics(ctx, nas, append([]domain.MetricSample(nil), metrics...)))
	}
	if open("poolusage") != 1 || open("drivetemp") != 1 {
		t.Fatalf("usage %d, temperature %d", open("poolusage"), open("drivetemp"))
	}

	// Another agent can neither change nor measure these resources.
	before := count(t, pool, `SELECT count(*) FROM metric_samples`)
	must(s.Metrics(ctx, other, append([]domain.MetricSample(nil), metrics[1:]...)))
	must(s.Inventory(ctx, other, agentmsg.InventorySnapshot{}))
	if count(t, pool, `SELECT count(*) FROM metric_samples`) != before ||
		count(t, pool, `SELECT count(*) FROM resources WHERE removed_at IS NULL`) != 4 {
		t.Fatal("another agent reached the resources")
	}

	// Recovery, then removal of the drive.
	snap.Resources[1].Attributes = map[string]string{domain.PoolStatus: "ONLINE", domain.PoolHealthy: "true", domain.PoolScanErrors: "0"}
	snap.Resources[0].Status = domain.StatusDown
	must(s.Inventory(ctx, nas, agentmsg.InventorySnapshot{Resources: snap.Resources[:2]}))
	if open("pool") != 0 || open("poolscan") != 0 || open("drivetemp") != 0 || open("system") != 0 {
		t.Fatal("incidents stayed open")
	}
	must(s.Tick(ctx, time.Now().Add(unreachableAfter+time.Second)))
	if open("system") != 1 {
		t.Fatal("unreadable API not reported")
	}

	// Ids without the prefix of their kind are dropped, and limits hold.
	must(s.Inventory(ctx, other, agentmsg.InventorySnapshot{Resources: []domain.Resource{
		{Kind: domain.KindPool, ExternalID: "tank"}, {Kind: domain.KindSystem, ExternalID: "system:2"},
	}}))
	if count(t, pool, `SELECT count(*) FROM resources WHERE host_id = '`+other+`'`) != 0 {
		t.Error("foreign id accepted")
	}
	many := make([]domain.Resource, agentmsg.MaxAlerts+1)
	for i := range many {
		many[i] = domain.Resource{Kind: domain.KindAlert, ExternalID: "alert:x"}
	}
	if err := s.Inventory(ctx, other, agentmsg.InventorySnapshot{Resources: many}); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("limit: %v", err)
	}
}
