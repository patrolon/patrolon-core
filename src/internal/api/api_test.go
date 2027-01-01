package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/auth"
	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/monitor"
	"github.com/patrolon/patrolon-core/src/internal/store"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/internal/wshub"
	"github.com/patrolon/patrolon-core/src/migrations"
)

func setup(t *testing.T) *API {
	t.Helper()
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
	hub := wshub.New(log)
	return &API{
		DB: pool, Registry: &auth.Registry{DB: pool}, Hub: hub, Log: log,
		Monitor: &monitor.Service{DB: pool, Pub: hub, Log: log},
	}
}

func request(t *testing.T, a *API, who auth.Identity, msgType string, payload any) (any, error) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return a.handle(t.Context(), who, msgType, raw)
}

func TestDeviceAccess(t *testing.T) {
	a := setup(t)
	device := func(name string) auth.Identity {
		t.Helper()
		var id string
		if err := a.DB.QueryRow(t.Context(), `INSERT INTO devices (name, platform, public_key)
			VALUES ($1, 'ios', $2) RETURNING id::text`, name, []byte(name)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return auth.Identity{Kind: auth.KindDevice, ID: id}
	}
	me, other := device("me"), device("other")
	admin := auth.Identity{Kind: auth.KindAdmin, ID: "admin"}

	for _, msgType := range []string{clientmsg.DevicesList, clientmsg.AgentsList, clientmsg.AgentsRemove} {
		if _, err := request(t, a, me, msgType, clientmsg.IDRequest{ID: other.ID}); !errors.Is(err, errForbidden) {
			t.Errorf("%s by a device = %v", msgType, err)
		}
	}
	if _, err := request(t, a, me, clientmsg.DevicesRevoke, clientmsg.IDRequest{ID: other.ID}); !errors.Is(err, errForbidden) {
		t.Errorf("revoking another device = %v", err)
	}
	if _, err := request(t, a, me, clientmsg.DevicesRevoke, clientmsg.IDRequest{ID: me.ID}); err != nil {
		t.Errorf("revoking itself = %v", err)
	}
	if _, err := request(t, a, admin, clientmsg.DevicesRevoke, clientmsg.IDRequest{ID: other.ID}); err != nil {
		t.Errorf("revoking as administrator = %v", err)
	}
	for _, who := range []auth.Identity{admin, device("third")} {
		if _, err := request(t, a, who, clientmsg.AvailabilityGet, clientmsg.AvailabilityRequest{Window: "24h"}); err != nil {
			t.Errorf("availability as %v = %v", who.Kind, err)
		}
	}
	if _, err := request(t, a, me, clientmsg.AppsList, nil); err != nil {
		t.Errorf("apps.list by a device = %v", err)
	}
	for _, msgType := range []string{clientmsg.AppsSave, clientmsg.AppsRemove, clientmsg.AppsSuggestions} {
		if _, err := request(t, a, me, msgType, nil); !errors.Is(err, errForbidden) {
			t.Errorf("%s by a device = %v", msgType, err)
		}
	}
	if _, err := request(t, a, me, clientmsg.DomainsList, nil); err != nil {
		t.Errorf("domains.list by a device = %v", err)
	}
	for _, msgType := range []string{clientmsg.DomainsHistory, clientmsg.DomainsRefresh} {
		if _, err := request(t, a, me, msgType, clientmsg.IDRequest{ID: other.ID}); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s by a device = %v", msgType, err)
		}
	}
	for _, msgType := range []string{clientmsg.DomainsSave, clientmsg.DomainsRemove, clientmsg.DomainsSuggestions} {
		if _, err := request(t, a, me, msgType, nil); !errors.Is(err, errForbidden) {
			t.Errorf("%s by a device = %v", msgType, err)
		}
	}
	if _, err := request(t, a, me, clientmsg.IntegrationsList, nil); err != nil {
		t.Errorf("integrations.list by a device = %v", err)
	}
	for _, msgType := range []string{clientmsg.IntegrationsCreate, clientmsg.IntegrationsRemove} {
		if _, err := request(t, a, me, msgType, nil); !errors.Is(err, errForbidden) {
			t.Errorf("%s by a device = %v", msgType, err)
		}
	}
	for _, msgType := range []string{clientmsg.DevicesList, clientmsg.AgentsList} {
		if _, err := request(t, a, admin, msgType, nil); err != nil {
			t.Errorf("%s as administrator = %v", msgType, err)
		}
	}
}

func TestLatestMetrics(t *testing.T) {
	a := setup(t)
	device := auth.Identity{Kind: auth.KindDevice, ID: uuid.NewString()}
	ctx := t.Context()

	var agentID, hostID string
	if err := a.DB.QueryRow(ctx, `INSERT INTO agents (public_key, kind) VALUES ('k', 'linux') RETURNING id::text`).Scan(&agentID); err != nil {
		t.Fatal(err)
	}
	if err := a.DB.QueryRow(ctx, `INSERT INTO hosts (agent_id, name) VALUES ($1, 'h') RETURNING id::text`, agentID).Scan(&hostID); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{"": hostID}
	for external, kind := range map[string]domain.ResourceKind{
		"web": domain.KindContainer, "/data": domain.KindDisk, "eth0": domain.KindInterface,
	} {
		var id string
		if err := a.DB.QueryRow(ctx, `INSERT INTO resources (host_id, kind, external_id, name, status)
			VALUES ($1, $2, $3, $3, 'healthy') RETURNING id::text`, hostID, kind, external).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[external] = id
	}

	now := time.Now().UTC().Truncate(time.Second)
	// The newest sample arrives first, as after a replayed buffer.
	for _, sample := range []struct {
		at    time.Time
		value float64
	}{{now, 2}, {now.Add(-time.Minute), 1}} {
		var batch []domain.MetricSample
		for external := range ids {
			batch = append(batch, domain.MetricSample{
				EntityID: external, At: sample.at, Values: map[string]float64{domain.MetricCPUPercent: sample.value},
			})
		}
		if err := a.Monitor.Metrics(ctx, hostID, batch); err != nil {
			t.Fatal(err)
		}
	}

	req := clientmsg.MetricsLatestRequest{EntityIDs: []string{uuid.NewString(), hostID}}
	for _, id := range ids {
		req.EntityIDs = append(req.EntityIDs, id)
	}
	reply, err := request(t, a, device, clientmsg.MetricsLatest, req)
	if err != nil {
		t.Fatal(err)
	}
	items := reply.(clientmsg.List[clientmsg.LatestMetric]).Items
	if len(items) != len(ids) {
		t.Fatalf("items = %+v, want one per known entity", items)
	}
	got := map[string]clientmsg.LatestMetric{}
	for _, item := range items {
		got[item.EntityID] = item
	}
	for external, id := range ids {
		if item := got[id]; !item.At.Equal(now) || item.Values[domain.MetricCPUPercent] != 2 {
			t.Errorf("%q = %+v", external, item)
		}
	}

	many := make([]string, 101)
	for i := range many {
		many[i] = uuid.NewString()
	}
	for _, bad := range [][]string{many, {"not-an-id"}} {
		if _, err := request(t, a, device, clientmsg.MetricsLatest, clientmsg.MetricsLatestRequest{EntityIDs: bad}); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%d ids = %v", len(bad), err)
		}
	}
}

func TestCheckChangesAreAudited(t *testing.T) {
	a := setup(t)
	admin := auth.Identity{Kind: auth.KindAdmin, ID: "admin"}
	check := clientmsg.Check{Name: "c", Type: monitor.CheckTCP, Target: "example.com:80"}
	created, err := request(t, a, admin, clientmsg.ChecksCreate, check)
	if err != nil {
		t.Fatal(err)
	}
	saved, ok := created.(clientmsg.Check)
	if !ok {
		t.Fatalf("created = %T", created)
	}
	if _, err := request(t, a, admin, clientmsg.ChecksUpdate, saved); err != nil {
		t.Fatal(err)
	}
	if _, err := request(t, a, admin, clientmsg.ChecksDelete, clientmsg.IDRequest{ID: saved.ID}); err != nil {
		t.Fatal(err)
	}
	// A refused change leaves no entry.
	check.Target = "169.254.169.254:80"
	if _, err := request(t, a, admin, clientmsg.ChecksCreate, check); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("blocked target = %v", err)
	}
	var actions string
	if err := a.DB.QueryRow(t.Context(), `SELECT coalesce(string_agg(action, ',' ORDER BY action), '') FROM audit_log
		WHERE actor = $1 AND target = $2`, admin.ID, saved.ID).Scan(&actions); err != nil {
		t.Fatal(err)
	}
	if actions != "checks.create,checks.delete,checks.update" {
		t.Errorf("audit = %q", actions)
	}
	var total int
	if err := a.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_log`).Scan(&total); err != nil || total != 3 {
		t.Errorf("entries = %d, %v", total, err)
	}
}
