package monitor

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/patrolon/patrolon-protocol/agentmsg"
	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"
	"github.com/patrolon/patrolon-protocol/ingest"

	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/store"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

type discardPub struct{}

func (discardPub) Publish(string, any) {}

func count(t *testing.T, pool *pgxpool.Pool, sql string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), sql).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestTimedRules covers what only happens as time passes.
func TestTimedRules(t *testing.T) {
	url := testdb.New(t)
	ctx := context.Background()
	pool, err := database.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	log := slog.New(slog.DiscardHandler)
	if err := database.Migrate(ctx, pool, migrations.FS, log); err != nil {
		t.Fatal(err)
	}
	s := &Service{DB: pool, Pub: discardPub{}, Log: log, OfflineAfter: time.Minute, Thresholds: Thresholds{CPU: 90, Memory: 90, Disk: 90}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// One webhook channel, so that notifications reach the outbox.
	_, err = pool.Exec(ctx, `INSERT INTO notification_channels (kind, settings_enc, enabled) VALUES ('webhook', ''::bytea, true)`)
	must(err)
	var agentID string
	must(pool.QueryRow(ctx, `INSERT INTO agents (public_key, kind) VALUES ('k', 'linux') RETURNING id::text`).Scan(&agentID))
	hostID, err := s.Hello(ctx, agentID, "10.0.0.2", agentmsg.Hello{Host: domain.Host{Name: "nas"}})
	must(err)
	now := time.Now()
	const active = `SELECT count(*) FROM incidents WHERE state <> 'resolved'`

	// A non zero exit waits for the grace period.
	must(s.Events(ctx, hostID, []domain.Event{{
		ID: "die-1", ResourceID: "c1", Type: domain.EventContainerDie, OccurredAt: now,
		Data: map[string]string{domain.DataExitCode: "1", "name": "web"},
	}}))
	must(s.Tick(ctx, now.Add(time.Second)))
	if got := count(t, pool, active); got != 0 {
		t.Fatalf("opened within the grace period: %d", got)
	}
	must(s.Tick(ctx, now.Add(11*time.Second)))
	if got := count(t, pool, active); got != 1 {
		t.Fatalf("incidents after grace = %d", got)
	}
	must(s.Events(ctx, hostID, []domain.Event{{ID: "start-1", ResourceID: "c1", Type: domain.EventContainerStart, OccurredAt: now.Add(20 * time.Second)}}))
	must(s.Tick(ctx, now.Add(51*time.Second)))
	if got := count(t, pool, active); got != 0 {
		t.Fatalf("still open after recovery: %d", got)
	}
	if got := count(t, pool, `SELECT count(*) FROM outbox`); got != 2 {
		t.Errorf("outbox = %d, want open and resolve", got)
	}

	// A silent agent opens one incident; failures below it stay quiet.
	must(s.SweepOffline(ctx, now.Add(2*time.Minute)))
	must(s.SweepOffline(ctx, now.Add(3*time.Minute)))
	if got := count(t, pool, active); got != 1 {
		t.Fatalf("offline incidents = %d", got)
	}
	queued := count(t, pool, `SELECT count(*) FROM outbox`)
	must(s.Events(ctx, hostID, []domain.Event{{ID: "oom-1", ResourceID: "c1", Type: domain.EventContainerOOM, OccurredAt: now}}))
	if got := count(t, pool, `SELECT count(*) FROM outbox`); got != queued {
		t.Errorf("notified below an offline host")
	}
	must(s.Heartbeat(ctx, agentID, hostID))
	if got := count(t, pool, `SELECT count(*) FROM incidents WHERE fingerprint LIKE 'offline:%' AND state = 'resolved'`); got != 1 {
		t.Errorf("offline incident not resolved: %d", got)
	}

	// Usage above the threshold has to last.
	sample := func(at time.Time, cpu float64) {
		t.Helper()
		must(s.Metrics(ctx, hostID, []domain.MetricSample{{At: at, Values: map[string]float64{domain.MetricCPUPercent: cpu}}}))
	}
	const cpuOpen = `SELECT count(*) FROM incidents WHERE fingerprint LIKE 'cpu:%' AND state = 'open'`
	start := now.Add(-20 * time.Minute)
	sample(start, 99)
	sample(start.Add(time.Minute), 99)
	if count(t, pool, cpuOpen) != 0 {
		t.Fatal("threshold opened immediately")
	}
	sample(start.Add(6*time.Minute), 99)
	if count(t, pool, cpuOpen) != 1 {
		t.Fatal("threshold did not open")
	}
	sample(start.Add(7*time.Minute), 10)
	sample(start.Add(13*time.Minute), 10)
	if count(t, pool, cpuOpen) != 0 {
		t.Fatal("threshold did not resolve")
	}

	// A container that shares the host name keeps its own samples.
	must(s.Inventory(ctx, hostID, agentmsg.InventorySnapshot{Resources: []domain.Resource{
		{Kind: domain.KindContainer, ExternalID: "nas", Name: "nas", Status: domain.StatusHealthy},
	}}))
	before := count(t, pool, `SELECT count(*) FROM metric_samples WHERE entity_id IN (SELECT id FROM hosts)`)
	must(s.Metrics(ctx, hostID, []domain.MetricSample{{EntityID: "nas", At: now, Values: map[string]float64{domain.MetricCPUPercent: 400}}}))
	if got := count(t, pool, `SELECT count(*) FROM metric_samples WHERE entity_id IN (SELECT id FROM hosts)`); got != before {
		t.Errorf("container samples written to the host")
	}

	// Rollups, queries over every resolution and retention.
	s.dirty = start // as the periodic job does after a restart
	must(s.Rollup(ctx, time.Now()))
	if count(t, pool, `SELECT count(*) FROM metric_rollups WHERE resolution = 60`) == 0 ||
		count(t, pool, `SELECT count(*) FROM metric_rollups WHERE resolution = 900`) == 0 {
		t.Fatal("no rollups")
	}
	for _, span := range []time.Duration{time.Hour, 24 * time.Hour, 20 * 24 * time.Hour} {
		res, err := s.Query(ctx, clientmsg.MetricsQueryRequest{EntityID: hostID, From: time.Now().Add(-span), To: time.Now()})
		must(err)
		if len(res.Points) == 0 || len(res.Points) > maxPoints {
			t.Errorf("span %s: %d points", span, len(res.Points))
		}
	}
	must(s.Cleanup(ctx, time.Now().Add(72*time.Hour)))
	if got := count(t, pool, `SELECT count(*) FROM metric_samples`); got != 0 {
		t.Errorf("raw samples after retention = %d", got)
	}

	// A removed container ends its incident and leaves the list.
	must(s.Inventory(ctx, hostID, agentmsg.InventorySnapshot{}))
	if got := count(t, pool, active); got != 0 {
		t.Errorf("open incidents of removed containers = %d", got)
	}
	resources, err := store.HostResources(ctx, pool, hostID)
	must(err)
	if len(resources) != 0 {
		t.Errorf("resources = %+v", resources)
	}
}

// TestCustomResources covers escalation, ownership, the per key limit and
// removal.
func TestCustomResources(t *testing.T) {
	ctx := context.Background()
	pool, err := database.Open(ctx, testdb.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	log := slog.New(slog.DiscardHandler)
	if err := database.Migrate(ctx, pool, migrations.FS, log); err != nil {
		t.Fatal(err)
	}
	s := &Service{DB: pool, Pub: discardPub{}, Log: log}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key := func(name string) string {
		t.Helper()
		var id string
		must(pool.QueryRow(ctx, `INSERT INTO api_keys (name, key_hash, scope) VALUES ($1, $2, 'ingest') RETURNING id::text`, name, []byte(name)).Scan(&id))
		return id
	}
	mine, other := key("mine"), key("other")
	_, err = pool.Exec(ctx, `INSERT INTO notification_channels (kind, settings_enc, enabled) VALUES ('webhook', ''::bytea, true)`)
	must(err)
	put := func(status domain.Status) {
		t.Helper()
		must(s.CustomResources(ctx, mine, []ingest.Resource{{ExternalID: "a/b", Name: "job", Status: status}}))
	}

	// A rise in severity is told once.
	put(domain.StatusDegraded)
	put(domain.StatusDown)
	put(domain.StatusDown)
	put(domain.StatusDegraded)
	const queued = `SELECT count(*) FROM outbox`
	if got := count(t, pool, queued); got != 2 {
		t.Fatalf("notifications = %d, want open and escalation", got)
	}
	if got := count(t, pool, `SELECT count(*) FROM outbox WHERE payload->'notification'->>'title' LIKE 'Now critical:%'`); got != 1 {
		t.Errorf("escalation messages = %d", got)
	}

	if err := s.DeleteCustomResource(ctx, other, "a/b"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete by another key = %v", err)
	}
	must(s.DeleteCustomResource(ctx, mine, "a/b"))
	if got := count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved'`); got != 0 {
		t.Errorf("incident still open after delete")
	}
	if err := s.DeleteCustomResource(ctx, mine, "a/b"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second delete = %v", err)
	}

	many := make([]ingest.Resource, maxCustomPerKey)
	for i := range many {
		many[i] = ingest.Resource{ExternalID: strconv.Itoa(i), Name: "n", Status: domain.StatusHealthy}
	}
	must(s.CustomResources(ctx, mine, many))
	over := []ingest.Resource{{ExternalID: "one-more", Name: "n"}}
	if err := s.CustomResources(ctx, mine, over); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("over the limit = %v", err)
	}
	must(s.CustomResources(ctx, mine, many[:1])) // updates stay possible
	must(s.CustomResources(ctx, other, over))

	// Another key cannot write to what a live key owns.
	taken := []ingest.Resource{{ExternalID: "1", Name: "stolen", Status: domain.StatusDown}}
	if err := s.CustomResources(ctx, other, taken); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("status of another key = %v", err)
	}
	event := ingest.Events{Events: []domain.Event{{ID: "e1", ResourceID: "1", Type: "x"}}}
	sample := ingest.Metrics{Samples: []domain.MetricSample{{EntityID: "1", Values: map[string]float64{"v": 1}}}}
	if err := s.CustomEvents(ctx, other, event); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("event of another key = %v", err)
	}
	if err := s.CustomMetrics(ctx, other, sample); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("metric of another key = %v", err)
	}
	must(s.CustomEvents(ctx, mine, event))
	must(s.CustomMetrics(ctx, mine, sample))

	// What a revoked key left behind can be removed.
	_, err = pool.Exec(ctx, `UPDATE api_keys SET revoked_at = now() WHERE id = $1`, mine)
	must(err)
	must(s.DeleteCustomResource(ctx, other, "0"))
	sample.Samples[0].EntityID = "1"
	must(s.CustomMetrics(ctx, other, sample))
	must(s.CustomResources(ctx, other, taken))
	if got := count(t, pool, `SELECT count(*) FROM resources r JOIN api_keys k ON k.id = r.api_key_id
		WHERE r.external_id = '1' AND k.name = 'other'`); got != 1 {
		t.Error("abandoned resource not taken over")
	}
}

func TestChecksAreBounded(t *testing.T) {
	for _, target := range []string{
		"http://169.254.169.254/latest", "http://[fe80::1]/", "http://[::ffff:169.254.169.254]/", "http://0.0.0.0/",
	} {
		c := clientmsg.Check{Name: "c", Type: CheckHTTP, Target: target}
		if err := validCheck(&c, false); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%s = %v", target, err)
		}
	}
	c := clientmsg.Check{Name: "c", Type: CheckTCP, Target: "169.254.169.254:80"}
	if err := validCheck(&c, false); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("tcp = %v", err)
	}

	// The dialer judges what a redirect or a name leads to.
	redirect := httptest.NewServer(http.RedirectHandler("http://169.254.169.254/latest", http.StatusFound))
	defer redirect.Close()
	if err := probe(t.Context(), clientmsg.Check{Type: CheckHTTP, Target: redirect.URL, TimeoutSeconds: 2}, false); err == nil {
		t.Error("redirect to the metadata service succeeded")
	}
	if _, err := checkDialer(false).DialContext(t.Context(), "tcp", "169.254.169.254:80"); !errors.Is(err, errBlockedTarget) {
		t.Errorf("dial = %v", err)
	}
	ok := httptest.NewServer(http.NotFoundHandler())
	defer ok.Close()
	if err := probe(t.Context(), clientmsg.Check{Type: CheckHTTP, Target: ok.URL, TimeoutSeconds: 2, ExpectedStatus: 404}, false); err != nil {
		t.Errorf("loopback stays allowed: %v", err)
	}
}

func TestCheckTargetGuard(t *testing.T) {
	// refused always, refused only in strict mode, never refused
	always := []string{
		"169.254.169.254", "168.63.129.16", "192.0.0.192", "100.100.100.200", "0.0.0.0", "::", "fd00:ec2::254",
		"::ffff:168.63.129.16", "::169.254.169.254", "::192.0.0.192",
		"2002:a9fe:a9fe::1", "2002:a83f:8110::", "64:ff9b::a9fe:a9fe", "64:ff9b::a83f:8110",
		"64:ff9b:1::a9fe:a9fe",           // /96
		"64:ff9b:1:a9fe:a9:fe00::",       // /48
		"64:ff9b:1:a9:fe:a9fe::",         // /56
		"64:ff9b:1:0:a9:fea9:fe00:0",     // /64
		"64:ff9b:1:a9fe:a9:fe00:808:808", // /48 with a set suffix
		"fe80::1%en0",
	}
	strict := []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.10", "100.64.0.1",
		"::1", "fc00::1", "fd12:3456::1", "::ffff:127.0.0.1", "::ffff:192.168.1.10", "::10.0.0.1",
		"2002:c0a8:10a::1", "64:ff9b::7f00:1", "64:ff9b:1::c0a8:10a",
	}
	never := []string{
		"8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:4860:4860::8888", "2002:808:808::1",
		"64:ff9b::808:808", "64:ff9b:1::808:808",
	}
	for _, c := range []struct {
		hosts           []string
		open, onlyLocal bool
	}{{always, true, true}, {strict, false, true}, {never, false, false}} {
		for _, host := range c.hosts {
			if got := blocked(host, false); got != c.open {
				t.Errorf("%s refused = %v by default", host, got)
			}
			if got := blocked(host, true); got != c.onlyLocal {
				t.Errorf("%s refused = %v in strict mode", host, got)
			}
		}
	}

	for _, blockPrivate := range []bool{false, true} {
		if blocked("nas.local", blockPrivate) {
			t.Error("a name is judged when dialing")
		}
		control := checkDialer(blockPrivate).ControlContext
		if err := control(t.Context(), "tcp", "nas.local:80", nil); !errors.Is(err, errBlockedTarget) {
			t.Errorf("unparsed address at dial = %v", err)
		}
	}

	// Strict mode refuses literals when saving and names when dialing.
	c := clientmsg.Check{Name: "c", Type: CheckTCP, Target: "192.168.1.10:80"}
	if err := validCheck(&c, true); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("private literal in strict mode = %v", err)
	}
	ok := httptest.NewServer(http.NotFoundHandler())
	defer ok.Close()
	_, port, err := net.SplitHostPort(ok.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c = clientmsg.Check{Type: CheckTCP, Target: net.JoinHostPort("localhost", port), TimeoutSeconds: 2}
	if err := validCheck(&clientmsg.Check{Name: "c", Type: CheckTCP, Target: c.Target}, true); err != nil {
		t.Errorf("name when saving = %v", err)
	}
	if err := probe(t.Context(), c, false); err != nil {
		t.Errorf("localhost by default = %v", err)
	}
	if err := probe(t.Context(), c, true); err == nil {
		t.Error("localhost reached in strict mode")
	}
}

func TestQuotas(t *testing.T) {
	ctx := context.Background()
	pool, err := database.Open(ctx, testdb.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	log := slog.New(slog.DiscardHandler)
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
	exec(`INSERT INTO checks (name, kind, definition) SELECT 'c', 'tcp', '{}' FROM generate_series(1, $1::int)`, maxChecks)
	over := clientmsg.Check{Name: "c", Type: CheckTCP, Target: "example.com:80"}
	if _, err := s.SaveCheck(ctx, over); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("check over the limit = %v", err)
	}

	var host string
	if err := pool.QueryRow(ctx, `WITH a AS (INSERT INTO agents (public_key, kind) VALUES ('k', 'linux') RETURNING id)
		INSERT INTO hosts (agent_id, name) SELECT id, 'h' FROM a RETURNING id::text`).Scan(&host); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO resources (host_id, kind, external_id, name, removed_at)
		SELECT $1::uuid, 'container', 'old' || n, 'n', now() - make_interval(secs => n) FROM generate_series(1, $2::int) n`,
		host, maxHostResources)
	snapshot := agentmsg.InventorySnapshot{Resources: []domain.Resource{
		{Kind: domain.KindContainer, ExternalID: "web"}, {Kind: domain.KindContainer, ExternalID: "db"},
	}}
	if err := s.Inventory(ctx, host, snapshot); err != nil {
		t.Fatal(err)
	}
	if got := count(t, pool, `SELECT count(*) FROM resources`); got != maxHostResources {
		t.Errorf("rows = %d, want %d", got, maxHostResources)
	}
	// The longest removed ones went.
	if got := count(t, pool, `SELECT count(*) FROM resources WHERE external_id IN ('old1', 'web', 'db')`); got != 3 {
		t.Errorf("newest rows kept = %d", got)
	}
}
