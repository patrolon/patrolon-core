package monitor

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/store"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

func TestAppHealthCheck(t *testing.T) {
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
	pub := &recordPub{}
	s := &Service{DB: pool, Pub: pub, Log: log}

	var failing atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failing.Load() {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	for _, bad := range []string{"ftp://example.com", "http://u:p@example.com", "http://169.254.169.254/"} {
		if _, err := s.SaveApp(ctx, clientmsg.App{Name: "a", URL: server.URL, HealthURL: bad}); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%s = %v", bad, err)
		}
	}

	app, err := s.SaveApp(ctx, clientmsg.App{Name: "App", URL: server.URL, HealthURL: server.URL + "/health"})
	must(err)
	if app.HealthURL != server.URL+"/health" || app.Status != domain.StatusUnknown || app.StatusSince != nil {
		t.Fatalf("saved = %+v", app)
	}

	run := func() {
		t.Helper()
		_, err := pool.Exec(ctx, `UPDATE checks SET next_run_at = now()`)
		must(err)
		due, err := s.claimDue(ctx, maxChecks)
		must(err)
		for _, c := range due {
			must(s.runCheck(ctx, c))
		}
	}
	listed := func() clientmsg.App {
		t.Helper()
		s.uptimes = nil
		apps, err := s.Apps(ctx)
		must(err)
		return apps.Items[0]
	}
	run()
	if a := listed(); a.Status != domain.StatusHealthy || a.StatusSince == nil || a.UptimePercent == nil {
		t.Fatalf("healthy = %+v", a)
	}
	failing.Store(true)
	pub.types = nil
	run()
	run()
	run()
	if a := listed(); a.Status != domain.StatusDown {
		t.Fatalf("down = %+v", a)
	}
	if count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved'`) != 1 {
		t.Fatal("no incident")
	}
	if count(t, pool, `SELECT count(*) FROM checks`) != 1 {
		t.Fatal("one check")
	}

	// The check is not the user's.
	var checkID string
	must(pool.QueryRow(ctx, `SELECT id::text FROM checks`).Scan(&checkID))
	if checks, err := s.Checks(ctx); err != nil || len(checks) != 0 {
		t.Fatalf("checks = %v, %v", checks, err)
	}
	if err := s.DeleteCheck(ctx, checkID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete = %v", err)
	}
	if _, err := s.SaveCheck(ctx, clientmsg.Check{ID: checkID, Name: "x", Type: CheckHTTP, Target: server.URL}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update = %v", err)
	}

	// A rename keeps status and incident, a new url starts over.
	app.Name = "Renamed"
	app, err = s.SaveApp(ctx, app)
	must(err)
	if app.Status != domain.StatusDown || count(t, pool, `SELECT count(*) FROM resources
		WHERE name = 'Renamed' AND kind = 'check' AND removed_at IS NULL`) != 1 ||
		count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved'`) != 1 {
		t.Fatalf("renamed = %+v", app)
	}
	app.HealthURL = server.URL + "/other"
	app, err = s.SaveApp(ctx, app)
	must(err)
	if app.Status != domain.StatusUnknown || count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved'`) != 0 {
		t.Fatalf("new url = %+v", app)
	}

	app.HealthURL = ""
	app, err = s.SaveApp(ctx, app)
	must(err)
	removed := func() bool {
		return count(t, pool, `SELECT count(*) FROM checks`) == 0 &&
			count(t, pool, `SELECT count(*) FROM resources WHERE kind = 'check' AND removed_at IS NULL`) == 0
	}
	if app.Status != "" || !removed() {
		t.Fatalf("cleared = %+v", app)
	}

	// The limit covers health checks and leaves no half saved app.
	for i := range maxChecks {
		_, err := s.SaveCheck(ctx, clientmsg.Check{Name: strconv.Itoa(i), Type: CheckHTTP, Target: server.URL})
		must(err)
	}
	app.HealthURL = server.URL
	if _, err := s.SaveApp(ctx, app); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("over the limit = %v", err)
	}
	_, err = pool.Exec(ctx, `DELETE FROM checks`)
	must(err)
	_, err = pool.Exec(ctx, `DELETE FROM resources WHERE kind = 'check'`)
	must(err)

	app, err = s.SaveApp(ctx, app)
	must(err)
	must(s.RemoveApp(ctx, app.ID))
	if !removed() {
		t.Fatal("check outlived its app")
	}
}
