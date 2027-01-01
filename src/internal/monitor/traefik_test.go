package monitor

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"slices"
	"strings"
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

func TestAppValidation(t *testing.T) {
	png := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\n0000"))
	valid := clientmsg.App{Name: "a", URL: "https://a.example.com", Icon: png}
	if err := validApp(&valid); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*clientmsg.App){
		"script url":  func(a *clientmsg.App) { a.URL = "javascript:alert(1)" },
		"user info":   func(a *clientmsg.App) { a.URL = "https://u:p@example.com" },
		"no host":     func(a *clientmsg.App) { a.URL = "http://:80" },
		"space":       func(a *clientmsg.App) { a.URL = "https://a.example.com/a b" },
		"leading":     func(a *clientmsg.App) { a.URL = " https://a.example.com" },
		"control":     func(a *clientmsg.App) { a.URL = "https://a.example.com/\u0085" },
		"svg":         func(a *clientmsg.App) { a.Icon = "data:image/svg+xml;base64,PHN2Zz4=" },
		"wrong bytes": func(a *clientmsg.App) { a.Icon = strings.Replace(png, "png", "jpeg", 1) },
		"large icon":  func(a *clientmsg.App) { a.Icon = png + strings.Repeat("A", clientmsg.MaxAppIconBytes) },
		"no name":     func(a *clientmsg.App) { a.Name = " " },
	} {
		a := valid
		change(&a)
		if err := validApp(&a); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for image, want := range map[string]string{"nginx": "", "nginx:latest": "", "reg:5000/a": "", "reg:5000/a:v2@sha256:abc": "v2"} {
		if got := imageTag(image); got != want {
			t.Errorf("imageTag(%q) = %q, want %q", image, got, want)
		}
	}
}

type recordPub struct{ types []string }

func (p *recordPub) Publish(msgType string, _ any) { p.types = append(p.types, msgType) }

func TestTraefikAndApps(t *testing.T) {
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
	hostID, err := s.Hello(ctx, agentID, "10.0.0.3", agentmsg.Hello{Host: domain.Host{Name: "edge", OS: domain.OSTraefik}})
	must(err)

	route := domain.Resource{
		Kind: domain.KindRoute, ExternalID: "route:web@docker", Name: "web@docker", Status: domain.StatusHealthy,
		Attributes: map[string]string{domain.RouteURL: "https://web.example.com", domain.RouteService: "service:web"},
	}
	service := func(up string) domain.Resource {
		return domain.Resource{
			Kind: domain.KindService, ExternalID: "service:web", Name: "web", Status: domain.StatusHealthy,
			Attributes: map[string]string{domain.ServiceServersUp: up, domain.ServiceServersTotal: "2"},
		}
	}
	// The agent calls a certificate healthy until it has expired.
	cert := func(left time.Duration) domain.Resource {
		return domain.Resource{
			Kind: domain.KindCertificate, ExternalID: "cert:web", Name: "web.example.com", Status: domain.StatusHealthy,
			Attributes: map[string]string{domain.CertNotAfter: time.Now().Add(left).Format(time.RFC3339)},
		}
	}
	day := 24 * time.Hour
	send := func(resources ...domain.Resource) {
		t.Helper()
		must(s.Inventory(ctx, hostID, agentmsg.InventorySnapshot{Resources: resources}))
	}
	active := func(prefix, severity string) int {
		t.Helper()
		return count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved' AND severity = '`+severity+
			`' AND fingerprint LIKE '`+prefix+`:%'`)
	}

	send(route, service("1"), cert(10*day))
	if active(fpService, "warning") != 1 || active(fpCert, "warning") != 1 || count(t, pool, `SELECT count(*) FROM incidents`) != 2 {
		t.Fatal("partial service and certificate")
	}
	send(route, service("0"), cert(2*day))
	if active(fpService, "critical") != 1 || active(fpCert, "critical") != 1 || count(t, pool, `SELECT count(*) FROM incidents`) != 2 {
		t.Fatal("no escalation in place")
	}

	suggestions, err := s.AppSuggestions(ctx)
	must(err)
	if len(suggestions) != 1 || suggestions[0].Name != "web" || suggestions[0].Status != domain.StatusDown {
		t.Fatalf("suggestions = %+v", suggestions)
	}
	saved, err := s.SaveApp(ctx, clientmsg.App{Name: "Web", URL: "https://web.example.com/", ResourceID: suggestions[0].ResourceID})
	must(err)
	if saved.Status != domain.StatusDown || saved.StatusSince == nil || saved.UptimePercent != nil {
		t.Fatalf("saved = %+v", saved)
	}
	if suggestions, err = s.AppSuggestions(ctx); err != nil || len(suggestions) != 0 {
		t.Fatalf("suggestions after save = %+v, %v", suggestions, err)
	}

	send(route, service("2"), cert(90*day))
	if count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved'`) != 0 {
		t.Fatal("incidents stayed open")
	}
	must(s.Metrics(ctx, hostID, []domain.MetricSample{{At: time.Now(), Values: map[string]float64{domain.MetricRequestsPerSec: 1}}}))
	s.uptimes = nil
	apps, err := s.Apps(ctx)
	must(err)
	if !apps.TraefikConnected || apps.Items[0].Status != domain.StatusHealthy || apps.Items[0].UptimePercent == nil {
		t.Fatalf("apps = %+v", apps.Items[0])
	}

	// An unreadable Traefik makes the linked route unknown, and that is announced.
	system := func(status domain.Status) domain.Resource {
		return domain.Resource{Kind: domain.KindSystem, ExternalID: domain.SystemExternalID, Name: "edge", Status: status}
	}
	pub := &recordPub{}
	s.Pub = pub
	send(route, service("2"), cert(90*day), system(domain.StatusHealthy))
	for _, status := range []domain.Status{domain.StatusDown, domain.StatusHealthy} {
		pub.types = nil
		send(route, service("2"), cert(90*day), system(status))
		if !slices.Contains(pub.types, clientmsg.AppsChanged) {
			t.Errorf("system %s not announced: %v", status, pub.types)
		}
	}

	// A broken router warns, and removal ends the incident.
	route.Attributes[domain.RouteError] = "no such middleware"
	send(route)
	if active(fpRoute, "warning") != 1 {
		t.Fatal("router error not reported")
	}
	send()
	if count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved'`) != 0 {
		t.Fatal("incidents of removed resources stayed open")
	}
	// The link to a removed resource survives an edit and says nothing.
	saved, err = s.SaveApp(ctx, saved)
	must(err)
	if saved.Status != "" || saved.ResourceID == "" {
		t.Fatalf("saved = %+v", saved)
	}
	must(s.RemoveApp(ctx, saved.ID))
}
