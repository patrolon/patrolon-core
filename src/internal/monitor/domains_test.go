package monitor

import (
	"context"
	"log/slog"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/domaincheck"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

type fakeLookup struct {
	result domaincheck.Result
	calls  int
}

func (f *fakeLookup) Lookup(context.Context, string) domaincheck.Result {
	f.calls++
	return f.result
}

// The default lookup refuses this machine and private networks.
func TestDomainLookupGuard(t *testing.T) {
	dial := NewDomainLookup().Dial
	for _, address := range []string{
		"127.0.0.1:443", "localhost:443", "10.0.0.1:43", "192.168.1.1:443", "169.254.169.254:443",
		"100.64.0.1:443", "[::1]:443", "[fd00::1]:443", "[::ffff:127.0.0.1]:443",
	} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		conn, err := dial(ctx, "tcp", address)
		cancel()
		if err == nil {
			_ = conn.Close()
			t.Errorf("%s was dialed", address)
		}
	}
}

func TestDomains(t *testing.T) {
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
	fake := &fakeLookup{}
	s := &Service{DB: pool, Pub: discardPub{}, Log: log, DomainLookup: fake}
	now := time.Now()
	day := 24 * time.Hour
	active := func(prefix, severity string) int {
		t.Helper()
		return count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved' AND severity = '`+severity+`'
			AND fingerprint LIKE '`+prefix+`:%'`)
	}
	open := func() int {
		t.Helper()
		return count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved'`)
	}

	for _, bad := range []clientmsg.DomainRequest{{Name: "10.0.0.1"}, {Name: "a.com", ExpiresOn: "soon"}} {
		if _, err := s.SaveDomain(ctx, bad); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
	added, err := s.SaveDomain(ctx, clientmsg.DomainRequest{Name: "Example.DE", ExpiresOn: now.Add(20 * day).Format(time.DateOnly)})
	must(err)
	if added.Name != "example.de" || added.Status != domain.StatusUnknown || added.Source != clientmsg.DomainExpiryManual {
		t.Fatalf("added = %+v", added)
	}
	if active(fpDomainExpiry, "warning") != 1 {
		t.Fatal("manual date does not warn")
	}
	if _, err := s.SaveDomain(ctx, clientmsg.DomainRequest{Name: "example.de"}); err == nil {
		t.Fatal("added twice")
	}
	if _, err := s.SaveDomain(ctx, clientmsg.DomainRequest{ID: added.ID, Name: "other.de"}); err == nil {
		t.Fatal("renamed")
	}
	due, err := s.claimDomains(ctx, 10)
	must(err)
	// Until the check is recorded the claim is only a short lease.
	if len(due) != 1 || count(t, pool, `SELECT count(*) FROM domains WHERE next_check_at <= now() + interval '6 minutes'`) != 1 {
		t.Fatalf("due = %v", due)
	}

	published := now.Add(5 * day).UTC()
	first := domaincheck.Result{
		Registration: &domaincheck.Registration{Registrar: "Reg, Inc.", Expires: published, Source: clientmsg.DomainExpiryRDAP},
		Certificate:  &domaincheck.Certificate{Expires: now.Add(2 * day), Issuer: "CA 1"},
		A:            []string{"1.1.1.1"}, AAAA: []string{}, MX: []string{}, NS: []string{"ns1.example.net"},
		Icon: new("data:image/png;base64,iVBORw0KGgo="),
	}
	check := func(r domaincheck.Result) clientmsg.Domain {
		t.Helper()
		fake.result = r
		must(s.checkDomain(ctx, added.ID, added.Name, time.Second))
		list, err := s.Domains(ctx)
		must(err)
		return list[0]
	}
	history := func() []string {
		t.Helper()
		changed, err := s.DomainHistory(ctx, added.ID)
		must(err)
		var fields []string
		for _, c := range changed {
			fields = append(fields, c.Field)
		}
		slices.Sort(fields)
		return fields
	}

	got := check(first)
	if got.Source != clientmsg.DomainExpiryRDAP || got.Status != domain.StatusDegraded || len(history()) != 0 {
		t.Fatalf("first = %+v, %v", got, history())
	}
	if active(fpDomainExpiry, "critical") != 1 || active(fpDomainCert, "critical") != 1 || open() != 2 {
		t.Fatal("expiry not reported")
	}

	// A failed check keeps what was known and reports no change.
	got = check(domaincheck.Result{Problems: []string{"dns: no answer"}})
	if got.Registrar != "Reg, Inc." || len(got.NS) != 1 || got.Problem == "" || got.CertExpiresAt == nil || got.Icon != *first.Icon ||
		len(history()) != 0 || open() != 2 {
		t.Fatalf("after failure = %+v", got)
	}
	// Another source spells the registrar differently.
	other := first
	other.Registration = &domaincheck.Registration{Registrar: "REG INC LTD", Source: clientmsg.DomainExpiryWHOIS}
	check(other)
	if len(history()) != 0 {
		t.Fatalf("history = %v", history())
	}

	renewed := first
	renewed.Registration = &domaincheck.Registration{Registrar: "Thief", Expires: now.Add(400 * day), Source: clientmsg.DomainExpiryRDAP}
	renewed.Certificate = &domaincheck.Certificate{Expires: now.Add(90 * day), Issuer: "CA 2"}
	renewed.A, renewed.MX, renewed.NS = []string{"2.2.2.2"}, []string{"mx.thief.example"}, []string{"ns.thief.example"}
	got = check(renewed)
	if want := []string{"a", "certIssuer", "expiresAt", "mx", "ns", "registrar"}; !slices.Equal(history(), want) {
		t.Fatalf("history = %v", history())
	}
	if got.Status != domain.StatusHealthy || open() != 3 || active(fpDomainNS, "warning") != 1 ||
		active(fpDomainMX, "warning") != 1 || active(fpDomainRegistrar, "warning") != 1 {
		t.Fatalf("after change = %+v, open %d", got, open())
	}
	// Changes close by themselves after a day.
	must(s.Tick(ctx, time.Now().Add(changeHold+time.Minute)))
	if open() != 0 {
		t.Fatal("change incidents stayed open")
	}

	// WHOIS standing in for RDAP changes neither the date nor the incidents.
	near := renewed
	near.Registration = &domaincheck.Registration{Expires: now.Add(20 * day), Source: clientmsg.DomainExpiryRDAP}
	near.Certificate = &domaincheck.Certificate{Expires: now.Add(2 * day), Issuer: "CA 2"}
	check(near)
	kept := history()
	whois := near
	whois.Registration = &domaincheck.Registration{Expires: now.Add(300 * day), Source: clientmsg.DomainExpiryWHOIS}
	if got := check(whois); got.Source != clientmsg.DomainExpiryRDAP || !slices.Equal(history(), kept) ||
		active(fpDomainExpiry, "warning") != 1 || active(fpDomainCert, "critical") != 1 {
		t.Fatalf("whois = %+v, %v", got, history())
	}
	// Without RDAP for long enough, WHOIS counts.
	_, err = pool.Exec(ctx, `UPDATE domains SET facts = jsonb_set(facts, '{rdapAt}', '"2000-01-01T00:00:00Z"')`)
	must(err)
	if got := check(whois); got.Source != clientmsg.DomainExpiryWHOIS || active(fpDomainExpiry, "warning") != 0 {
		t.Fatalf("stale rdap = %+v", got)
	}
	// A later certificate lowers the severity even within the window.
	near.Certificate = &domaincheck.Certificate{Expires: now.Add(10 * day), Issuer: "CA 2"}
	near.Registration = nil
	check(near)
	if active(fpDomainCert, "critical") != 0 || active(fpDomainCert, "warning") != 1 {
		t.Fatal("certificate severity kept")
	}
	// A recorded check is due again in half a day.
	if count(t, pool, `SELECT count(*) FROM domains WHERE next_check_at > now() + interval '11 hours'`) != 1 {
		t.Fatal("next check not scheduled")
	}
	must(s.Tick(ctx, time.Now().Add(changeHold+time.Minute)))
	renewed.Registration = nil

	// History is bounded.
	for i := range maxDomainChanges + 5 {
		renewed.A = []string{"10.0." + strconv.Itoa(i) + ".1"}
		fake.result = renewed
		must(s.checkDomain(ctx, added.ID, added.Name, time.Second))
	}
	if got := count(t, pool, `SELECT count(*) FROM domain_changes WHERE field = 'a'`); got != maxDomainChanges {
		t.Fatalf("history = %d", got)
	}
	if count(t, pool, `SELECT count(*) FROM domain_changes WHERE field = 'ns'`) == 0 {
		t.Fatal("rotating addresses pushed out the name server history")
	}

	// Refresh works once in a while.
	_, err = pool.Exec(ctx, `UPDATE domains SET started_at = now() - interval '11 minutes'`)
	must(err)
	calls := fake.calls
	for range 3 {
		_, err = s.RefreshDomain(ctx, added.ID)
		must(err)
	}
	if fake.calls != calls+1 {
		t.Fatalf("refreshed %d times", fake.calls-calls)
	}

	_, err = pool.Exec(ctx, `INSERT INTO apps (name, url) VALUES ('a', 'https://app.example.org/x'),
		('b', 'http://10.0.0.1'), ('c', 'https://www.example.de'), ('d', 'http://nas.local')`)
	must(err)
	suggested, err := s.DomainSuggestions(ctx)
	must(err)
	if !slices.Equal(suggested, []clientmsg.DomainSuggestion{{Name: "example.org"}}) {
		t.Fatalf("suggested = %v", suggested)
	}

	renewed.Certificate = &domaincheck.Certificate{Expires: now.Add(-day), Issuer: "CA 2"}
	if got := check(renewed); got.Status != domain.StatusDown || active(fpDomainCert, "critical") != 1 {
		t.Fatalf("expired = %+v", got)
	}
	must(s.RemoveDomain(ctx, added.ID))
	if open() != 0 || count(t, pool, `SELECT count(*) FROM domain_changes`) != 0 {
		t.Fatal("removal left something")
	}
	must(s.checkDomain(ctx, added.ID, added.Name, time.Second))

	_, err = pool.Exec(ctx, `INSERT INTO domains (name) SELECT 'd' || i || '.com' FROM generate_series(1, $1::int) i`, maxDomains)
	must(err)
	if _, err := s.SaveDomain(ctx, clientmsg.DomainRequest{Name: "one-more.com"}); err == nil {
		t.Fatal("limit ignored")
	}
}
