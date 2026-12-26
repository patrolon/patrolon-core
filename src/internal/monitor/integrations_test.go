package monitor

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/nut/nuttest"
	"github.com/patrolon/patrolon-core/src/internal/store"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

func TestUPSState(t *testing.T) {
	for status, want := range map[string]string{
		"OL": upsOnline, "OL CHRG": upsOnline, "OL LB": upsOnline, "OB DISCHRG": upsOnBattery,
		"OB LB": upsLowBattery, "LB": upsLowBattery, "": upsUnknown, "WAIT": upsUnknown,
	} {
		if got := upsState(status); got != want {
			t.Errorf("upsState(%q) = %s, want %s", status, got, want)
		}
	}
}

func TestUPSDetails(t *testing.T) {
	// As an Eaton 5E reports, with what must not be kept.
	vars := map[string]string{
		"battery.charge": "100", "battery.charge.low": "20", "battery.runtime": "1234", "battery.type": "PbAc",
		"input.voltage": "231.0", "output.voltage": "230.0", "output.voltage.nominal": "230",
		"output.frequency": "50.0", "output.frequency.nominal": "50", "ups.load": "12",
		"ups.power": "84", "ups.power.nominal": "700", "ups.realpower": "50", "ups.realpower.nominal": "360",
		"ups.delay.shutdown": "20", "ups.delay.start": "30", "ups.timer.shutdown": "-1", "ups.timer.start": "-1",
		"ups.beeper.status": "enabled", "ups.status": "OL", "ups.firmware": "02.08.0014",
		"device.mfr": "EATON", "device.model": "5E 700 G2",
		"device.serial": "SECRET", "ups.serial": "SECRET",
	}
	values := upsValues(vars)
	want := map[string]float64{
		"batteryPercent": 100, "runtimeSeconds": 1234, "loadPercent": 12, "inputVoltage": 231,
		"outputVoltage": 230, "outputFrequencyHz": 50, "apparentPowerVA": 84, "realPowerWatts": 50,
	}
	if !maps.Equal(values, want) {
		t.Errorf("values = %v", values)
	}
	wantAttributes := map[string]string{
		"model": "5E 700 G2", "manufacturer": "EATON", "firmware": "02.08.0014", "batteryType": "PbAc",
		"beeperStatus": "enabled", "statusFlags": "OL", "batteryLowPercent": "20", "outputVoltageNominal": "230",
		"outputFrequencyNominalHz": "50", "apparentPowerNominalVA": "700", "realPowerNominalWatts": "360",
		"shutdownDelaySeconds": "20", "startDelaySeconds": "30",
	}
	if got := upsAttributes(vars); !maps.Equal(got, wantAttributes) {
		t.Errorf("attributes = %v", got)
	}

	bad := map[string]string{
		"battery.voltage": "NaN", "input.voltage": "Inf", "ups.load": "-3", "ups.power": "1e99",
		"ups.realpower": "12 W", "device.model": "a\u202eb" + strings.Repeat("x", 300), "ups.firmware": "\u200b",
	}
	if got := upsValues(bad); len(got) != 0 {
		t.Errorf("values = %v", got)
	}
	got := upsAttributes(bad)
	if model := got["model"]; len(got) != 1 || !strings.HasPrefix(model, "abx") || len(model) != maxUPSText {
		t.Errorf("attributes = %q", got)
	}
}

func TestValidIntegration(t *testing.T) {
	ok := clientmsg.Integration{Type: "nut", Name: "ups", Host: "nas.local"}
	if err := validIntegration(&ok); err != nil || ok.Port != 3493 {
		t.Fatalf("%+v: %v", ok, err)
	}
	for _, host := range []string{"192.168.1.10", "::1", "host.docker.internal", "my_nas"} {
		i := clientmsg.Integration{Type: "nut", Name: "ups", Host: host}
		if err := validIntegration(&i); err != nil {
			t.Errorf("%q = %v", host, err)
		}
	}
	for _, bad := range []clientmsg.Integration{
		{Type: "kuma", Name: "x", Host: "a"},
		{Type: "nut", Host: "a"},
		{Type: "nut", Name: "x"},
		{Type: "nut", Name: "x", Host: "http://a"},
		{Type: "nut", Name: "x", Host: "a:3493"},
		{Type: "nut", Name: "x", Host: "a b"},
		{Type: "nut", Name: "x", Host: "fe80::1%eth0"},
		{Type: "nut", Name: "x", Host: "a", Port: 70000},
	} {
		if err := validIntegration(&bad); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("%+v = %v", bad, err)
		}
	}
}

func TestUPSIntegration(t *testing.T) {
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
	if _, err := pool.Exec(ctx, `INSERT INTO notification_channels (kind, settings_enc, enabled) VALUES ('webhook', ''::bytea, true)`); err != nil {
		t.Fatal(err)
	}
	server := nuttest.New(t)
	unit := func(status string) {
		server.Units(map[string]map[string]string{"apc": {
			"ups.status": status, "battery.charge": "80", "ups.load": "23.5", "battery.runtime": "900", "device.model": "Back-UPS",
			"input.voltage": "229.5", "ups.delay.shutdown": "20", "ups.serial": "SECRET",
		}})
	}
	unit("OL")
	host, portText, err := net.SplitHostPort(server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}

	in := clientmsg.Integration{Type: "nut", Name: "Office", Host: host, Port: port}
	created, err := s.CreateIntegration(ctx, in)
	if err != nil || created.Status != "ok" || !slices.Equal(created.Devices, []string{"apc"}) || created.LastSyncAt == nil {
		t.Fatalf("create = %+v, %v", created, err)
	}
	if _, err := s.CreateIntegration(ctx, in); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("same server twice = %v", err)
	}
	resources, _, err := store.Resources(ctx, pool, "", "", 0)
	if err != nil || len(resources) != 1 {
		t.Fatalf("resources = %+v, %v", resources, err)
	}
	r := resources[0]
	if r.Kind != domain.KindUPS || r.HostID != "" || r.Status != domain.StatusHealthy || r.ExternalID != created.ID+"/apc" ||
		r.Attributes["upsStatus"] != upsOnline || r.Attributes["model"] != "Back-UPS" {
		t.Errorf("resource = %+v", r)
	}
	latest, err := s.Latest(ctx, []string{r.ID})
	if err != nil || len(latest) != 1 || latest[0].Values[domain.MetricBatteryPercent] != 80 ||
		latest[0].Values[domain.MetricLoadPercent] != 23.5 || latest[0].Values[domain.MetricRuntimeSeconds] != 900 ||
		latest[0].Values[domain.MetricInputVoltage] != 229.5 {
		t.Errorf("latest = %+v, %v", latest, err)
	}

	now := time.Now()
	poll := func(after time.Duration) {
		t.Helper()
		now = now.Add(after)
		if err := s.pollIntegration(ctx, polled{created.ID, host, port}, now); err != nil {
			t.Fatal(err)
		}
	}
	const (
		open     = `SELECT count(*) FROM incidents WHERE state <> 'resolved'`
		critical = `SELECT count(*) FROM incidents WHERE state <> 'resolved' AND severity = 'critical'`
		queued   = `SELECT count(*) FROM outbox`
		events   = `SELECT count(*) FROM events`
	)
	check := func(what string, wantOpen, wantCritical, wantQueued, wantEvents int) {
		t.Helper()
		got := [4]int{count(t, pool, open), count(t, pool, critical), count(t, pool, queued), count(t, pool, events)}
		if want := [4]int{wantOpen, wantCritical, wantQueued, wantEvents}; got != want {
			t.Fatalf("%s: open, critical, notifications, events = %v, want %v", what, got, want)
		}
	}
	check("healthy", 0, 0, 0, 0)
	unit("OB DISCHRG")
	poll(15 * time.Second)
	poll(15 * time.Second)
	check("on battery", 1, 0, 1, 1)
	unit("OB LB")
	poll(15 * time.Second)
	check("low battery", 1, 1, 2, 2)

	// A server that goes away leaves the unit incident and warns once, late.
	server.Reply("LIST UPS", "ERR DRIVER-NOT-CONNECTED\n")
	poll(15 * time.Second)
	poll(4 * time.Minute)
	check("unreachable, too early", 1, 1, 2, 2)
	if got := count(t, pool, `SELECT count(*) FROM resources WHERE status = 'unknown' AND attributes->>'upsStatus' = 'unknown'`); got != 1 {
		t.Errorf("unit not unknown")
	}
	list, err := s.Integrations(ctx)
	if err != nil || len(list) != 1 || list[0].Status != "error" || list[0].Error != "server answered DRIVER-NOT-CONNECTED" {
		t.Errorf("list = %+v, %v", list, err)
	}
	poll(2 * time.Minute)
	poll(15 * time.Second)
	check("unreachable", 2, 1, 3, 3)

	unit("OL CHRG")
	poll(15 * time.Second)
	check("back online", 0, 0, 5, 5)

	// A unit that cannot be read warns only after a while, and recovers.
	const live = `SELECT count(*) FROM resources WHERE removed_at IS NULL`
	warnings := func(title string) int {
		return count(t, pool, `SELECT count(*) FROM incidents WHERE state <> 'resolved' AND severity = 'warning' AND title LIKE '%`+title+`'`)
	}
	server.Reply("LIST VAR apc", "ERR DRIVER-NOT-CONNECTED\n")
	poll(time.Minute)
	poll(4 * time.Minute)
	check("stale, too early", 0, 0, 5, 5)
	if got := count(t, pool, `SELECT count(*) FROM resources WHERE status = 'unknown' AND attributes->>'model' = 'Back-UPS'
		AND attributes->>'shutdownDelaySeconds' = '20' AND NOT attributes ? 'ups.serial'`); got != 1 {
		t.Errorf("stale unit not unknown")
	}
	poll(2 * time.Minute)
	if warnings("data is not available") != 1 {
		t.Fatal("no warning about stale data")
	}
	check("stale", 1, 0, 6, 5)
	unit("OL")
	poll(15 * time.Second)
	check("data again", 0, 0, 7, 5)

	// A short gap leaves no trace.
	server.Reply("LIST VAR apc", "ERR DATA-STALE\n")
	poll(time.Minute)
	unit("OL")
	poll(15 * time.Second)
	server.Reply("LIST VAR apc", "ERR DATA-STALE\n")
	poll(10 * time.Minute)
	check("new gap starts over", 0, 0, 7, 5)
	// The warning about an unreachable server replaces the one not yet opened.
	server.Reply("LIST UPS", "ERR ACCESS-DENIED\n")
	poll(15 * time.Second)
	if got := count(t, pool, `SELECT count(*) FROM incident_states WHERE fingerprint LIKE 'upsdata:%'`); got != 0 {
		t.Errorf("pending data warning survived")
	}

	// A unit on battery that is no longer listed is not reported resolved.
	unit("OB")
	poll(15 * time.Second)
	check("on battery again", 1, 0, 8, 6)
	server.Units(nil)
	poll(15 * time.Second)
	poll(6 * time.Minute)
	if got := count(t, pool, live); got != 1 || warnings("is on battery") != 1 || warnings("no longer listed by its server") != 1 {
		t.Fatalf("missing unit: %d resources", got)
	}
	check("missing", 2, 0, 9, 6)
	unit("OL")
	poll(15 * time.Second)
	check("listed again", 0, 0, 11, 7)
	// Without an incident a unit that is gone is removed.
	server.Units(nil)
	poll(15 * time.Second)
	if got := count(t, pool, live); got != 0 {
		t.Errorf("gone unit left %d resources", got)
	}

	unit("OB")
	poll(15 * time.Second)
	if err := s.RemoveIntegration(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if got := count(t, pool, open) + count(t, pool, `SELECT count(*) FROM resources WHERE removed_at IS NULL`) +
		count(t, pool, `SELECT count(*) FROM incident_states`); got != 0 {
		t.Errorf("removal left %d rows", got)
	}
	poll(15 * time.Second) // a read that was under way changes nothing
	if got := count(t, pool, `SELECT count(*) FROM resources WHERE removed_at IS NULL`); got != 0 {
		t.Errorf("removed integration came back")
	}
	if err := s.RemoveIntegration(ctx, created.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second removal = %v", err)
	}
}

func TestClaimIntegrations(t *testing.T) {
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
	if _, err := pool.Exec(ctx, `INSERT INTO integrations (type, name, host, port, next_run_at)
		SELECT 'nut', 'n', 'h', n, now() - make_interval(secs => 10 - n) FROM generate_series(1, 6) n`); err != nil {
		t.Fatal(err)
	}
	first, err := s.claimIntegrations(ctx, 4, []string{})
	if err != nil || len(first) != 4 {
		t.Fatalf("claimed %+v, %v", first, err)
	}
	// Due again while still being read.
	if _, err := pool.Exec(ctx, `UPDATE integrations SET next_run_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	busy := []string{first[0].ID, first[1].ID, first[2].ID, first[3].ID}
	rest, err := s.claimIntegrations(ctx, 4, busy)
	if err != nil || len(rest) != 2 {
		t.Fatalf("claimed %+v, %v", rest, err)
	}
	for _, p := range rest {
		if slices.Contains(busy, p.ID) {
			t.Errorf("%s is read twice", p.ID)
		}
	}
}
