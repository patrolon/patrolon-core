package monitor

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/incident"
	"github.com/patrolon/patrolon-core/src/internal/nut"
	"github.com/patrolon/patrolon-core/src/internal/store"
)

// IntegrationNUT reads UPS units from a Network UPS Tools server.
const IntegrationNUT = "nut"

const (
	nutPort            = 3493
	maxIntegrations    = 16
	integrationEvery   = 15 * time.Second
	integrationTimeout = 10 * time.Second
	unreachableAfter   = 5 * time.Minute
	integrationWorkers = 4
)

// UPS states, the upsStatus attribute.
const (
	upsOnline     = "online"
	upsOnBattery  = "onBattery"
	upsLowBattery = "lowBattery"
	upsUnknown    = "unknown"
)

var hostName = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}))*\.?$`)

func validIntegration(i *clientmsg.Integration) error {
	i.Name, i.Host = strings.TrimSpace(i.Name), strings.TrimSpace(i.Host)
	if i.Port == 0 {
		i.Port = nutPort
	}
	addr, err := netip.ParseAddr(i.Host)
	isAddr := err == nil && addr.Zone() == ""
	switch {
	case i.Type != IntegrationNUT:
		return store.Invalid("type must be nut")
	case i.Name == "" || len(i.Name) > 100:
		return store.Invalid("name is required, at most 100 characters")
	case !isAddr && (len(i.Host) > 253 || !hostName.MatchString(i.Host)):
		return store.Invalid("host must be a host name or an IP address")
	case i.Port < 1 || i.Port > 65535:
		return store.Invalid("port must be 1 to 65535")
	}
	return nil
}

const integrationColumns = `i.id::text, i.type, i.name, i.host, i.port, i.status, i.error, i.last_sync_at,
	ARRAY(SELECT r.name FROM resources r WHERE r.host_id IS NULL AND r.kind = 'ups' AND r.removed_at IS NULL
		AND r.attributes->>'integrationId' = i.id::text ORDER BY r.name)`

func scanIntegration(row pgx.CollectableRow) (i clientmsg.Integration, err error) {
	err = row.Scan(&i.ID, &i.Type, &i.Name, &i.Host, &i.Port, &i.Status, &i.Error, &i.LastSyncAt, &i.Devices)
	return i, err
}

// Integrations lists the configured integrations. They hold no secrets.
func (s *Service) Integrations(ctx context.Context) ([]clientmsg.Integration, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+integrationColumns+` FROM integrations i ORDER BY i.created_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanIntegration)
}

// CreateIntegration stores an integration and reads it once, so that the
// answer tells whether it works. It stays stored when it does not.
func (s *Service) CreateIntegration(ctx context.Context, in clientmsg.Integration) (clientmsg.Integration, error) {
	if err := validIntegration(&in); err != nil {
		return in, err
	}
	err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('integrations', 0))`); err != nil {
			return err
		}
		var count int
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(bool_or(lower(host) = lower($1) AND port = $2), false)
			FROM integrations`, in.Host, in.Port).Scan(&count, &taken); err != nil {
			return err
		}
		switch {
		case taken:
			return store.Invalid("this server is already added")
		case count >= maxIntegrations:
			return store.Invalid("at most %d integrations", maxIntegrations)
		}
		return tx.QueryRow(ctx, `INSERT INTO integrations (type, name, host, port, next_run_at)
			VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5)) RETURNING id::text`,
			in.Type, in.Name, in.Host, in.Port, integrationEvery.Seconds()).Scan(&in.ID)
	})
	if err != nil {
		return in, err
	}
	if err := s.pollIntegration(ctx, polled{in.ID, in.Host, in.Port}, time.Now()); err != nil {
		return in, err
	}
	rows, err := s.DB.Query(ctx, `SELECT `+integrationColumns+` FROM integrations i WHERE i.id = $1`, in.ID)
	if err != nil {
		return in, err
	}
	return pgx.CollectExactlyOneRow(rows, scanIntegration)
}

// RemoveIntegration deletes an integration with its units and ends their
// incidents.
func (s *Service) RemoveIntegration(ctx context.Context, id string) error {
	if err := store.ParseID(id); err != nil {
		return err
	}
	return s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		tag, err := tx.Exec(ctx, `DELETE FROM integrations WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return store.ErrNotFound
		}
		if err := s.removeUnits(ctx, tx, id, out); err != nil {
			return err
		}
		return s.observe(ctx, tx, integrationTarget(id), "", incident.Signal{At: time.Now(), Obs: incident.Cancel}, out)
	})
}

// removeUnits drops every unit of an integration.
func (s *Service) removeUnits(ctx context.Context, tx pgx.Tx, integrationID string, out *changes) error {
	rows, err := tx.Query(ctx, `SELECT id::text FROM resources
		WHERE host_id IS NULL AND kind = 'ups' AND removed_at IS NULL AND attributes->>'integrationId' = $1`, integrationID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.removeUnit(ctx, tx, id, out); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) removeUnit(ctx context.Context, tx pgx.Tx, id string, out *changes) error {
	if _, err := tx.Exec(ctx, `UPDATE resources SET removed_at = now() WHERE id = $1`, id); err != nil {
		return err
	}
	out.add(clientmsg.ResourceRemoved, clientmsg.IDRequest{ID: id})
	for _, prefix := range []string{fpUPS, fpUPSData} {
		if err := s.observe(ctx, tx, resourceTarget(prefix, "", id), "",
			incident.Signal{At: time.Now(), Obs: incident.Cancel}, out); err != nil {
			return err
		}
	}
	return nil
}

// missingUnits handles units the server no longer lists. One with an open
// incident stays, as unknown: a restarting server must not report it resolved.
func (s *Service) missingUnits(ctx context.Context, tx pgx.Tx, integrationID string, listed []string, now time.Time, out *changes) error {
	rows, err := tx.Query(ctx, `SELECT r.id::text, r.name, EXISTS (SELECT 1 FROM incidents i
			WHERE i.state <> 'resolved' AND i.fingerprint IN ($3 || ':' || r.id::text, $4 || ':' || r.id::text))
		FROM resources r WHERE r.host_id IS NULL AND r.kind = 'ups' AND r.removed_at IS NULL
		AND r.attributes->>'integrationId' = $1 AND r.id::text <> ALL($2)`, integrationID, listed, fpUPS, fpUPSData)
	if err != nil {
		return err
	}
	type unit struct {
		ID, Name string
		Troubled bool
	}
	missing, err := pgx.CollectRows(rows, pgx.RowToStructByPos[unit])
	if err != nil {
		return err
	}
	for _, u := range missing {
		if !u.Troubled {
			if err := s.removeUnit(ctx, tx, u.ID, out); err != nil {
				return err
			}
			continue
		}
		if err := markUnknown(ctx, tx, integrationID, []string{u.ID}, out); err != nil {
			return err
		}
		if err := s.observe(ctx, tx, resourceTarget(fpUPSData, "", u.ID), "",
			unreadable(u.Name+" is no longer listed by its server", now), out); err != nil {
			return err
		}
	}
	return nil
}

func unreadable(title string, now time.Time) incident.Signal {
	return incident.Signal{At: now, Obs: incident.Bad, Severity: domain.SeverityWarning, Title: title}
}

// markUnknown forgets the state of the given units, or of all of an
// integration when ids is empty.
func markUnknown(ctx context.Context, tx pgx.Tx, integrationID string, ids []string, out *changes) error {
	rows, err := tx.Query(ctx, `UPDATE resources SET status = 'unknown',
		attributes = attributes || jsonb_build_object('upsStatus', 'unknown')
		WHERE host_id IS NULL AND kind = 'ups' AND removed_at IS NULL AND attributes->>'integrationId' = $1
		AND (coalesce(cardinality($2::text[]), 0) = 0 OR id::text = ANY($2))
		AND status <> 'unknown' RETURNING id::text, external_id, name, status, attributes`, integrationID, ids)
	if err != nil {
		return err
	}
	changed, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.Resource, error) {
		r := domain.Resource{Kind: domain.KindUPS}
		err := row.Scan(&r.ID, &r.ExternalID, &r.Name, &r.Status, &r.Attributes)
		return r, err
	})
	if err != nil {
		return err
	}
	for _, r := range changed {
		out.add(clientmsg.ResourceUpserted, r)
	}
	return nil
}

func integrationTarget(id string) target {
	return target{fingerprint: fpIntegration + ":" + id, prefix: fpIntegration}
}

type polled struct {
	ID, Host string
	Port     int
}

// pollIntegration reads the server and applies what it says.
func (s *Service) pollIntegration(ctx context.Context, p polled, now time.Time) error {
	readCtx, cancel := context.WithTimeout(ctx, integrationTimeout)
	units, readErr := nut.Read(readCtx, net.JoinHostPort(p.Host, strconv.Itoa(p.Port)))
	cancel()
	if ctx.Err() != nil {
		return nil // shutting down, not a failure of the server
	}
	var samples []domain.MetricSample
	err := s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		samples = nil
		var name string
		var failingSince *time.Time
		// The lock keeps a removal from running in between.
		err := tx.QueryRow(ctx, `SELECT name, failing_since FROM integrations WHERE id = $1 FOR UPDATE`, p.ID).
			Scan(&name, &failingSince)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if readErr != nil {
			return s.unreachable(ctx, tx, p.ID, name, failingSince, readErr, now, out)
		}
		if _, err := tx.Exec(ctx, `UPDATE integrations SET status = 'ok', error = '', last_sync_at = $2,
			failing_since = NULL WHERE id = $1`, p.ID, now); err != nil {
			return err
		}
		if failingSince != nil {
			if err := s.recovered(ctx, tx, p.ID, name, now, out); err != nil {
				return err
			}
		}
		seen := []string{}
		for _, u := range units {
			id, err := s.unit(ctx, tx, p.ID, u, now, out)
			if err != nil {
				return err
			}
			seen = append(seen, id)
			if values := upsValues(u.Vars); len(values) > 0 {
				samples = append(samples, domain.MetricSample{EntityID: id, At: now, Values: values})
			}
		}
		return s.missingUnits(ctx, tx, p.ID, seen, now, out)
	})
	if err != nil || len(samples) == 0 {
		return err
	}
	return s.writeSamples(ctx, samples)
}

// unreachable marks the units unknown and, after a while, warns once for the
// whole server. Incidents of the units stay: nothing says they ended.
func (s *Service) unreachable(ctx context.Context, tx pgx.Tx, id, name string, since *time.Time, cause error, now time.Time, out *changes) error {
	if since == nil {
		since = &now
	}
	if _, err := tx.Exec(ctx, `UPDATE integrations SET status = 'error', error = $2, failing_since = $3 WHERE id = $1`,
		id, cause.Error(), *since); err != nil {
		return err
	}
	if err := markUnknown(ctx, tx, id, nil, out); err != nil {
		return err
	}
	// The warning about the server covers units that only just became unreadable.
	if _, err := tx.Exec(ctx, `DELETE FROM incident_states WHERE pending AND fingerprint IN (
		SELECT $2 || ':' || id::text FROM resources WHERE kind = 'ups' AND attributes->>'integrationId' = $1)`,
		id, fpUPSData); err != nil {
		return err
	}
	if now.Sub(*since) < unreachableAfter {
		return nil
	}
	t := integrationTarget(id)
	active, err := activeIncident(ctx, tx, t)
	if err != nil {
		return err
	}
	var eventID string
	if !active {
		if eventID, err = addEvent(ctx, tx, "", domain.EventIntegrationUnreachable, domain.SeverityWarning, name, now, out); err != nil {
			return err
		}
	}
	return s.observe(ctx, tx, t, eventID, incident.Signal{
		At: now, Obs: incident.Bad, Severity: domain.SeverityWarning, Title: name + " is unreachable",
	}, out)
}

func (s *Service) recovered(ctx context.Context, tx pgx.Tx, id, name string, now time.Time, out *changes) error {
	t := integrationTarget(id)
	active, err := activeIncident(ctx, tx, t)
	if err != nil || !active {
		return err
	}
	eventID, err := addEvent(ctx, tx, "", domain.EventIntegrationRecovered, domain.SeverityInfo, name, now, out)
	if err != nil {
		return err
	}
	return s.observe(ctx, tx, t, eventID, incident.Signal{At: now, Obs: incident.Good}, out)
}

func activeIncident(ctx context.Context, tx pgx.Tx, t target) (bool, error) {
	var active bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM incidents WHERE fingerprint = $1 AND state <> 'resolved')`,
		t.fingerprint).Scan(&active)
	return active, err
}

// addEvent records an event that Core itself noticed.
func addEvent(ctx context.Context, tx pgx.Tx, resourceID, eventType string, severity domain.Severity, name string, now time.Time, out *changes) (string, error) {
	e := domain.Event{
		ID: uuid.NewString(), ResourceID: resourceID, Type: eventType, Severity: severity,
		OccurredAt: now, Data: map[string]string{domain.DataName: name},
	}
	if _, err := insertEvent(ctx, tx, e); err != nil {
		return "", err
	}
	out.add(clientmsg.EventCreated, e)
	return e.ID, nil
}

// upsState reads the flags of ups.status. A unit on line power is online even
// while its battery is still low.
func upsState(status string) string {
	flags := map[string]bool{}
	for _, f := range strings.Fields(status) {
		flags[f] = true
	}
	switch {
	case flags["OL"]:
		return upsOnline
	case flags["LB"]:
		return upsLowBattery
	case flags["OB"]:
		return upsOnBattery
	}
	return upsUnknown
}

// unit stores one UPS and judges its state.
func (s *Service) unit(ctx context.Context, tx pgx.Tx, integrationID string, u nut.UPS, now time.Time, out *changes) (string, error) {
	external := integrationID + "/" + u.Name
	previous := map[string]string{}
	err := tx.QueryRow(ctx, `SELECT attributes FROM resources
		WHERE host_id IS NULL AND kind = 'ups' AND external_id = $1 AND removed_at IS NULL`, external).Scan(&previous)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	state := upsUnknown
	attributes := lastKnown(previous)
	if u.Err == nil {
		state = upsState(u.Vars["ups.status"])
		attributes = upsAttributes(u.Vars)
	}
	attributes[domain.UPSIntegrationID], attributes[domain.UPSStatus] = integrationID, state
	status := map[string]domain.Status{
		upsOnline: domain.StatusHealthy, upsOnBattery: domain.StatusDegraded,
		upsLowBattery: domain.StatusDown, upsUnknown: domain.StatusUnknown,
	}[state]
	r := domain.Resource{
		Kind: domain.KindUPS, ExternalID: external, Name: u.Name, Status: status,
		Attributes: attributes,
	}
	changed, err := upsertResource(ctx, tx, &r)
	if err != nil {
		return "", err
	}
	if changed {
		out.add(clientmsg.ResourceUpserted, r)
	}

	data := incident.Signal{At: now, Obs: incident.Good}
	if u.Err != nil {
		data = unreadable(u.Name+" data is not available", now)
	}
	if err := s.observe(ctx, tx, resourceTarget(fpUPSData, "", r.ID), "", data, out); err != nil {
		return "", err
	}

	sig := incident.Signal{At: now, Obs: incident.Bad}
	eventType := ""
	switch state {
	case upsOnline:
		sig.Obs, eventType = incident.Good, domain.EventUPSOnline
	case upsOnBattery:
		sig.Severity, sig.Title, eventType = domain.SeverityWarning, u.Name+" is on battery", domain.EventUPSOnBattery
	case upsLowBattery:
		sig.Severity, sig.Title, eventType = domain.SeverityCritical, u.Name+" battery is low", domain.EventUPSLowBattery
	default:
		return r.ID, nil
	}
	t := resourceTarget(fpUPS, "", r.ID)
	notable := previous["upsStatus"] != state
	severity := sig.Severity
	if state == upsOnline {
		severity = domain.SeverityInfo
		// Being online is news only after time on battery.
		onBattery := previous["upsStatus"] == upsOnBattery || previous["upsStatus"] == upsLowBattery
		if notable && !onBattery {
			if notable, err = activeIncident(ctx, tx, t); err != nil {
				return "", err
			}
		}
	}
	var eventID string
	if notable {
		if eventID, err = addEvent(ctx, tx, r.ID, eventType, severity, u.Name, now, out); err != nil {
			return "", err
		}
	}
	return r.ID, s.observe(ctx, tx, t, eventID, sig, out)
}

// claimIntegrations schedules the next read of at most limit due ones that are
// not being read, and returns them.
func (s *Service) claimIntegrations(ctx context.Context, limit int, busy []string) ([]polled, error) {
	rows, err := s.DB.Query(ctx, `UPDATE integrations SET next_run_at = now() + make_interval(secs => $1)
		WHERE id IN (SELECT id FROM integrations WHERE next_run_at <= now() AND id::text <> ALL($3)
			ORDER BY next_run_at LIMIT $2 FOR UPDATE SKIP LOCKED)
		RETURNING id::text, host, port`, integrationEvery.Seconds(), limit, busy)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[polled])
}

// runIntegrations reads due servers until ctx is cancelled. At most
// integrationWorkers reads run, never two of the same server.
func (s *Service) runIntegrations(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	var mu sync.Mutex
	running := map[string]bool{}
	every(ctx, time.Second, func() {
		mu.Lock()
		busy := slices.AppendSeq([]string{}, maps.Keys(running))
		mu.Unlock()
		// Only this loop adds, so the free count cannot shrink meanwhile.
		free := integrationWorkers - len(busy)
		if free == 0 {
			return
		}
		due, err := s.claimIntegrations(ctx, free, busy)
		if err != nil {
			if ctx.Err() == nil {
				s.Log.Error("schedule integrations", "error", err)
			}
			return
		}
		for _, p := range due {
			mu.Lock()
			running[p.ID] = true
			mu.Unlock()
			wg.Go(func() {
				defer func() {
					mu.Lock()
					delete(running, p.ID)
					mu.Unlock()
				}()
				if err := s.pollIntegration(ctx, p, time.Now()); err != nil && ctx.Err() == nil {
					s.Log.Error("integration", "integrationId", p.ID, "error", err)
				}
			})
		}
	})
}
