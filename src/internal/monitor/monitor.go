// Package monitor normalizes incoming data, drives the incident engine and
// stores metrics.
package monitor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"
	"github.com/patrolon/patrolon-protocol/relayapi"

	"github.com/patrolon/patrolon-core/src/internal/incident"
	"github.com/patrolon/patrolon-core/src/internal/notify"
	"github.com/patrolon/patrolon-core/src/internal/store"
)

// Publisher broadcasts committed changes to connected clients.
type Publisher interface {
	Publish(msgType string, payload any)
}

// Thresholds are the percentages that open usage incidents.
type Thresholds struct {
	CPU, Memory, Disk float64
	// Pool is the usage of a NAS pool in percent, DriveTemperature degrees
	// Celsius of a drive.
	Pool, DriveTemperature float64
}

// Service is the monitoring engine.
type Service struct {
	DB         store.DB
	Pub        Publisher
	Log        *slog.Logger
	Thresholds Thresholds
	// OfflineAfter is how long an agent may stay silent.
	OfflineAfter time.Duration
	// History is how long resolved incidents and events are kept; 0 keeps all.
	History time.Duration
	// BlockPrivateTargets also refuses HTTP and TCP checks of loopback and
	// private addresses.
	BlockPrivateTargets bool
	// DomainLookup checks the watched domains; nil checks none.
	DomainLookup DomainLookup

	mu           sync.Mutex
	availability map[clientmsg.AvailabilityRequest]cachedAvailability
	uptimes      map[string]cachedUptime
	partitions   map[string]bool
	dirty        time.Time // oldest sample since the last rollup
}

type change struct {
	msgType string
	payload any
}

// changes collects broadcasts until the transaction is committed.
type changes []change

func (c *changes) add(msgType string, payload any) { *c = append(*c, change{msgType, payload}) }

// inTx runs fn in a transaction and broadcasts its changes after the commit.
func (s *Service) inTx(ctx context.Context, fn func(tx pgx.Tx, out *changes) error) error {
	var out changes
	if err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		return fn(tx, &out)
	}); err != nil {
		return err
	}
	for _, c := range out {
		s.Pub.Publish(c.msgType, c.payload)
	}
	if s.appsAffected(ctx, out) {
		s.Pub.Publish(clientmsg.AppsChanged, nil)
	}
	return nil
}

// Fingerprint prefixes. The rest is a resource id, or a host id for host rules.
const (
	fpContainer = "container"
	fpDisk      = "disk"
	fpCheck     = "check"
	fpCustom    = "custom"
	fpOffline   = "offline"
	fpCPU       = "cpu"
	fpMemory    = "memory"
	fpHostDisk  = "hostdisk"
	fpUPS       = "ups"
	// A unit whose values cannot be read.
	fpUPSData = "upsdata"
	// NAS resources; the rest is a resource id.
	fpPool      = "pool"
	fpPoolScan  = "poolscan"
	fpPoolUsage = "poolusage"
	fpDriveTemp = "drivetemp"
	fpSystem    = "system"
	// Traefik resources; the rest is a resource id.
	fpRoute   = "route"
	fpService = "service"
	fpCert    = "cert"
	// Speed test resource, one prefix per reason; the rest is a resource id.
	fpSpeedFailed = "speedfailed"
	fpSpeedSlow   = "speedslow"
	fpSpeedStale  = "speedstale"
	// The rest is an integration id.
	fpIntegration = "integration"
)

var rules = map[string]incident.Rule{
	fpContainer: incident.ContainerRule,
	fpDisk:      incident.ThresholdRule,
	fpCheck:     incident.CheckRule,
	fpCustom:    incident.CustomRule,
	fpOffline:   incident.OfflineRule,
	fpCPU:       incident.ThresholdRule,
	fpMemory:    incident.ThresholdRule,
	fpHostDisk:  incident.ThresholdRule,
	// Both report a state that was already judged, so there is nothing to wait for.
	fpUPS:         incident.OfflineRule,
	fpUPSData:     {OpenStreak: 1, OpenDelay: unreachableAfter, RecoverStreak: 1},
	fpIntegration: incident.OfflineRule,
	fpPool:        incident.OfflineRule,
	fpPoolScan:    incident.OfflineRule,
	fpPoolUsage:   incident.ThresholdRule,
	fpDriveTemp:   incident.ThresholdRule,
	fpSystem:      {OpenStreak: 1, OpenDelay: unreachableAfter, RecoverStreak: 1},
	fpRoute:       incident.OfflineRule,
	fpService:     incident.OfflineRule,
	fpCert:        incident.OfflineRule,
	fpSpeedFailed: incident.OfflineRule,
	fpSpeedSlow:   incident.OfflineRule,
	fpSpeedStale:  incident.OfflineRule,
	// Dates are judged when they are read.
	fpDomainExpiry:    incident.OfflineRule,
	fpDomainCert:      incident.OfflineRule,
	fpDomainNS:        domainChangeRule,
	fpDomainMX:        domainChangeRule,
	fpDomainRegistrar: domainChangeRule,
}

// target is what a fingerprint points at.
type target struct {
	fingerprint string
	prefix      string
	hostID      string
	resourceID  string
}

func resourceTarget(prefix, hostID, resourceID string) target {
	return target{fingerprint: prefix + ":" + resourceID, prefix: prefix, hostID: hostID, resourceID: resourceID}
}

func hostTarget(prefix, hostID string) target {
	return target{fingerprint: prefix + ":" + hostID, prefix: prefix, hostID: hostID}
}

// startSignal marks a Good signal that only proves the process runs again.
const startSignal = "start"

// observe runs one signal through the engine and persists the outcome.
func (s *Service) observe(ctx context.Context, tx pgx.Tx, t target, eventID string, sig incident.Signal, out *changes) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, t.fingerprint); err != nil {
		return err
	}
	var state incident.State
	err := tx.QueryRow(ctx, `SELECT state FROM incident_states WHERE fingerprint = $1`, t.fingerprint).Scan(&state)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	// A restart does not prove that an unhealthy container recovered.
	ignore := sig.Obs == incident.Good && sig.Reason == startSignal && state.Reason == incident.ReasonUnhealthy
	next, transition := state, incident.None
	if !ignore {
		next, transition = incident.Apply(rules[t.prefix], state, sig)
	}

	switch {
	case next.Open || next.Pending() || len(next.Failures) > 0:
		_, err = tx.Exec(ctx, `INSERT INTO incident_states (fingerprint, state, pending) VALUES ($1, $2, $3)
			ON CONFLICT (fingerprint) DO UPDATE SET state = excluded.state, pending = excluded.pending, updated_at = now()`,
			t.fingerprint, next, next.Pending())
	case found:
		_, err = tx.Exec(ctx, `DELETE FROM incident_states WHERE fingerprint = $1`, t.fingerprint)
	default:
		err = nil
	}
	if err != nil {
		return err
	}

	var sql string
	var args []any
	var msgType string
	switch transition {
	case incident.Opened:
		msgType = clientmsg.IncidentOpened
		sql = `INSERT INTO incidents (fingerprint, host_id, resource_id, title, severity)
			VALUES ($1, nullif($2, '')::uuid, nullif($3, '')::uuid, $4, $5)
			ON CONFLICT (fingerprint) WHERE state <> 'resolved' DO UPDATE SET severity = excluded.severity, title = excluded.title
			RETURNING id::text`
		args = []any{t.fingerprint, t.hostID, t.resourceID, next.Title, string(next.Severity)}
	case incident.Escalated:
		msgType = clientmsg.IncidentUpdated
		sql = `UPDATE incidents SET severity = $2, title = $3 WHERE fingerprint = $1 AND state <> 'resolved' RETURNING id::text`
		args = []any{t.fingerprint, string(next.Severity), next.Title}
	case incident.Resolved:
		msgType = clientmsg.IncidentResolved
		sql = `UPDATE incidents SET state = 'resolved', resolved_at = now()
			WHERE fingerprint = $1 AND state <> 'resolved' RETURNING id::text`
		args = []any{t.fingerprint}
	default:
		sql = `SELECT id::text FROM incidents WHERE fingerprint = $1 AND state <> 'resolved'`
		args = []any{t.fingerprint}
	}
	var id string
	if err := tx.QueryRow(ctx, sql, args...).Scan(&id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if eventID != "" {
		if _, err := tx.Exec(ctx, `INSERT INTO incident_events (incident_id, event_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, eventID); err != nil {
			return err
		}
	}
	if transition == incident.None {
		return nil
	}
	inc, err := store.Incident(ctx, tx, id)
	if err != nil {
		return err
	}
	out.add(msgType, inc)
	return s.notify(ctx, tx, t, inc, transition)
}

// notify queues the message. Failures below an offline host stay silent.
func (s *Service) notify(ctx context.Context, tx pgx.Tx, t target, inc domain.Incident, tr incident.Transition) error {
	var hostName, status string
	if t.hostID != "" {
		if err := tx.QueryRow(ctx, `SELECT name, status FROM hosts WHERE id = $1`, t.hostID).Scan(&hostName, &status); err != nil {
			return err
		}
	}
	if t.prefix != fpOffline && status == string(domain.StatusDown) {
		return nil
	}
	n := relayapi.Notification{Title: inc.Title, Body: string(inc.Severity), Severity: string(inc.Severity), IncidentID: inc.ID}
	if tr == incident.Escalated {
		n.Title = "Now " + string(inc.Severity) + ": " + inc.Title
	}
	if tr == incident.Resolved {
		n.Title = "Resolved: " + inc.Title
		n.Body = "resolved after " + time.Since(inc.OpenedAt).Round(time.Second).String()
	}
	if hostName != "" {
		n.Body = hostName + ": " + n.Body
	}
	return notify.Enqueue(ctx, tx, t.hostID, inc.Severity, n)
}

// lookup rebuilds the target of a stored fingerprint. A missing entity yields
// an empty target; offline reports that its host is already down.
func lookup(ctx context.Context, tx pgx.Tx, fingerprint string) (t target, offline bool, err error) {
	prefix, id, ok := strings.Cut(fingerprint, ":")
	if !ok {
		return t, false, nil
	}
	var hostID, status string
	switch prefix {
	case fpContainer, fpDisk, fpCheck, fpCustom, fpUPS, fpUPSData,
		fpPool, fpPoolScan, fpPoolUsage, fpDriveTemp, fpSystem, fpRoute, fpService, fpCert:
		err = tx.QueryRow(ctx, `SELECT coalesce(r.host_id::text, ''), coalesce(h.status, '')
			FROM resources r LEFT JOIN hosts h ON h.id = r.host_id WHERE r.id = $1 AND r.removed_at IS NULL`, id).Scan(&hostID, &status)
		t = resourceTarget(prefix, hostID, id)
		offline = status == string(domain.StatusDown)
	case fpDomainExpiry, fpDomainCert, fpDomainNS, fpDomainMX, fpDomainRegistrar:
		err = tx.QueryRow(ctx, `SELECT name FROM domains WHERE id = $1`, id).Scan(new(string))
		t = domainTarget(prefix, id)
	default:
		err = tx.QueryRow(ctx, `SELECT status FROM hosts WHERE id = $1`, id).Scan(&status)
		t = hostTarget(prefix, id)
		offline = prefix != fpOffline && status == string(domain.StatusDown)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return target{}, false, nil
	}
	return t, offline, err
}

// Tick lets time pass for every pending rule.
func (s *Service) Tick(ctx context.Context, now time.Time) error {
	rows, err := s.DB.Query(ctx, `SELECT fingerprint FROM incident_states WHERE pending`)
	if err != nil {
		return err
	}
	pending, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, fp := range pending {
		err := s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
			t, offline, err := lookup(ctx, tx, fp)
			if err != nil || offline {
				return err // an offline host already has its own incident
			}
			if t.fingerprint == "" {
				_, err := tx.Exec(ctx, `DELETE FROM incident_states WHERE fingerprint = $1`, fp)
				return err
			}
			return s.observe(ctx, tx, t, "", incident.Signal{At: now, Obs: incident.Tick}, out)
		})
		if err != nil {
			return fmt.Errorf("tick %s: %w", fp, err)
		}
	}
	return nil
}
