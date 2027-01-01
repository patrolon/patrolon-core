package monitor

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/agentmsg"
	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/incident"
	"github.com/patrolon/patrolon-core/src/internal/store"
)

// Bounds of one agent frame.
const (
	maxResources = 2000
	maxEvents    = 1000
	maxData      = 32
	// maxHostResources bounds the rows of one host, removed ones included.
	maxHostResources = 4000
)

// capResources keeps the rows of a host bounded. The longest removed resources
// make room first; resources in use are never dropped.
func capResources(ctx context.Context, tx pgx.Tx, hostID string) error {
	var live int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM resources WHERE host_id = $1 AND removed_at IS NULL`, hostID).
		Scan(&live); err != nil {
		return err
	}
	if live > maxHostResources {
		return store.Invalid("a host has at most %d resources", maxHostResources)
	}
	_, err := tx.Exec(ctx, `DELETE FROM resources WHERE id IN (SELECT id FROM resources
		WHERE host_id = $1 AND removed_at IS NOT NULL ORDER BY removed_at DESC, id OFFSET $2)`,
		hostID, maxHostResources-live)
	return err
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func clipMap(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if len(out) == maxData {
			break
		}
		out[clip(k, 100)] = clip(v, 1000)
	}
	return out
}

func validStatus(s domain.Status) domain.Status {
	switch s {
	case domain.StatusHealthy, domain.StatusDegraded, domain.StatusDown:
		return s
	}
	return domain.StatusUnknown
}

// Hello registers the host of an agent and returns its id.
func (s *Service) Hello(ctx context.Context, agentID, ip string, h agentmsg.Hello) (string, error) {
	name := clip(h.Host.Name, 200)
	if name == "" {
		return "", store.Invalid("host name is required")
	}
	var hostID string
	err := s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		if _, err := tx.Exec(ctx, `UPDATE agents SET version = $2, ip = $3, last_seen_at = now() WHERE id = $1`,
			agentID, clip(h.AgentVersion, 50), ip); err != nil {
			return err
		}
		// The status stays as it was so that online sees a recovery.
		if err := tx.QueryRow(ctx, `INSERT INTO hosts (agent_id, name, os, arch, labels, last_seen_at)
			VALUES ($1, $2, $3, $4, $5, now())
			ON CONFLICT (agent_id) DO UPDATE SET name = excluded.name, os = excluded.os, arch = excluded.arch,
				labels = excluded.labels, last_seen_at = now()
			RETURNING id::text`, agentID, name, clip(h.Host.OS, 100), clip(h.Host.Arch, 50), clipMap(h.Host.Labels)).
			Scan(&hostID); err != nil {
			return err
		}
		return s.online(ctx, tx, hostID, out)
	})
	return hostID, err
}

// Heartbeat records that an agent is alive.
func (s *Service) Heartbeat(ctx context.Context, agentID, hostID string) error {
	return s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		if _, err := tx.Exec(ctx, `UPDATE agents SET last_seen_at = now() WHERE id = $1`, agentID); err != nil {
			return err
		}
		var status domain.Status
		if err := tx.QueryRow(ctx, `UPDATE hosts SET last_seen_at = now() WHERE id = $1 RETURNING status`, hostID).Scan(&status); err != nil {
			return err
		}
		if status == domain.StatusHealthy {
			return nil
		}
		return s.online(ctx, tx, hostID, out)
	})
}

// online marks the host healthy and ends its offline incident.
func (s *Service) online(ctx context.Context, tx pgx.Tx, hostID string, out *changes) error {
	if _, err := tx.Exec(ctx, `UPDATE hosts SET status = 'healthy' WHERE id = $1`, hostID); err != nil {
		return err
	}
	host, err := store.Host(ctx, tx, hostID)
	if err != nil {
		return err
	}
	out.add(clientmsg.HostStatus, host)
	return s.observe(ctx, tx, hostTarget(fpOffline, hostID), "", incident.Signal{At: time.Now(), Obs: incident.Good}, out)
}

// SweepOffline marks silent hosts down.
func (s *Service) SweepOffline(ctx context.Context, now time.Time) error {
	return s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		rows, err := tx.Query(ctx, `UPDATE hosts SET status = 'down' WHERE status <> 'down'
			AND last_seen_at < $1 RETURNING id::text, name`, now.Add(-s.OfflineAfter))
		if err != nil {
			return err
		}
		type silent struct{ ID, Name string }
		hosts, err := pgx.CollectRows(rows, pgx.RowToStructByPos[silent])
		if err != nil {
			return err
		}
		for _, h := range hosts {
			host, err := store.Host(ctx, tx, h.ID)
			if err != nil {
				return err
			}
			out.add(clientmsg.HostStatus, host)
			sig := incident.Signal{At: now, Obs: incident.Bad, Severity: domain.SeverityCritical, Title: h.Name + " is offline"}
			if err := s.observe(ctx, tx, hostTarget(fpOffline, h.ID), "", sig, out); err != nil {
				return err
			}
		}
		return nil
	})
}

// upsertResource stores r, sets its id and reports whether something changed.
func upsertResource(ctx context.Context, tx pgx.Tx, r *domain.Resource) (bool, error) {
	err := tx.QueryRow(ctx, `INSERT INTO resources (host_id, kind, external_id, name, status, attributes)
		VALUES (nullif($1, '')::uuid, $2, $3, $4, $5, $6)
		ON CONFLICT (host_id, kind, external_id) DO UPDATE
		SET name = excluded.name, status = excluded.status, attributes = excluded.attributes, removed_at = NULL
		WHERE (resources.name, resources.status, resources.attributes) IS DISTINCT FROM
			(excluded.name, excluded.status, excluded.attributes) OR resources.removed_at IS NOT NULL
		RETURNING id::text`, r.HostID, string(r.Kind), r.ExternalID, r.Name, string(r.Status), r.Attributes).Scan(&r.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, tx.QueryRow(ctx, `SELECT id::text FROM resources
			WHERE host_id IS NOT DISTINCT FROM nullif($1, '')::uuid AND kind = $2 AND external_id = $3`,
			r.HostID, string(r.Kind), r.ExternalID).Scan(&r.ID)
	}
	return err == nil, err
}

// Inventory replaces the agent reported resources of a host.
func (s *Service) Inventory(ctx context.Context, hostID string, snap agentmsg.InventorySnapshot) error {
	if len(snap.Resources) > maxResources {
		return store.Invalid("too many resources")
	}
	if err := checkNASLimits(snap.Resources); err != nil {
		return err
	}
	return s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		seen := []string{}
		tracked, err := trackedStates(ctx, tx, hostID)
		if err != nil {
			return err
		}
		for _, r := range snap.Resources {
			_, nas := nasKinds[r.Kind]
			switch {
			case nas, r.Kind == domain.KindContainer, r.Kind == domain.KindDisk,
				r.Kind == domain.KindInterface, r.Kind == domain.KindCustom:
			default:
				continue
			}
			if r.ExternalID == "" || len(r.ExternalID) > 256 || nas && !validNASID(r) {
				continue
			}
			r.HostID, r.Status, r.Attributes = hostID, validStatus(r.Status), clipMap(r.Attributes)
			r.Name = clip(r.Name, 200)
			if r.Name == "" {
				r.Name = r.ExternalID
			}
			if nas {
				r.Status = nasStatus(r)
			}
			changed, err := upsertResource(ctx, tx, &r)
			if err != nil {
				return err
			}
			seen = append(seen, r.ID)
			if changed {
				out.add(clientmsg.ResourceUpserted, r)
			}
			// Covers a recovery whose event was lost.
			if r.Kind == domain.KindContainer && r.Status == domain.StatusHealthy {
				sig := incident.Signal{At: time.Now(), Obs: incident.Good}
				if err := s.observe(ctx, tx, resourceTarget(fpContainer, hostID, r.ID), "", sig, out); err != nil {
					return err
				}
			}
			if nas {
				if err := s.observeNAS(ctx, tx, r, out); err != nil {
					return err
				}
				if err := s.observeTraefik(ctx, tx, r, tracked, out); err != nil {
					return err
				}
			}
		}
		rows, err := tx.Query(ctx, `UPDATE resources SET removed_at = now()
			WHERE host_id = $1 AND removed_at IS NULL AND NOT (id::text = ANY($2)) RETURNING id::text, kind`, hostID, seen)
		if err != nil {
			return err
		}
		type gone struct{ ID, Kind string }
		removed, err := pgx.CollectRows(rows, pgx.RowToStructByPos[gone])
		if err != nil {
			return err
		}
		for _, r := range removed {
			out.add(clientmsg.ResourceRemoved, clientmsg.IDRequest{ID: r.ID})
			for _, prefix := range removalPrefixes(domain.ResourceKind(r.Kind)) {
				sig := incident.Signal{At: time.Now(), Obs: incident.Cancel}
				if err := s.observe(ctx, tx, resourceTarget(prefix, hostID, r.ID), "", sig, out); err != nil {
					return err
				}
			}
		}
		return capResources(ctx, tx, hostID)
	})
}

// Events stores a batch. Redelivered events are ignored. Each event commits on
// its own; the caller acknowledges only when all succeeded.
func (s *Service) Events(ctx context.Context, hostID string, events []domain.Event) error {
	if len(events) > maxEvents {
		return store.Invalid("too many events")
	}
	for _, e := range events {
		if !validEvent(&e) {
			s.Log.Warn("dropping invalid event", "hostId", hostID)
			continue
		}
		if err := s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
			return s.event(ctx, tx, hostID, e, out)
		}); err != nil {
			return fmt.Errorf("store event: %w", err)
		}
	}
	return nil
}

func validEvent(e *domain.Event) bool {
	if e.ID == "" || len(e.ID) > 128 || e.Type == "" || len(e.Type) > 100 || len(e.ResourceID) > 256 {
		return false
	}
	switch e.Severity {
	case domain.SeverityInfo, domain.SeverityWarning, domain.SeverityCritical:
	default:
		e.Severity = domain.SeverityInfo
	}
	if now := time.Now(); e.OccurredAt.IsZero() || e.OccurredAt.After(now.Add(5*time.Minute)) {
		e.OccurredAt = now
	}
	e.Data = clipMap(e.Data)
	return true
}

// insertEvent reports false for an event that was already stored.
func insertEvent(ctx context.Context, tx pgx.Tx, e domain.Event) (bool, error) {
	tag, err := tx.Exec(ctx, `INSERT INTO events (id, host_id, resource_id, type, severity, occurred_at, payload)
		VALUES ($1, nullif($2, '')::uuid, nullif($3, '')::uuid, $4, $5, $6, $7) ON CONFLICT (id) DO NOTHING`,
		e.ID, e.HostID, e.ResourceID, e.Type, string(e.Severity), e.OccurredAt, e.Data)
	return tag.RowsAffected() == 1, err
}

func (s *Service) event(ctx context.Context, tx pgx.Tx, hostID string, e domain.Event, out *changes) error {
	external := e.ResourceID
	e.HostID, e.ResourceID = hostID, ""
	var res domain.Resource
	if external != "" {
		err := tx.QueryRow(ctx, `SELECT id::text, kind, name, status, attributes FROM resources
			WHERE host_id = $1 AND external_id = $2 ORDER BY kind LIMIT 1`, hostID, external).
			Scan(&res.ID, &res.Kind, &res.Name, &res.Status, &res.Attributes)
		if errors.Is(err, pgx.ErrNoRows) {
			// The event arrived before the inventory that lists its container.
			res = domain.Resource{
				HostID: hostID, Kind: domain.KindContainer, ExternalID: external,
				Name: external, Status: domain.StatusUnknown, Attributes: map[string]string{},
			}
			if name := e.Data["name"]; name != "" {
				res.Name = clip(name, 200)
			}
			if _, err = upsertResource(ctx, tx, &res); err == nil {
				err = capResources(ctx, tx, hostID)
			}
		}
		if err != nil {
			return err
		}
		res.HostID, res.ExternalID = hostID, external
		e.ResourceID = res.ID
	}
	fresh, err := insertEvent(ctx, tx, e)
	if err != nil || !fresh {
		return err
	}
	out.add(clientmsg.EventCreated, e)
	if res.Kind != domain.KindContainer {
		return nil
	}
	sig, status := containerSignal(res.Name, e)
	if status != "" && status != res.Status {
		res.Status = status
		if _, err := tx.Exec(ctx, `UPDATE resources SET status = $2 WHERE id = $1`, res.ID, string(status)); err != nil {
			return err
		}
		out.add(clientmsg.ResourceUpserted, res)
	}
	if sig == nil {
		return nil
	}
	return s.observe(ctx, tx, resourceTarget(fpContainer, hostID, res.ID), e.ID, *sig, out)
}

// containerSignal translates a container event into an engine signal and the
// resource status it implies.
func containerSignal(name string, e domain.Event) (*incident.Signal, domain.Status) {
	sig := incident.Signal{At: e.OccurredAt}
	switch e.Type {
	case domain.EventContainerDie:
		code := e.Data[domain.DataExitCode]
		// A requested stop never opens an incident and ends an open one.
		if e.Data[domain.DataRequested] == "true" {
			sig.Obs = incident.Cancel
			return &sig, domain.StatusDown
		}
		if code == "0" {
			return nil, domain.StatusDown
		}
		sig.Obs, sig.Severity, sig.Reason = incident.Bad, domain.SeverityCritical, incident.ReasonExit
		sig.Title = name + " exited"
		if code != "" {
			sig.Title += " with code " + code
		}
		return &sig, domain.StatusDown
	case domain.EventContainerOOM:
		sig.Obs, sig.Severity, sig.Reason = incident.Bad, domain.SeverityCritical, incident.ReasonOOM
		sig.Title, sig.Immediate = name+" ran out of memory", true
		return &sig, domain.StatusDown
	case domain.EventContainerHealth:
		switch e.Data[domain.DataHealth] {
		case "unhealthy":
			sig.Obs, sig.Severity, sig.Reason = incident.Bad, domain.SeverityWarning, incident.ReasonUnhealthy
			sig.Title, sig.Immediate = name+" is unhealthy", true
			return &sig, domain.StatusDegraded
		case "healthy":
			sig.Obs = incident.Good
			return &sig, domain.StatusHealthy
		}
		return nil, ""
	case domain.EventContainerStart:
		sig.Obs, sig.Reason = incident.Good, startSignal
		return &sig, domain.StatusHealthy
	case domain.EventContainerStop:
		sig.Obs = incident.Cancel
		return &sig, domain.StatusDown
	}
	return nil, ""
}
