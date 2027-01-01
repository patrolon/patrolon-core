// Package store reads and writes the normalized domain model.
package store

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/patrolon/patrolon-protocol/domain"
)

// DB is satisfied by a pool, a connection and a transaction.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Errors callers map to protocol codes.
var (
	ErrNotFound = errors.New("not found")
	ErrInvalid  = errors.New("invalid request")
)

// Invalid builds an ErrInvalid with a message that is safe to show.
func Invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
}

// ParseID rejects anything that is not a UUID before it reaches the database.
func ParseID(id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return Invalid("malformed id")
	}
	return nil
}

// Page limits.
const (
	DefaultLimit = 50
	MaxLimit     = 200
)

// Limit clamps a requested page size.
func Limit(n int) int {
	if n <= 0 {
		return DefaultLimit
	}
	return min(n, MaxLimit)
}

func encodeCursor(parts ...string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Join(parts, "|")))
}

// timeCursor decodes a (time, id) keyset; empty means the first page.
func timeCursor(cursor string) (*time.Time, string, error) {
	if cursor == "" {
		return nil, "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return nil, "", Invalid("malformed cursor")
	}
	ts, id, ok := strings.Cut(string(raw), "|")
	at, err := time.Parse(time.RFC3339Nano, ts)
	if !ok || err != nil {
		return nil, "", Invalid("malformed cursor")
	}
	return &at, id, nil
}

// idCursor decodes an id keyset.
func idCursor(cursor string) (string, error) {
	if cursor == "" {
		return uuid.Nil.String(), nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || ParseID(string(raw)) != nil {
		return "", Invalid("malformed cursor")
	}
	return string(raw), nil
}

// page cuts the look-ahead row and builds the next cursor.
func page[T any](items []T, limit int, cursor func(T) string) ([]T, string) {
	if len(items) <= limit {
		return items, ""
	}
	items = items[:limit]
	return items, cursor(items[limit-1])
}

func collect[T any](ctx context.Context, db DB, scan func(pgx.CollectableRow) (T, error), sql string, args ...any) ([]T, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, scan)
	if out == nil {
		out = []T{}
	}
	return out, err
}

func one[T any](items []T, err error) (T, error) {
	var zero T
	if err != nil {
		return zero, err
	}
	if len(items) == 0 {
		return zero, ErrNotFound
	}
	return items[0], nil
}

const hostCols = `id::text, name, os, arch, status, coalesce(last_seen_at, 'epoch'), labels`

func scanHost(r pgx.CollectableRow) (h domain.Host, err error) {
	err = r.Scan(&h.ID, &h.Name, &h.OS, &h.Arch, &h.Status, &h.LastSeen, &h.Labels)
	return h, err
}

// Host returns one host.
func Host(ctx context.Context, db DB, id string) (domain.Host, error) {
	if err := ParseID(id); err != nil {
		return domain.Host{}, err
	}
	return one(collect(ctx, db, scanHost, `SELECT `+hostCols+` FROM hosts WHERE id = $1`, id))
}

// Hosts lists hosts.
func Hosts(ctx context.Context, db DB, cursor string, limit int) ([]domain.Host, string, error) {
	after, err := idCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	limit = Limit(limit)
	items, err := collect(ctx, db, scanHost, `SELECT `+hostCols+` FROM hosts WHERE id > $1 ORDER BY id LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	items, next := page(items, limit, func(h domain.Host) string { return encodeCursor(h.ID) })
	return items, next, nil
}

const resourceCols = `id::text, coalesce(host_id::text, ''), kind, external_id, name, status, attributes`

func scanResource(r pgx.CollectableRow) (v domain.Resource, err error) {
	err = r.Scan(&v.ID, &v.HostID, &v.Kind, &v.ExternalID, &v.Name, &v.Status, &v.Attributes)
	return v, err
}

// Resource returns one resource and its optional view.
func Resource(ctx context.Context, db DB, id string) (domain.Resource, *domain.View, error) {
	if err := ParseID(id); err != nil {
		return domain.Resource{}, nil, err
	}
	var v domain.Resource
	var view *domain.View
	err := db.QueryRow(ctx, `SELECT `+resourceCols+`, view FROM resources WHERE id = $1 AND removed_at IS NULL`, id).
		Scan(&v.ID, &v.HostID, &v.Kind, &v.ExternalID, &v.Name, &v.Status, &v.Attributes, &view)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return v, view, err
}

// Resources lists resources, optionally of one host.
func Resources(ctx context.Context, db DB, hostID, cursor string, limit int) ([]domain.Resource, string, error) {
	if hostID != "" {
		if err := ParseID(hostID); err != nil {
			return nil, "", err
		}
	}
	after, err := idCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	limit = Limit(limit)
	items, err := collect(ctx, db, scanResource, `SELECT `+resourceCols+` FROM resources
		WHERE removed_at IS NULL AND id > $1 AND ($2 = '' OR host_id::text = $2) ORDER BY id LIMIT $3`, after, hostID, limit+1)
	if err != nil {
		return nil, "", err
	}
	items, next := page(items, limit, func(r domain.Resource) string { return encodeCursor(r.ID) })
	return items, next, nil
}

// HostResources returns every resource of a host.
func HostResources(ctx context.Context, db DB, hostID string) ([]domain.Resource, error) {
	return collect(ctx, db, scanResource, `SELECT `+resourceCols+` FROM resources
		WHERE removed_at IS NULL AND host_id = $1 ORDER BY kind, name LIMIT 4000`, hostID)
}

const eventCols = `id, coalesce(host_id::text, ''), coalesce(resource_id::text, ''), type, severity, occurred_at, payload`

func scanEvent(r pgx.CollectableRow) (e domain.Event, err error) {
	err = r.Scan(&e.ID, &e.HostID, &e.ResourceID, &e.Type, &e.Severity, &e.OccurredAt, &e.Data)
	return e, err
}

// Events lists events, newest first.
func Events(ctx context.Context, db DB, hostID, cursor string, limit int) ([]domain.Event, string, error) {
	if hostID != "" {
		if err := ParseID(hostID); err != nil {
			return nil, "", err
		}
	}
	at, id, err := timeCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	limit = Limit(limit)
	items, err := collect(ctx, db, scanEvent, `SELECT `+eventCols+` FROM events
		WHERE ($1 = '' OR host_id::text = $1) AND ($2::timestamptz IS NULL OR (occurred_at, id) < ($2, $3))
		ORDER BY occurred_at DESC, id DESC LIMIT $4`, hostID, at, id, limit+1)
	if err != nil {
		return nil, "", err
	}
	items, next := page(items, limit, func(e domain.Event) string {
		return encodeCursor(e.OccurredAt.Format(time.RFC3339Nano), e.ID)
	})
	return items, next, nil
}

const incidentCols = `id::text, fingerprint, coalesce(host_id::text, ''), coalesce(resource_id::text, ''),
	title, severity, state, opened_at, acknowledged_at, resolved_at`

func scanIncident(r pgx.CollectableRow) (i domain.Incident, err error) {
	err = r.Scan(&i.ID, &i.Fingerprint, &i.HostID, &i.ResourceID, &i.Title, &i.Severity, &i.State,
		&i.OpenedAt, &i.AcknowledgedAt, &i.ResolvedAt)
	return i, err
}

// Incident returns one incident.
func Incident(ctx context.Context, db DB, id string) (domain.Incident, error) {
	if err := ParseID(id); err != nil {
		return domain.Incident{}, err
	}
	return one(collect(ctx, db, scanIncident, `SELECT `+incidentCols+` FROM incidents WHERE id = $1`, id))
}

// Incidents lists incidents, newest first, optionally filtered.
func Incidents(ctx context.Context, db DB, state domain.IncidentState, hostID, cursor string, limit int) ([]domain.Incident, string, error) {
	switch state {
	case "", domain.IncidentOpen, domain.IncidentAcknowledged, domain.IncidentResolved:
	default:
		return nil, "", Invalid("unknown state")
	}
	if hostID != "" {
		if err := ParseID(hostID); err != nil {
			return nil, "", err
		}
	}
	at, id, err := timeCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	if at != nil && ParseID(id) != nil {
		return nil, "", Invalid("malformed cursor")
	}
	if id == "" {
		id = uuid.Nil.String()
	}
	limit = Limit(limit)
	items, err := collect(ctx, db, scanIncident, `SELECT `+incidentCols+` FROM incidents
		WHERE ($1 = '' OR state = $1) AND ($2 = '' OR host_id::text = $2)
		AND ($3::timestamptz IS NULL OR (opened_at, id) < ($3, $4::uuid))
		ORDER BY opened_at DESC, id DESC LIMIT $5`, string(state), hostID, at, id, limit+1)
	if err != nil {
		return nil, "", err
	}
	items, next := page(items, limit, func(i domain.Incident) string {
		return encodeCursor(i.OpenedAt.Format(time.RFC3339Nano), i.ID)
	})
	return items, next, nil
}

// ActiveIncidents returns open and acknowledged incidents.
func ActiveIncidents(ctx context.Context, db DB) ([]domain.Incident, error) {
	return collect(ctx, db, scanIncident, `SELECT `+incidentCols+` FROM incidents
		WHERE state <> 'resolved' ORDER BY opened_at DESC LIMIT 100`)
}

// StatusCounts counts hosts or live resources by status.
func StatusCounts(ctx context.Context, db DB, resources bool) (map[domain.Status]int, error) {
	sql := `SELECT status, count(*) FROM hosts GROUP BY status`
	if resources {
		// Alerts, system information and speed test results are not things that run.
		sql = `SELECT status, count(*) FROM resources WHERE removed_at IS NULL
			AND kind NOT IN ('alert', 'system', 'speedtest') GROUP BY status`
	}
	rows, err := db.Query(ctx, sql)
	if err != nil {
		return nil, err
	}
	out := map[domain.Status]int{}
	var status domain.Status
	var n int
	_, err = pgx.ForEachRow(rows, []any{&status, &n}, func() error {
		out[status] = n
		return nil
	})
	return out, err
}

// Audit records a security relevant action.
func Audit(ctx context.Context, db DB, actor, action, target string) error {
	_, err := db.Exec(ctx, `INSERT INTO audit_log (actor, action, target) VALUES ($1, $2, $3)`, actor, action, target)
	return err
}
