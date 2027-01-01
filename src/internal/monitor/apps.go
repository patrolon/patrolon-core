package monitor

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/store"
)

// The app catalog. Core never requests the url of an app; a health url is
// requested by a check that belongs to the app.

const (
	maxAppName        = 100
	maxAppDescription = 500
	maxAppVersion     = 100
	maxAppURL         = 2048
	maxAppPosition    = 1_000_000
	// maxCatalogIconBytes bounds all icons together: apps.list returns them in
	// one message.
	maxCatalogIconBytes = 4 << 20
	uptimeWindow        = 7 * 24 * time.Hour
)

// appURL checks the url of an app.
func appURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	unsafe := strings.ContainsFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
	if err != nil || unsafe || len(raw) > maxAppURL || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", store.Invalid("url must be an http(s) url without credentials")
	}
	return raw, nil
}

// urlKey compares urls that name the same page.
func urlKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Host, u.Fragment, u.RawFragment = strings.ToLower(u.Host), "", ""
	u.Path, u.RawPath = strings.TrimRight(u.Path, "/"), strings.TrimRight(u.RawPath, "/")
	return u.String()
}

// validIcon accepts an empty icon or a data URI whose bytes are the image type
// it declares.
func validIcon(icon string) error {
	if icon == "" {
		return nil
	}
	if len(icon) > clientmsg.MaxAppIconBytes {
		return store.Invalid("icon is larger than %d bytes", clientmsg.MaxAppIconBytes)
	}
	for _, kind := range []string{"image/png", "image/jpeg", "image/webp"} {
		if data, ok := strings.CutPrefix(icon, "data:"+kind+";base64,"); ok {
			raw, err := base64.StdEncoding.Strict().DecodeString(data)
			if err == nil && http.DetectContentType(raw) == kind {
				return nil
			}
			break
		}
	}
	return store.Invalid("icon must be a base64 data URI of a PNG, JPEG or WebP image")
}

func validApp(a *clientmsg.App) error {
	a.Name, a.Description, a.Version = strings.TrimSpace(a.Name), strings.TrimSpace(a.Description), strings.TrimSpace(a.Version)
	switch {
	case a.Name == "" || utf8.RuneCountInString(a.Name) > maxAppName:
		return store.Invalid("name is required, at most %d characters", maxAppName)
	case utf8.RuneCountInString(a.Description) > maxAppDescription:
		return store.Invalid("description has at most %d characters", maxAppDescription)
	case utf8.RuneCountInString(a.Version) > maxAppVersion:
		return store.Invalid("version has at most %d characters", maxAppVersion)
	case a.Position < -maxAppPosition || a.Position > maxAppPosition:
		return store.Invalid("position is out of range")
	case strings.ContainsRune(a.Name+a.Description+a.Version, 0):
		return store.Invalid("text must not contain NUL")
	}
	var err error
	if a.URL, err = appURL(a.URL); err != nil {
		return err
	}
	if a.HealthURL != "" {
		if _, err = appURL(a.HealthURL); err != nil {
			return store.Invalid("healthUrl must be an http(s) url without credentials")
		}
	}
	if a.ResourceID != "" {
		if err := store.ParseID(a.ResourceID); err != nil {
			return err
		}
	}
	return validIcon(a.Icon)
}

// imageTag is the version a container image names, empty for "latest" and for
// images without a tag.
func imageTag(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if strings.HasPrefix(image, "sha256:") {
		return ""
	}
	_, tag, ok := strings.Cut(image[strings.LastIndex(image, "/")+1:], ":")
	if !ok || tag == "latest" || utf8.RuneCountInString(tag) > maxAppVersion {
		return ""
	}
	return tag
}

// linked is what an app takes from its resource.
type linked struct {
	kind    domain.ResourceKind
	status  domain.Status
	since   *time.Time
	image   string
	hostID  string
	history []string // the resource and, for a route, its service
}

var statusRank = map[domain.Status]int{domain.StatusHealthy: 1, domain.StatusDegraded: 2, domain.StatusDown: 3}

// linkedResources reads the live routes, checks and containers among ids. A
// route is as bad as its service. Nothing is known while the agent is offline
// or cannot read its source.
func linkedResources(ctx context.Context, db store.DB, ids []string) (map[string]linked, error) {
	rows, err := db.Query(ctx, `SELECT r.id::text, r.kind, r.status, r.status_since, coalesce(r.attributes->>'image', ''),
			coalesce(r.host_id::text, ''), coalesce(s.id::text, ''), coalesce(s.status, ''), s.status_since,
			coalesce(h.status = 'down', false) OR EXISTS (SELECT 1 FROM resources y WHERE y.host_id = r.host_id
				AND y.kind = 'system' AND y.status = 'down' AND y.removed_at IS NULL)
		FROM resources r
		LEFT JOIN hosts h ON h.id = r.host_id
		LEFT JOIN resources s ON r.kind = 'route' AND s.host_id = r.host_id AND s.kind = 'service'
			AND s.external_id = r.attributes->>'service' AND s.removed_at IS NULL
		WHERE r.id = ANY($1::uuid[]) AND r.removed_at IS NULL AND r.kind IN ('route', 'check', 'container')`, ids)
	if err != nil {
		return nil, err
	}
	out := map[string]linked{}
	var id, serviceID string
	var l linked
	var serviceStatus domain.Status
	var serviceSince *time.Time
	var stale bool
	_, err = pgx.ForEachRow(rows, []any{
		&id, &l.kind, &l.status, &l.since, &l.image, &l.hostID,
		&serviceID, &serviceStatus, &serviceSince, &stale,
	}, func() error {
		v := l
		v.history = []string{id}
		if serviceID != "" {
			v.history = append(v.history, serviceID)
			if statusRank[serviceStatus] > statusRank[v.status] {
				v.status, v.since = serviceStatus, serviceSince
			}
		}
		if stale {
			v.status = domain.StatusUnknown
		}
		if v.status == domain.StatusUnknown {
			v.since = nil
		}
		out[id] = v
		return nil
	})
	return out, err
}

type cachedUptime struct {
	until time.Time
	value *float64
}

// uptime is the share of the observed part of the last 7 days without a
// critical incident; nil without reports. Answers are reused for a minute.
func (s *Service) uptime(ctx context.Context, id string, l linked) (*float64, error) {
	now := time.Now().UTC()
	s.mu.Lock()
	hit, found := s.uptimes[id]
	s.mu.Unlock()
	if found && now.Before(hit.until) {
		return hit.value, nil
	}
	// Routes have no samples of their own; their agent's host does.
	entity := id
	if l.kind == domain.KindRoute {
		entity = l.hostID
	}
	const bucket = time.Hour
	count := int(uptimeWindow / bucket)
	start := now.Truncate(bucket).Add(-time.Duration(count-1) * bucket)
	rows, err := s.DB.Query(ctx, `SELECT at FROM metric_rollups WHERE resolution = 60 AND at >= $1 AND entity_id = $2
		UNION SELECT date_bin('60 seconds', at, 'epoch') FROM metric_samples WHERE at >= $3 AND entity_id = $2`,
		start, entity, now.Add(-5*time.Minute))
	if err != nil {
		return nil, err
	}
	reported, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		return nil, err
	}
	var value *float64
	if len(reported) > 0 {
		rows, err = s.DB.Query(ctx, `SELECT opened_at, coalesce(resolved_at, $2), severity = 'critical' FROM incidents
			WHERE severity IN ('warning', 'critical') AND opened_at < $2 AND coalesce(resolved_at, $2) > $1
			AND resource_id = ANY($3::uuid[])`, start, now, l.history)
		if err != nil {
			return nil, err
		}
		problems, err := pgx.CollectRows(rows, pgx.RowToStructByPos[problem])
		if err != nil {
			return nil, err
		}
		value = availability(start, now, bucket, count, reported, problems).UptimePercent
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.uptimes == nil {
		s.uptimes = map[string]cachedUptime{}
	}
	s.uptimes[id] = cachedUptime{now.Add(availabilityTTL), value}
	return value, nil
}

const appCols = `id::text, name, description, url, icon, coalesce(resource_id::text, ''), version, position,
	coalesce((SELECT c.definition->>'target' FROM checks c WHERE c.app_id = apps.id), '')`

func scanApp(r pgx.CollectableRow) (a clientmsg.App, err error) {
	err = r.Scan(&a.ID, &a.Name, &a.Description, &a.URL, &a.Icon, &a.ResourceID, &a.Version, &a.Position, &a.HealthURL)
	return a, err
}

// describe fills what Core derives: the status from the health check of an app
// or else from the linked resource, the version from a linked container.
func (s *Service) describe(ctx context.Context, apps []clientmsg.App) error {
	var ids, checked []string
	for _, a := range apps {
		if a.ResourceID != "" {
			ids = append(ids, a.ResourceID)
		}
		if a.HealthURL != "" {
			checked = append(checked, a.ID)
		}
	}
	health := map[string]string{} // app id to the resource of its check
	if len(checked) > 0 {
		rows, err := s.DB.Query(ctx, `SELECT c.app_id::text, r.id::text FROM checks c
			JOIN resources r ON r.host_id IS NULL AND r.kind = 'check' AND r.external_id = c.id::text AND r.removed_at IS NULL
			WHERE c.app_id = ANY($1::uuid[])`, checked)
		if err != nil {
			return err
		}
		var appID, resourceID string
		if _, err := pgx.ForEachRow(rows, []any{&appID, &resourceID}, func() error {
			health[appID], ids = resourceID, append(ids, resourceID)
			return nil
		}); err != nil {
			return err
		}
	}
	if len(ids) == 0 {
		return nil
	}
	resources, err := linkedResources(ctx, s.DB, ids)
	if err != nil {
		return err
	}
	for i := range apps {
		a := &apps[i]
		id := a.ResourceID
		if l, ok := resources[id]; ok && a.Version == "" && l.kind == domain.KindContainer {
			a.Version = imageTag(l.image)
		}
		if a.HealthURL != "" {
			id = health[a.ID]
		}
		l, ok := resources[id]
		if !ok {
			continue
		}
		a.Status, a.StatusSince = l.status, l.since
		if a.UptimePercent, err = s.uptime(ctx, id, l); err != nil {
			return err
		}
	}
	return nil
}

// Apps returns the catalog.
func (s *Service) Apps(ctx context.Context) (clientmsg.AppsResponse, error) {
	var out clientmsg.AppsResponse
	rows, err := s.DB.Query(ctx, `SELECT `+appCols+` FROM apps ORDER BY position, lower(name), id`)
	if err != nil {
		return out, err
	}
	if out.Items, err = pgx.CollectRows(rows, scanApp); err != nil {
		return out, err
	}
	if out.Items == nil {
		out.Items = []clientmsg.App{}
	}
	if err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM hosts WHERE os = $1)`, domain.OSTraefik).
		Scan(&out.TraefikConnected); err != nil {
		return out, err
	}
	return out, s.describe(ctx, out.Items)
}

// SaveApp creates an app, or replaces the one with the same id.
func (s *Service) SaveApp(ctx context.Context, a clientmsg.App) (clientmsg.App, error) {
	if err := validApp(&a); err != nil {
		return a, err
	}
	health := clientmsg.Check{Type: CheckHTTP, Target: a.HealthURL, Enabled: true}
	if a.HealthURL != "" {
		// Judged like any check; the name is the app's, which is already valid.
		health.Name = "health"
		if err := validCheck(&health, s.BlockPrivateTargets); err != nil {
			return a, err
		}
	}
	health.Name = a.Name
	if a.ID != "" {
		if err := store.ParseID(a.ID); err != nil {
			return a, err
		}
	}
	var saved clientmsg.App
	err := s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		// One save at a time, so that the limits hold.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('apps', 0))`); err != nil {
			return err
		}
		var previous string
		if a.ID != "" {
			err := tx.QueryRow(ctx, `SELECT coalesce(resource_id::text, '') FROM apps WHERE id = $1`, a.ID).Scan(&previous)
			if errors.Is(err, pgx.ErrNoRows) {
				return store.ErrNotFound
			}
			if err != nil {
				return err
			}
		}
		var count, icons int
		if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(sum(length(icon)), 0) FROM apps WHERE id::text <> $1`, a.ID).
			Scan(&count, &icons); err != nil {
			return err
		}
		if a.ID == "" && count >= clientmsg.MaxApps {
			return store.Invalid("at most %d apps", clientmsg.MaxApps)
		}
		if a.Icon != "" && icons+len(a.Icon) > maxCatalogIconBytes {
			return store.Invalid("the icons of all apps are at most %d bytes together", maxCatalogIconBytes)
		}
		if a.ResourceID != "" {
			resources, err := linkedResources(ctx, tx, []string{a.ResourceID})
			if err != nil {
				return err
			}
			l, ok := resources[a.ResourceID]
			// A resource that went away may stay linked.
			if !ok && a.ResourceID != previous {
				return store.Invalid("resourceId must be a route, check or container")
			}
			// A client sends the derived version back; keep following the image.
			if l.kind == domain.KindContainer && a.Version == imageTag(l.image) {
				a.Version = ""
			}
		}
		args := []any{a.Name, a.Description, a.URL, a.Icon, a.ResourceID, a.Version, a.Position}
		sql := `INSERT INTO apps (name, description, url, icon, resource_id, version, position)
			VALUES ($1, $2, $3, $4, nullif($5, '')::uuid, $6, $7) RETURNING ` + appCols
		if a.ID != "" {
			sql = `UPDATE apps SET name = $1, description = $2, url = $3, icon = $4,
				resource_id = nullif($5, '')::uuid, version = $6, position = $7 WHERE id = $8 RETURNING ` + appCols
			args = append(args, a.ID)
		}
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		if saved, err = pgx.CollectExactlyOneRow(rows, scanApp); err != nil {
			return err
		}
		if err := s.syncHealthCheck(ctx, tx, saved.ID, health, out); err != nil {
			return err
		}
		saved.HealthURL = health.Target
		out.add(clientmsg.AppsChanged, nil)
		return nil
	})
	if err != nil {
		return saved, err
	}
	apps := []clientmsg.App{saved}
	err = s.describe(ctx, apps)
	return apps[0], err
}

// RemoveApp deletes an app.
func (s *Service) RemoveApp(ctx context.Context, id string) error {
	if err := store.ParseID(id); err != nil {
		return err
	}
	return s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		// Not while a save of this app adds its check.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('apps', 0))`); err != nil {
			return err
		}
		if err := s.syncHealthCheck(ctx, tx, id, clientmsg.Check{}, out); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM apps WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return store.ErrNotFound
		}
		out.add(clientmsg.AppsChanged, nil)
		return nil
	})
}

// syncHealthCheck makes the check of an app probe the target of c under its
// name; an empty target removes the check.
func (s *Service) syncHealthCheck(ctx context.Context, tx pgx.Tx, appID string, c clientmsg.Check, out *changes) error {
	var name, target string
	err := tx.QueryRow(ctx, `SELECT id::text, name, definition->>'target' FROM checks WHERE app_id = $1 FOR UPDATE`, appID).
		Scan(&c.ID, &name, &target)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	switch {
	case c.Target == "":
		if c.ID == "" {
			return nil
		}
		return s.removeCheck(ctx, tx, c.ID, out)
	case c.ID == "" || c.Target != target:
		return s.writeCheck(ctx, tx, &c, appID, out)
	case c.Name == name:
		return nil // an unchanged target keeps its status and incident
	}
	if _, err := tx.Exec(ctx, `UPDATE checks SET name = $2 WHERE id = $1`, c.ID, c.Name); err != nil {
		return err
	}
	r := domain.Resource{Kind: domain.KindCheck, ExternalID: c.ID, Name: c.Name}
	if err := tx.QueryRow(ctx, `UPDATE resources SET name = $2
		WHERE host_id IS NULL AND kind = 'check' AND external_id = $1 RETURNING id::text, status, attributes`, c.ID, c.Name).
		Scan(&r.ID, &r.Status, &r.Attributes); err != nil {
		return err
	}
	out.add(clientmsg.ResourceUpserted, r)
	return nil
}

// AppSuggestions lists the routes with a url that is not in the catalog.
func (s *Service) AppSuggestions(ctx context.Context) ([]clientmsg.AppSuggestion, error) {
	rows, err := s.DB.Query(ctx, `SELECT url, coalesce(resource_id::text, '') FROM apps`)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	var raw, resourceID string
	if _, err := pgx.ForEachRow(rows, []any{&raw, &resourceID}, func() error {
		known[urlKey(raw)], known[resourceID] = true, true
		return nil
	}); err != nil {
		return nil, err
	}
	rows, err = s.DB.Query(ctx, `SELECT id::text, name, attributes->>'url' FROM resources
		WHERE kind = 'route' AND removed_at IS NULL AND attributes->>'url' <> '' ORDER BY lower(name), id`)
	if err != nil {
		return nil, err
	}
	var out []clientmsg.AppSuggestion
	var ids []string
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &raw}, func() error {
		// The url comes from an agent and is judged like a typed one.
		target, err := appURL(raw)
		if err != nil || known[id] || known[urlKey(target)] {
			return nil //nolint:nilerr // an unusable url is not suggested
		}
		known[urlKey(target)] = true
		// Traefik names end with their provider, such as "web@docker".
		short, _, _ := strings.Cut(name, "@")
		out, ids = append(out, clientmsg.AppSuggestion{ResourceID: id, Name: short, URL: target}), append(ids, id)
		return nil
	}); err != nil {
		return nil, err
	}
	resources, err := linkedResources(ctx, s.DB, ids)
	for i := range out {
		out[i].Status = resources[out[i].ResourceID].status
	}
	return out, err
}

// appsAffected reports whether committed changes alter what apps.list returns.
func (s *Service) appsAffected(ctx context.Context, out changes) bool {
	// SaveApp and RemoveApp already say so.
	if slices.ContainsFunc(out, func(c change) bool { return c.msgType == clientmsg.AppsChanged }) {
		return false
	}
	var resources, hosts []string
	for _, c := range out {
		switch v := c.payload.(type) {
		case domain.Resource:
			resources = append(resources, v.ID)
		case clientmsg.IDRequest:
			resources = append(resources, v.ID)
		case domain.Host:
			// A new Traefik agent changes traefikConnected.
			if v.OS == domain.OSTraefik {
				return true
			}
			hosts = append(hosts, v.ID)
		}
	}
	if len(resources)+len(hosts) == 0 {
		return false
	}
	var affected bool
	err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM checks c JOIN resources r ON r.host_id IS NULL
			AND r.kind = 'check' AND r.external_id = c.id::text WHERE c.app_id IS NOT NULL AND r.id = ANY($1::uuid[]))
		OR EXISTS (SELECT 1 FROM apps a JOIN resources r ON r.id = a.resource_id
		WHERE r.id = ANY($1::uuid[]) OR r.host_id = ANY($2::uuid[])
		OR EXISTS (SELECT 1 FROM resources s WHERE s.id = ANY($1::uuid[]) AND s.host_id = r.host_id
			AND (s.kind = 'system' OR s.kind = 'service' AND r.kind = 'route' AND s.external_id = r.attributes->>'service')))`, resources, hosts).Scan(&affected)
	if err != nil {
		s.Log.Warn("look up apps", "error", err)
	}
	return affected
}
