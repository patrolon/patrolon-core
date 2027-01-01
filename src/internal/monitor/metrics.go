package monitor

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/incident"
	"github.com/patrolon/patrolon-core/src/internal/store"
)

const (
	maxSamples   = 5000
	maxValues    = 64
	rawRetention = 24 * time.Hour
	minuteKeep   = 7 * 24 * time.Hour
	quarterKeep  = 30 * 24 * time.Hour
	maxPoints    = 500
	maxLatest    = 100
)

// usable drops samples older than maxAge and non finite values.
func usable(m *domain.MetricSample, now time.Time, maxAge time.Duration) bool {
	if m.At.IsZero() {
		m.At = now
	}
	if m.At.Before(now.Add(-maxAge)) || m.At.After(now.Add(5*time.Minute)) {
		return false
	}
	values := map[string]float64{}
	for k, v := range m.Values {
		if len(values) < maxValues && len(k) <= 100 && !math.IsNaN(v) && !math.IsInf(v, 0) {
			values[k] = v
		}
	}
	m.Values = values
	return len(values) > 0
}

const partitionPrefix = "metric_samples_"

// ensurePartition creates the daily partition of at.
func (s *Service) ensurePartition(ctx context.Context, at time.Time) error {
	day := at.UTC().Truncate(24 * time.Hour)
	name := partitionPrefix + day.Format("20060102")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.partitions[name] {
		return nil
	}
	err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, name); err != nil {
			return err
		}
		// Name and bounds are built from a time value, never from input.
		_, err := tx.Exec(ctx, fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s PARTITION OF metric_samples
			FOR VALUES FROM ('%s') TO ('%s')`, name, day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339)))
		return err
	})
	if err != nil {
		return fmt.Errorf("create partition: %w", err)
	}
	if s.partitions == nil {
		s.partitions = map[string]bool{}
	}
	s.partitions[name] = true
	return nil
}

// writeSamples stores samples whose EntityID is already a Core id.
func (s *Service) writeSamples(ctx context.Context, samples []domain.MetricSample) error {
	now := time.Now()
	batch := &pgx.Batch{}
	latest := map[string]domain.MetricSample{}
	var oldest time.Time
	for _, m := range samples {
		if !usable(&m, now, rawRetention) {
			continue
		}
		if err := s.ensurePartition(ctx, m.At); err != nil {
			return err
		}
		batch.Queue(`INSERT INTO metric_samples (entity_id, at, "values") VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
			m.EntityID, m.At, m.Values)
		if m.At.After(latest[m.EntityID].At) {
			latest[m.EntityID] = m
		}
		if oldest.IsZero() || m.At.Before(oldest) {
			oldest = m.At
		}
	}
	if batch.Len() == 0 {
		return nil
	}
	if err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		return tx.SendBatch(ctx, batch).Close()
	}); err != nil {
		return fmt.Errorf("write metrics: %w", err)
	}
	s.mu.Lock()
	if s.dirty.IsZero() || oldest.Before(s.dirty) {
		s.dirty = oldest
	}
	s.mu.Unlock()
	for _, m := range latest {
		s.Pub.Publish(clientmsg.MetricsSample, m)
	}
	return nil
}

// writeHistory stores samples older than the raw retention straight into the
// rollups, up to the longest retention. Their EntityID is already a Core id.
// Sending one again changes nothing.
func (s *Service) writeHistory(ctx context.Context, samples []domain.MetricSample, now time.Time) error {
	type bucket struct {
		entity     string
		resolution int
		at         time.Time
	}
	type stats struct{ lo, sum, hi, n float64 }
	buckets := map[bucket]map[string]*stats{}
	for _, m := range samples {
		if !usable(&m, now, quarterKeep) {
			continue
		}
		for _, res := range []struct {
			size, keep time.Duration
		}{{time.Minute, minuteKeep}, {15 * time.Minute, quarterKeep}} {
			if m.At.Before(now.Add(-res.keep)) {
				continue
			}
			b := bucket{m.EntityID, int(res.size.Seconds()), m.At.UTC().Truncate(res.size)}
			if buckets[b] == nil {
				buckets[b] = map[string]*stats{}
			}
			for k, v := range m.Values {
				st := buckets[b][k]
				if st == nil {
					st = &stats{lo: v, hi: v}
					buckets[b][k] = st
				}
				st.lo, st.hi, st.sum, st.n = min(st.lo, v), max(st.hi, v), st.sum+v, st.n+1
			}
		}
	}
	if len(buckets) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for b, values := range buckets {
		lo, mean, hi := map[string]float64{}, map[string]float64{}, map[string]float64{}
		for k, st := range values {
			lo[k], mean[k], hi[k] = st.lo, st.sum/st.n, st.hi
		}
		batch.Queue(`INSERT INTO metric_rollups (entity_id, resolution, at, min_values, avg_values, max_values)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (entity_id, resolution, at) DO UPDATE
			SET min_values = excluded.min_values, avg_values = excluded.avg_values, max_values = excluded.max_values`,
			b.entity, b.resolution, b.at, lo, mean, hi)
	}
	if err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		return tx.SendBatch(ctx, batch).Close()
	}); err != nil {
		return fmt.Errorf("write metric history: %w", err)
	}
	return nil
}

type reading struct {
	t     target
	at    time.Time
	value float64
	limit float64
	title string
}

// readings returns the threshold relevant values of one host sample.
func (s *Service) hostReadings(host domain.Host, m domain.MetricSample) []reading {
	var out []reading
	for _, r := range []struct {
		key, prefix, label string
		limit              float64
	}{
		{domain.MetricCPUPercent, fpCPU, "CPU", s.Thresholds.CPU},
		{domain.MetricMemoryPercent, fpMemory, "Memory", s.Thresholds.Memory},
		{domain.MetricDiskPercent, fpHostDisk, "Disk", s.Thresholds.Disk},
	} {
		if v, ok := m.Values[r.key]; ok {
			out = append(out, reading{
				hostTarget(r.prefix, host.ID), m.At, v, r.limit,
				r.label + " usage above " + strconv.Itoa(int(r.limit)) + "% on " + host.Name,
			})
		}
	}
	return out
}

// Metrics stores a batch of an agent and checks the usage thresholds.
func (s *Service) Metrics(ctx context.Context, hostID string, samples []domain.MetricSample) error {
	if len(samples) > maxSamples {
		return store.Invalid("too many samples")
	}
	host, err := store.Host(ctx, s.DB, hostID)
	if err != nil {
		return err
	}
	resources, err := store.HostResources(ctx, s.DB, hostID)
	if err != nil {
		return err
	}
	byExternal := map[string]domain.Resource{}
	for _, r := range resources {
		byExternal[r.ExternalID] = r
	}

	now := time.Now()
	var history []domain.MetricSample
	var readings []reading
	accepted := make([]domain.MetricSample, 0, len(samples))
	for _, m := range samples {
		switch m.EntityID {
		case "": // only an empty id is the host; names may collide with containers
			m.EntityID = host.ID
			readings = append(readings, s.hostReadings(host, m)...)
		default:
			r, ok := byExternal[m.EntityID]
			if !ok {
				continue
			}
			m.EntityID = r.ID
			// A speed test is dated with the time it ran, which may be long ago.
			if r.Kind == domain.KindSpeedtest && !m.At.IsZero() && m.At.Before(now.Add(-rawRetention)) {
				history = append(history, m)
				continue
			}
			if v, ok := m.Values[domain.MetricDiskPercent]; ok && r.Kind == domain.KindDisk {
				readings = append(readings, reading{
					resourceTarget(fpDisk, host.ID, r.ID), m.At, v, s.Thresholds.Disk,
					strings.TrimSpace("Disk " + r.Name + " is nearly full on " + host.Name),
				})
			}
			if v, ok := m.Values[domain.MetricDiskPercent]; ok && r.Kind == domain.KindPool {
				readings = append(readings, reading{
					resourceTarget(fpPoolUsage, host.ID, r.ID), m.At, v, s.Thresholds.Pool,
					"Pool " + r.Name + " is " + strconv.Itoa(int(s.Thresholds.Pool)) + "% full or more on " + host.Name,
				})
			}
			if v, ok := m.Values[domain.MetricTemperatureCelsius]; ok && r.Kind == domain.KindDrive {
				readings = append(readings, reading{
					resourceTarget(fpDriveTemp, host.ID, r.ID), m.At, v, s.Thresholds.DriveTemperature,
					"Drive " + r.Name + " is " + strconv.Itoa(int(s.Thresholds.DriveTemperature)) + " °C or hotter on " + host.Name,
				})
			}
		}
		accepted = append(accepted, m)
	}
	if err := s.writeSamples(ctx, accepted); err != nil {
		return err
	}
	if err := s.writeHistory(ctx, history, now); err != nil {
		return err
	}
	return s.evaluate(ctx, readings)
}

// evaluate feeds readings to the threshold rules.
func (s *Service) evaluate(ctx context.Context, readings []reading) error {
	// Healthy readings only matter for rules that already hold state.
	rows, err := s.DB.Query(ctx, `SELECT fingerprint FROM incident_states`)
	if err != nil {
		return err
	}
	tracked := map[string]bool{}
	var fp string
	if _, err := pgx.ForEachRow(rows, []any{&fp}, func() error {
		tracked[fp] = true
		return nil
	}); err != nil {
		return err
	}

	now := time.Now()
	for _, r := range readings {
		if r.at.IsZero() {
			r.at = now
		}
		if r.at.After(now.Add(5*time.Minute)) || r.at.Before(now.Add(-rawRetention)) {
			continue
		}
		sig := incident.Signal{At: r.at, Obs: incident.Good}
		if r.limit > 0 && r.value >= r.limit {
			sig.Obs, sig.Severity, sig.Title = incident.Bad, domain.SeverityWarning, r.title
		} else if !tracked[r.t.fingerprint] {
			continue
		}
		tracked[r.t.fingerprint] = true
		if err := s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
			return s.observe(ctx, tx, r.t, "", sig, out)
		}); err != nil {
			return err
		}
	}
	return nil
}

const rollupMinutes = `INSERT INTO metric_rollups (entity_id, resolution, at, min_values, avg_values, max_values)
SELECT entity_id, 60, bucket, jsonb_object_agg(key, lo), jsonb_object_agg(key, mean), jsonb_object_agg(key, hi)
FROM (
	SELECT entity_id, date_bin('60 seconds', at, 'epoch') AS bucket, key,
		min(value::float8) AS lo, avg(value::float8) AS mean, max(value::float8) AS hi
	FROM metric_samples, jsonb_each_text("values")
	WHERE at >= $1 AND at < $2
	GROUP BY 1, 2, 3
) t GROUP BY entity_id, bucket
ON CONFLICT (entity_id, resolution, at) DO UPDATE
SET min_values = excluded.min_values, avg_values = excluded.avg_values, max_values = excluded.max_values`

const rollupQuarters = `INSERT INTO metric_rollups (entity_id, resolution, at, min_values, avg_values, max_values)
SELECT entity_id, 900, bucket, jsonb_object_agg(key, lo), jsonb_object_agg(key, mean), jsonb_object_agg(key, hi)
FROM (
	SELECT entity_id, date_bin('900 seconds', at, 'epoch') AS bucket, a.key,
		min((min_values->>a.key)::float8) AS lo, avg(a.value::float8) AS mean, max((max_values->>a.key)::float8) AS hi
	FROM metric_rollups, jsonb_each_text(avg_values) a
	WHERE resolution = 60 AND at >= $1 AND at < $2
	GROUP BY 1, 2, 3
) t GROUP BY entity_id, bucket
ON CONFLICT (entity_id, resolution, at) DO UPDATE
SET min_values = excluded.min_values, avg_values = excluded.avg_values, max_values = excluded.max_values`

// Rollup aggregates complete buckets since the oldest new sample.
func (s *Service) Rollup(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	from := now.Add(-5 * time.Minute)
	if !s.dirty.IsZero() && s.dirty.Before(from) {
		from = s.dirty
	}
	s.dirty = time.Time{}
	s.mu.Unlock()

	_, err := s.DB.Exec(ctx, rollupMinutes, from.Truncate(time.Minute), now.Truncate(time.Minute))
	if err == nil {
		quarter := 15 * time.Minute
		_, err = s.DB.Exec(ctx, rollupQuarters, from.Truncate(quarter), now.Truncate(quarter))
	}
	if err != nil {
		s.mu.Lock()
		s.dirty = from
		s.mu.Unlock()
		return fmt.Errorf("rollup: %w", err)
	}
	return nil
}

// Cleanup removes data past its retention.
func (s *Service) Cleanup(ctx context.Context, now time.Time) error {
	rows, err := s.DB.Query(ctx, `SELECT c.relname::text FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = 'metric_samples'::regclass`)
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, name := range names {
		day, err := time.Parse("20060102", strings.TrimPrefix(name, partitionPrefix))
		if err != nil || !day.Add(24*time.Hour).Before(now.Add(-rawRetention)) {
			continue
		}
		if _, err := s.DB.Exec(ctx, `DROP TABLE IF EXISTS `+pgx.Identifier{name}.Sanitize()); err != nil {
			return fmt.Errorf("drop partition: %w", err)
		}
		s.mu.Lock()
		delete(s.partitions, name)
		s.mu.Unlock()
	}
	for _, q := range []struct {
		sql    string
		before time.Time
	}{
		{`DELETE FROM metric_rollups WHERE resolution = 60 AND at < $1`, now.Add(-minuteKeep)},
		{`DELETE FROM metric_rollups WHERE resolution = 900 AND at < $1`, now.Add(-quarterKeep)},
		{`DELETE FROM notification_log WHERE created_at < $1`, now.Add(-quarterKeep)},
		{`DELETE FROM outbox WHERE coalesce(delivered_at, failed_at) < $1`, now.Add(-quarterKeep)},
		{`DELETE FROM pairing_codes WHERE expires_at < $1`, now.Add(-24 * time.Hour)},
	} {
		if _, err := s.DB.Exec(ctx, q.sql, q.before); err != nil {
			return fmt.Errorf("cleanup: %w", err)
		}
	}
	return s.cleanupHistory(ctx, now)
}

// cleanupHistory drops resolved incidents past their retention and then the
// events of the same age that no remaining incident refers to.
func (s *Service) cleanupHistory(ctx context.Context, now time.Time) error {
	if s.History <= 0 {
		return nil
	}
	before := now.Add(-s.History)
	for _, sql := range []string{
		`DELETE FROM incidents WHERE state = 'resolved' AND resolved_at < $1`,
		`DELETE FROM events e WHERE e.occurred_at < $1
			AND NOT EXISTS (SELECT 1 FROM incident_events ie WHERE ie.event_id = e.id)`,
	} {
		if _, err := s.DB.Exec(ctx, sql, before); err != nil {
			return fmt.Errorf("cleanup history: %w", err)
		}
	}
	return nil
}

// Latest returns the newest raw sample of every entity that has one within the
// raw retention.
func (s *Service) Latest(ctx context.Context, ids []string) ([]clientmsg.LatestMetric, error) {
	if len(ids) > maxLatest {
		return nil, store.Invalid("at most %d entities", maxLatest)
	}
	for _, id := range ids {
		if err := store.ParseID(id); err != nil {
			return nil, err
		}
	}
	rows, err := s.DB.Query(ctx, `SELECT e.id::text, m.at, m."values"
		FROM (SELECT DISTINCT unnest($1::uuid[]) AS id) e
		CROSS JOIN LATERAL (SELECT at, "values" FROM metric_samples
			WHERE entity_id = e.id AND at >= $2 ORDER BY at DESC LIMIT 1) m`,
		ids, time.Now().Add(-rawRetention))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (m clientmsg.LatestMetric, err error) {
		err = row.Scan(&m.EntityID, &m.At, &m.Values)
		m.At = m.At.UTC()
		return m, err
	})
}

// Query returns at most 500 points of one entity, choosing the finest data that
// still covers the range.
func (s *Service) Query(ctx context.Context, req clientmsg.MetricsQueryRequest) (clientmsg.MetricsQueryResponse, error) {
	out := clientmsg.MetricsQueryResponse{Points: []clientmsg.MetricPoint{}}
	if err := store.ParseID(req.EntityID); err != nil {
		return out, err
	}
	span := req.To.Sub(req.From)
	if span <= 0 || span > quarterKeep+24*time.Hour {
		return out, store.Invalid("from must be before to, at most 31 days apart")
	}
	now := time.Now()
	const query = `SELECT date_bin(make_interval(secs => $4), at, 'epoch') AS bucket, key, avg(value::float8)
		FROM %s, jsonb_each_text(%s) WHERE entity_id = $1 AND at >= $2 AND at <= $3 %s GROUP BY 1, 2 ORDER BY 1`
	var sql string
	var resolution time.Duration
	switch {
	case span <= 2*time.Hour && req.From.After(now.Add(-rawRetention-time.Hour)):
		resolution, sql = 10*time.Second, fmt.Sprintf(query, "metric_samples", `"values"`, "")
	case span <= 48*time.Hour && req.From.After(now.Add(-minuteKeep-time.Hour)):
		resolution, sql = time.Minute, fmt.Sprintf(query, "metric_rollups", "avg_values", "AND resolution = 60")
	default:
		resolution, sql = 15*time.Minute, fmt.Sprintf(query, "metric_rollups", "avg_values", "AND resolution = 900")
	}
	bucket := max(resolution, (span/(maxPoints-1)).Truncate(time.Second)+time.Second)
	rows, err := s.DB.Query(ctx, sql, req.EntityID, req.From, req.To, bucket.Seconds())
	if err != nil {
		return out, err
	}
	var at time.Time
	var key string
	var value float64
	_, err = pgx.ForEachRow(rows, []any{&at, &key, &value}, func() error {
		n := len(out.Points)
		if n == 0 || !out.Points[n-1].At.Equal(at) {
			out.Points = append(out.Points, clientmsg.MetricPoint{At: at.UTC(), Values: map[string]float64{}})
			n++
		}
		out.Points[n-1].Values[key] = value
		return nil
	})
	if len(out.Points) > maxPoints {
		out.Points = out.Points[len(out.Points)-maxPoints:]
	}
	return out, err
}
