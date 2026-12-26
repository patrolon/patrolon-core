package monitor

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/store"
)

const availabilityTTL = time.Minute

// windows are the health histories a client may ask for.
var windows = map[string]struct {
	bucket time.Duration
	count  int
}{
	"24h": {30 * time.Minute, 48},
	"7d":  {time.Hour, 7 * 24},
}

// problem is the time one warning or critical incident was active.
type problem struct {
	From, To time.Time
	Critical bool
}

// availability grades every bucket minute by minute. A minute is observed when
// a host reported in it or a critical incident was active; all others stay
// unknown and do not count towards the uptime. A warning only degrades a
// reported minute: it may still be open while nothing is being watched.
func availability(start, now time.Time, bucket time.Duration, count int, reported []time.Time, problems []problem) clientmsg.Availability {
	perBucket := int(bucket / time.Minute)
	const (
		none = iota
		healthy
		degraded
		down
	)
	minutes := make([]int, perBucket*count)
	// index is the minute of at, clipped to the part of the window that has passed.
	index := func(at time.Time) int {
		if at.After(now) {
			at = now
		}
		return min(max(int(at.Sub(start)/time.Minute), 0), len(minutes))
	}
	for _, at := range reported {
		if i := int(at.Sub(start) / time.Minute); !at.Before(start) && at.Before(now) && i < len(minutes) {
			minutes[i] = healthy
		}
	}
	for _, p := range problems {
		grade := degraded
		if p.Critical {
			grade = down
		}
		// A started minute counts as a whole one.
		end := index(p.To.Add(time.Minute - time.Nanosecond))
		for i := index(p.From); i < end; i++ {
			if grade == degraded && minutes[i] == none {
				continue
			}
			minutes[i] = max(minutes[i], grade)
		}
	}

	out := clientmsg.Availability{BucketSeconds: int(bucket / time.Second), Buckets: make([]clientmsg.AvailabilityBucket, count)}
	status := [...]domain.Status{domain.StatusUnknown, domain.StatusHealthy, domain.StatusDegraded, domain.StatusDown}
	var observed, lost int
	for b := range out.Buckets {
		worst := none
		for _, m := range minutes[b*perBucket : (b+1)*perBucket] {
			worst = max(worst, m)
			if m != none {
				observed++
			}
			if m == down {
				lost++
			}
		}
		out.Buckets[b] = clientmsg.AvailabilityBucket{At: start.Add(time.Duration(b) * bucket), Status: status[worst]}
	}
	if observed > 0 {
		uptime := 100 * float64(observed-lost) / float64(observed)
		out.UptimePercent = &uptime
	}
	return out
}

type cachedAvailability struct {
	until time.Time
	value clientmsg.Availability
}

// Availability returns the health history of one host, or of everything when
// hostID is empty. Answers are reused for a minute.
func (s *Service) Availability(ctx context.Context, req clientmsg.AvailabilityRequest) (clientmsg.Availability, error) {
	var out clientmsg.Availability
	window, ok := windows[req.Window]
	if !ok {
		return out, store.Invalid(`window must be "24h" or "7d"`)
	}
	if req.HostID != "" {
		if err := store.ParseID(req.HostID); err != nil {
			return out, err
		}
	}
	now := time.Now().UTC()
	s.mu.Lock()
	hit, found := s.availability[req]
	s.mu.Unlock()
	if found && now.Before(hit.until) {
		return hit.value, nil
	}
	if req.HostID != "" {
		if _, err := store.Host(ctx, s.DB, req.HostID); err != nil {
			return out, err
		}
	}

	// The last bucket is the one in progress.
	start := now.Truncate(window.bucket).Add(-time.Duration(window.count-1) * window.bucket)
	// The newest minutes are not rolled up yet, so raw samples cover them.
	rows, err := s.DB.Query(ctx, `WITH scope AS (SELECT id FROM hosts WHERE $2 = '' OR id = nullif($2, '')::uuid)
		SELECT at FROM metric_rollups WHERE resolution = 60 AND at >= $1 AND entity_id IN (SELECT id FROM scope)
		UNION
		SELECT date_bin('60 seconds', at, 'epoch') FROM metric_samples
		WHERE at >= $3 AND entity_id IN (SELECT id FROM scope)`, start, req.HostID, now.Add(-5*time.Minute))
	if err != nil {
		return out, err
	}
	reported, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		return out, err
	}
	rows, err = s.DB.Query(ctx, `SELECT opened_at, coalesce(resolved_at, $2), severity = 'critical' FROM incidents
		WHERE severity IN ('warning', 'critical') AND opened_at < $2 AND coalesce(resolved_at, $2) > $1
		AND ($3 = '' OR host_id = nullif($3, '')::uuid)`, start, now, req.HostID)
	if err != nil {
		return out, err
	}
	problems, err := pgx.CollectRows(rows, pgx.RowToStructByPos[problem])
	if err != nil {
		return out, err
	}
	out = availability(start, now, window.bucket, window.count, reported, problems)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.availability == nil {
		s.availability = map[clientmsg.AvailabilityRequest]cachedAvailability{}
	}
	s.availability[req] = cachedAvailability{now.Add(availabilityTTL), out}
	return out, nil
}
