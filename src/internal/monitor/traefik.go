package monitor

import (
	"context"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/incident"
)

// A certificate with less time left than this warns, then turns critical.
const (
	certWarning  = 14 * 24 * time.Hour
	certCritical = 3 * 24 * time.Hour
)

// traefikStatus is the status of a Traefik resource, judged from its attributes
// where they say more than the agent claims.
func traefikStatus(r domain.Resource, now time.Time) domain.Status {
	claimed := validStatus(r.Status)
	switch r.Kind {
	case domain.KindRoute:
		if r.Attributes[domain.RouteError] != "" && claimed != domain.StatusDown {
			return domain.StatusDegraded
		}
	case domain.KindService:
		up, err := strconv.Atoi(r.Attributes[domain.ServiceServersUp])
		total, totalErr := strconv.Atoi(r.Attributes[domain.ServiceServersTotal])
		// Both are absent without a Traefik health check.
		if err != nil || totalErr != nil || up < 0 || total < 0 {
			return claimed
		}
		switch {
		case up == 0:
			return domain.StatusDown
		case up < total:
			return domain.StatusDegraded
		}
		return domain.StatusHealthy
	case domain.KindCertificate:
		notAfter, err := time.Parse(time.RFC3339, r.Attributes[domain.CertNotAfter])
		if err != nil {
			return claimed
		}
		switch left := notAfter.Sub(now); {
		case left < certCritical:
			return domain.StatusDown
		case left < certWarning:
			return domain.StatusDegraded
		}
		return domain.StatusHealthy
	}
	return claimed
}

// observeTraefik judges one route, service or certificate. Unknown says
// nothing. tracked holds the fingerprints with engine state, so that healthy
// resources cost no queries.
func (s *Service) observeTraefik(ctx context.Context, tx pgx.Tx, r domain.Resource, tracked map[string]bool, out *changes) error {
	var prefix, title string
	severity := domain.SeverityWarning
	switch r.Kind {
	case domain.KindRoute:
		prefix, title = fpRoute, "Route "+r.Name+" has an error"
	case domain.KindService:
		prefix, title = fpService, "Service "+r.Name+" is partly down"
		if r.Status == domain.StatusDown {
			severity, title = domain.SeverityCritical, "Service "+r.Name+" is down"
		}
	case domain.KindCertificate:
		prefix, title = fpCert, "Certificate "+r.Name+" expires in less than 14 days"
		if r.Status == domain.StatusDown {
			severity, title = domain.SeverityCritical, "Certificate "+r.Name+" has expired or expires within 3 days"
		}
	default:
		return nil
	}
	t := resourceTarget(prefix, r.HostID, r.ID)
	sig := incident.Signal{At: time.Now(), Obs: incident.Good}
	switch r.Status {
	case domain.StatusDown, domain.StatusDegraded:
		sig.Obs, sig.Severity, sig.Title = incident.Bad, severity, title
	case domain.StatusHealthy:
		if !tracked[t.fingerprint] {
			return nil
		}
	default:
		return nil
	}
	return s.observe(ctx, tx, t, "", sig, out)
}

// trackedStates returns the fingerprints of a host's Traefik resources that
// hold engine state.
func trackedStates(ctx context.Context, tx pgx.Tx, hostID string) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `SELECT i.fingerprint FROM incident_states i JOIN resources r
		ON i.fingerprint IN ($2 || ':' || r.id, $3 || ':' || r.id, $4 || ':' || r.id)
		WHERE r.host_id = $1`, hostID, fpRoute, fpService, fpCert)
	if err != nil {
		return nil, err
	}
	fingerprints, err := pgx.CollectRows(rows, pgx.RowTo[string])
	out := map[string]bool{}
	for _, fp := range fingerprints {
		out[fp] = true
	}
	return out, err
}
