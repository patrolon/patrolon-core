package monitor

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/agentmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/incident"
	"github.com/patrolon/patrolon-core/src/internal/store"
)

// What the NAS and Traefik agents report beyond containers and file systems:
// the limit per snapshot and the prefix of the external id, which keeps the ids of the kinds
// apart. All of it is untrusted.
var nasKinds = map[domain.ResourceKind]struct {
	limit  int
	prefix string
}{
	domain.KindPool:   {agentmsg.MaxPools, domain.PoolPrefix},
	domain.KindDrive:  {agentmsg.MaxDrives, domain.DrivePrefix},
	domain.KindAlert:  {agentmsg.MaxAlerts, domain.AlertPrefix},
	domain.KindSystem: {agentmsg.MaxSystems, domain.SystemExternalID},

	domain.KindRoute:       {agentmsg.MaxRoutes, domain.RoutePrefix},
	domain.KindService:     {agentmsg.MaxServices, domain.ServicePrefix},
	domain.KindCertificate: {agentmsg.MaxCertificates, domain.CertPrefix},

	domain.KindSpeedtest: {1, domain.SpeedtestExternalID},
}

// checkNASLimits rejects a snapshot with too many resources of one kind.
func checkNASLimits(resources []domain.Resource) error {
	count := map[domain.ResourceKind]int{}
	for _, r := range resources {
		if k, ok := nasKinds[r.Kind]; ok {
			if count[r.Kind]++; count[r.Kind] > k.limit {
				return store.Invalid("at most %d resources of kind %q", k.limit, r.Kind)
			}
		}
	}
	return nil
}

func validNASID(r domain.Resource) bool {
	k := nasKinds[r.Kind]
	if r.Kind == domain.KindSystem || r.Kind == domain.KindSpeedtest {
		return r.ExternalID == k.prefix
	}
	return strings.HasPrefix(r.ExternalID, k.prefix) && len(r.ExternalID) > len(k.prefix)
}

// nasStatus is the status of a NAS resource. Where the attributes say what it
// is, they win over what the agent claims.
func nasStatus(r domain.Resource) domain.Status {
	switch r.Kind {
	case domain.KindPool:
		state := r.Attributes[domain.PoolStatus]
		switch {
		case state == "FAULTED" || state == "UNAVAIL" || state == "OFFLINE" || state == "REMOVED":
			return domain.StatusDown
		case r.Attributes[domain.PoolHealthy] == "false" || state != "" && state != "ONLINE":
			return domain.StatusDegraded
		case state == "ONLINE":
			return domain.StatusHealthy
		}
		return domain.StatusUnknown
	case domain.KindAlert:
		if r.Attributes[domain.AlertDismissed] == "true" {
			return domain.StatusHealthy
		}
		switch r.Attributes[domain.AlertLevel] {
		case "INFO", "NOTICE":
			return domain.StatusHealthy
		case "WARNING":
			return domain.StatusDegraded
		case "ERROR", "CRITICAL", "ALERT", "EMERGENCY":
			return domain.StatusDown
		}
		return domain.StatusUnknown
	case domain.KindSpeedtest:
		switch r.Attributes[domain.SpeedtestReason] {
		case domain.SpeedtestReasonFailed:
			return domain.StatusDown
		case domain.SpeedtestReasonSlow, domain.SpeedtestReasonStale:
			return domain.StatusDegraded
		}
		return validStatus(r.Status)
	}
	return traefikStatus(r, time.Now())
}

// observeNAS judges the state a snapshot reports. Alerts of the NAS are only
// listed: the conditions below would otherwise notify twice.
func (s *Service) observeNAS(ctx context.Context, tx pgx.Tx, r domain.Resource, out *changes) error {
	type check struct {
		prefix   string
		bad      bool
		severity domain.Severity
		title    string
	}
	var checks []check
	switch r.Kind {
	case domain.KindPool:
		if r.Status != domain.StatusUnknown {
			checks = append(checks, check{
				fpPool, r.Status != domain.StatusHealthy, domain.SeverityCritical,
				"Pool " + r.Name + " is not healthy",
			})
		}
		if n, err := strconv.ParseInt(r.Attributes[domain.PoolScanErrors], 10, 64); err == nil && n >= 0 {
			checks = append(checks, check{
				fpPoolScan, n > 0, domain.SeverityWarning,
				"Scan of pool " + r.Name + " found errors",
			})
		}
	case domain.KindSystem:
		if r.Status != domain.StatusUnknown {
			checks = append(checks, check{
				fpSystem, r.Status == domain.StatusDown, domain.SeverityCritical,
				"The API of " + r.Name + " cannot be read",
			})
		}
	case domain.KindSpeedtest:
		// One rule per reason, so that a change of reason changes the title.
		if r.Status != domain.StatusUnknown {
			for _, c := range []struct{ reason, prefix, title string }{
				{domain.SpeedtestReasonFailed, fpSpeedFailed, "Speed test of " + r.Name + " failed"},
				{domain.SpeedtestReasonSlow, fpSpeedSlow, "Internet speed of " + r.Name + " is below the threshold"},
				{domain.SpeedtestReasonStale, fpSpeedStale, "No recent speed test result from " + r.Name},
			} {
				bad := r.Status != domain.StatusHealthy && r.Attributes[domain.SpeedtestReason] == c.reason
				checks = append(checks, check{c.prefix, bad, domain.SeverityWarning, c.title})
			}
		}
	}
	for _, c := range checks {
		sig := incident.Signal{At: time.Now(), Obs: incident.Good}
		if c.bad {
			sig.Obs, sig.Severity, sig.Title = incident.Bad, c.severity, c.title
		}
		if err := s.observe(ctx, tx, resourceTarget(c.prefix, r.HostID, r.ID), "", sig, out); err != nil {
			return err
		}
	}
	return nil
}

// removalPrefixes are the rules that end with a resource of a kind.
func removalPrefixes(kind domain.ResourceKind) []string {
	switch kind {
	case domain.KindDisk:
		return []string{fpDisk}
	case domain.KindPool:
		return []string{fpPool, fpPoolScan, fpPoolUsage}
	case domain.KindDrive:
		return []string{fpDriveTemp}
	case domain.KindSystem:
		return []string{fpSystem}
	case domain.KindRoute:
		return []string{fpRoute}
	case domain.KindService:
		return []string{fpService}
	case domain.KindCertificate:
		return []string{fpCert}
	case domain.KindSpeedtest:
		return []string{fpSpeedFailed, fpSpeedSlow, fpSpeedStale}
	case domain.KindAlert:
		return nil
	}
	return []string{fpContainer}
}
