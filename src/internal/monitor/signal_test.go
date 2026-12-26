package monitor

import (
	"testing"

	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/incident"
)

func TestContainerSignal(t *testing.T) {
	const none = incident.Observation(-1)
	tests := []struct {
		name   string
		event  string
		data   map[string]string
		obs    incident.Observation
		status domain.Status
	}{
		{"crash", domain.EventContainerDie, map[string]string{"exitCode": "1"}, incident.Bad, domain.StatusDown},
		{"clean exit", domain.EventContainerDie, map[string]string{"exitCode": "0"}, none, domain.StatusDown},
		{"requested stop", domain.EventContainerDie, map[string]string{"exitCode": "137", "requested": "true"}, incident.Cancel, domain.StatusDown},
		{"oom", domain.EventContainerOOM, nil, incident.Bad, domain.StatusDown},
		{"unhealthy", domain.EventContainerHealth, map[string]string{"health": "unhealthy"}, incident.Bad, domain.StatusDegraded},
		{"healthy", domain.EventContainerHealth, map[string]string{"health": "healthy"}, incident.Good, domain.StatusHealthy},
		{"starting", domain.EventContainerHealth, map[string]string{"health": "starting"}, none, ""},
		{"start", domain.EventContainerStart, nil, incident.Good, domain.StatusHealthy},
		{"stop", domain.EventContainerStop, nil, incident.Cancel, domain.StatusDown},
		{"unknown", "container.rename", nil, none, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sig, status := containerSignal("web", domain.Event{Type: tt.event, Data: tt.data})
			obs := none
			if sig != nil {
				obs = sig.Obs
			}
			if obs != tt.obs || status != tt.status {
				t.Errorf("got %d %q, want %d %q", obs, status, tt.obs, tt.status)
			}
		})
	}
}
