package incident

import (
	"testing"
	"time"

	"github.com/patrolon/patrolon-protocol/domain"
)

func TestApply(t *testing.T) {
	type step struct {
		after     time.Duration
		obs       Observation
		severity  domain.Severity
		immediate bool
		want      Transition
	}
	s := time.Second
	m := time.Minute
	tests := []struct {
		name  string
		rule  Rule
		steps []step
	}{
		{"die opens after the grace period", ContainerRule, []step{
			{0, Bad, "critical", false, None},
			{5 * s, Tick, "", false, None},
			{10 * s, Tick, "", false, Opened},
			{20 * s, Tick, "", false, None},
		}},
		{"manual stop opens nothing", ContainerRule, []step{
			{0, Bad, "critical", false, None},
			{1 * s, Cancel, "", false, None},
			{time.Hour, Tick, "", false, None},
		}},
		{"quick restart opens nothing", ContainerRule, []step{
			{0, Bad, "critical", false, None},
			{2 * s, Good, "", false, None},
			{time.Hour, Tick, "", false, None},
		}},
		{"crash loop opens despite restarts", ContainerRule, []step{
			{0, Bad, "critical", false, None},
			{1 * s, Good, "", false, None},
			{20 * s, Bad, "critical", false, None},
			{21 * s, Good, "", false, None},
			{40 * s, Bad, "critical", false, Opened},
			{41 * s, Good, "", false, None},
			{50 * s, Bad, "critical", false, None},
			{51 * s, Good, "", false, None},
			{60 * s, Tick, "", false, None},
			{81 * s, Tick, "", false, Resolved},
		}},
		{"oom is immediate and manual stop resolves", ContainerRule, []step{
			{0, Bad, "critical", true, Opened},
			{1 * s, Cancel, "", false, Resolved},
		}},
		{"escalation", ContainerRule, []step{
			{0, Bad, "warning", true, Opened},
			{1 * s, Bad, "critical", true, Escalated},
			{2 * s, Bad, "warning", true, None},
		}},
		{"check needs three failures and two successes", CheckRule, []step{
			{0, Bad, "critical", false, None},
			{30 * s, Bad, "critical", false, None},
			{60 * s, Bad, "critical", false, Opened},
			{90 * s, Good, "", false, None},
			{120 * s, Bad, "critical", false, None},
			{150 * s, Good, "", false, None},
			{180 * s, Good, "", false, Resolved},
		}},
		{"flapping check opens on N of M", CheckRule, []step{
			{0, Bad, "critical", false, None},
			{1 * m, Good, "", false, None},
			{2 * m, Bad, "critical", false, None},
			{3 * m, Good, "", false, None},
			{4 * m, Bad, "critical", false, None},
			{5 * m, Good, "", false, None},
			{6 * m, Bad, "critical", false, Opened},
		}},
		{"threshold must last and recover", ThresholdRule, []step{
			{0, Bad, "warning", false, None},
			{4 * m, Bad, "warning", false, None},
			{5 * m, Bad, "warning", false, Opened},
			{6 * m, Good, "", false, None},
			{7 * m, Bad, "warning", false, None},
			{8 * m, Good, "", false, None},
			{12 * m, Good, "", false, None},
			{13 * m, Tick, "", false, Resolved},
		}},
	}

	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var state State
			for i, st := range tt.steps {
				var got Transition
				state, got = Apply(tt.rule, state, Signal{
					At: start.Add(st.after), Obs: st.obs, Severity: st.severity, Immediate: st.immediate,
				})
				if got != st.want {
					t.Fatalf("step %d: transition = %d, want %d (state %+v)", i, got, st.want, state)
				}
			}
		})
	}
}
