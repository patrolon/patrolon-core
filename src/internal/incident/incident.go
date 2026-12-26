// Package incident holds the pure rule engine that turns observations into
// incident transitions. It performs no I/O.
package incident

import (
	"slices"
	"time"

	"github.com/patrolon/patrolon-protocol/domain"
)

// Observation is what one signal says about an entity.
type Observation int

// Observations.
const (
	// Tick only lets time pass.
	Tick Observation = iota
	// Bad reports a failure.
	Bad
	// Good reports health.
	Good
	// Cancel reports a deliberate stop: pending failures are forgotten and an
	// open incident ends.
	Cancel
)

// Reasons that change how recovery is judged.
const (
	ReasonExit      = "exit"
	ReasonOOM       = "oom"
	ReasonUnhealthy = "unhealthy"
)

// Signal is one input of the engine.
type Signal struct {
	At        time.Time
	Obs       Observation
	Severity  domain.Severity
	Title     string
	Reason    string
	Immediate bool // opens without waiting for OpenDelay
}

// Rule tunes when incidents open and close.
type Rule struct {
	OpenStreak    int           // consecutive failures needed
	OpenDelay     time.Duration // the failure must also last this long
	FlapCount     int           // N failures ...
	FlapWindow    time.Duration // ... within this window open at once
	RecoverStreak int           // consecutive successes needed
	ResolveDelay  time.Duration // health must also last this long
}

// Built in rules per source.
var (
	ContainerRule = Rule{OpenStreak: 1, OpenDelay: 10 * time.Second, FlapCount: 3, FlapWindow: 5 * time.Minute, RecoverStreak: 1, ResolveDelay: 30 * time.Second}
	CheckRule     = Rule{OpenStreak: 3, FlapCount: 4, FlapWindow: 10 * time.Minute, RecoverStreak: 2}
	ThresholdRule = Rule{OpenStreak: 2, OpenDelay: 5 * time.Minute, RecoverStreak: 2, ResolveDelay: 5 * time.Minute}
	OfflineRule   = Rule{OpenStreak: 1, RecoverStreak: 1}
	CustomRule    = Rule{OpenStreak: 1, RecoverStreak: 1, ResolveDelay: 30 * time.Second}
)

// State is the persisted memory of one fingerprint. The zero value is healthy.
type State struct {
	Open       bool            `json:"open,omitempty"`
	BadSince   time.Time       `json:"badSince,omitzero"`
	GoodSince  time.Time       `json:"goodSince,omitzero"`
	BadStreak  int             `json:"badStreak,omitempty"`
	GoodStreak int             `json:"goodStreak,omitempty"`
	Failures   []time.Time     `json:"failures,omitempty"`
	Severity   domain.Severity `json:"severity,omitempty"`
	Title      string          `json:"title,omitempty"`
	Reason     string          `json:"reason,omitempty"`
}

// Pending reports whether time alone may still cause a transition.
func (s State) Pending() bool {
	if s.Open {
		return !s.GoodSince.IsZero()
	}
	return !s.BadSince.IsZero()
}

// Transition is the incident change a signal causes.
type Transition int

// Transitions.
const (
	None Transition = iota
	Opened
	Escalated
	Resolved
)

var rank = map[domain.Severity]int{domain.SeverityInfo: 1, domain.SeverityWarning: 2, domain.SeverityCritical: 3}

// Apply advances state with sig.
func Apply(r Rule, s State, sig Signal) (State, Transition) {
	s.Failures = slices.DeleteFunc(slices.Clone(s.Failures), func(t time.Time) bool {
		return sig.At.Sub(t) > r.FlapWindow
	})

	switch sig.Obs {
	case Bad:
		return applyBad(r, s, sig)
	case Good:
		s.BadStreak = 0
		if !s.Open {
			s.BadSince = time.Time{}
			return s, None
		}
		s.GoodStreak++
		if s.GoodSince.IsZero() {
			s.GoodSince = sig.At
		}
		return settle(r, s, sig.At)
	case Cancel:
		if s.Open {
			return State{}, Resolved
		}
		return State{}, None
	default:
		return settle(r, s, sig.At)
	}
}

func applyBad(r Rule, s State, sig Signal) (State, Transition) {
	s.GoodStreak, s.GoodSince = 0, time.Time{}
	s.BadStreak++
	if r.FlapCount > 0 {
		s.Failures = append(s.Failures, sig.At)
	}
	escalates := rank[sig.Severity] > rank[s.Severity]
	if !s.Open || escalates {
		s.Severity, s.Title, s.Reason = sig.Severity, sig.Title, sig.Reason
	}
	if s.Open {
		if escalates {
			return s, Escalated
		}
		return s, None
	}
	if s.BadSince.IsZero() {
		s.BadSince = sig.At
	}
	if sig.Immediate || (r.FlapCount > 0 && len(s.Failures) >= r.FlapCount) {
		s.Open = true
		return s, Opened
	}
	return settle(r, s, sig.At)
}

// settle applies the time based conditions.
func settle(r Rule, s State, now time.Time) (State, Transition) {
	switch {
	case !s.Open && !s.BadSince.IsZero() && s.BadStreak >= r.OpenStreak && now.Sub(s.BadSince) >= r.OpenDelay:
		s.Open = true
		return s, Opened
	case s.Open && !s.GoodSince.IsZero() && s.GoodStreak >= r.RecoverStreak && now.Sub(s.GoodSince) >= r.ResolveDelay:
		return State{Failures: s.Failures}, Resolved
	}
	return s, None
}
