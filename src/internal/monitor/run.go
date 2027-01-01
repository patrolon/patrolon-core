package monitor

import (
	"context"
	"sync"
	"time"
)

func every(ctx context.Context, d time.Duration, fn func()) {
	ticker := time.NewTicker(d)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fn()
		}
	}
}

// Run drives the periodic jobs until ctx is cancelled.
func (s *Service) Run(ctx context.Context) {
	report := func(job string, err error) {
		if err != nil && ctx.Err() == nil {
			s.Log.Error("job failed", "job", job, "error", err)
		}
	}
	// Agents get a full timeout to reconnect after a Core restart.
	started := time.Now()

	var wg sync.WaitGroup
	wg.Go(func() { s.runChecks(ctx) })
	wg.Go(func() { s.runIntegrations(ctx) })
	wg.Go(func() { s.runDomains(ctx) })
	wg.Go(func() {
		every(ctx, 2*time.Second, func() {
			report("rules", s.Tick(ctx, time.Now()))
			if time.Since(started) > s.OfflineAfter {
				report("offline", s.SweepOffline(ctx, time.Now()))
			}
		})
	})
	wg.Go(func() {
		// Data buffered before a restart is rolled up once.
		s.mu.Lock()
		s.dirty = time.Now().Add(-rawRetention)
		s.mu.Unlock()
		every(ctx, time.Minute, func() { report("rollup", s.Rollup(ctx, time.Now())) })
	})
	wg.Go(func() {
		report("cleanup", s.Cleanup(ctx, time.Now()))
		every(ctx, time.Hour, func() { report("cleanup", s.Cleanup(ctx, time.Now())) })
	})
	wg.Wait()
}
