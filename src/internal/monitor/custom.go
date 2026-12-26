package monitor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"
	"github.com/patrolon/patrolon-protocol/ingest"

	"github.com/patrolon/patrolon-core/src/internal/incident"
	"github.com/patrolon/patrolon-core/src/internal/store"
)

// maxCustomPerKey bounds the live resources one API key owns.
const maxCustomPerKey = 500

var blockTypes = []string{"stat", "gauge", "chart", "list", "status"}

func validView(v *domain.View) error {
	if v == nil {
		return nil
	}
	if len(v.Blocks) > 50 {
		return store.Invalid("a view has at most 50 blocks")
	}
	for _, b := range v.Blocks {
		if !slices.Contains(blockTypes, b.Type) || b.Key == "" || len(b.Key) > 100 || len(b.Title) > 200 || len(b.Unit) > 20 {
			return store.Invalid("view blocks need a known type and a key")
		}
	}
	return nil
}

// CustomResources upserts the resources of a custom source. Invalid input
// rejects the whole request.
func (s *Service) CustomResources(ctx context.Context, keyID string, in []ingest.Resource) error {
	if len(in) == 0 || len(in) > maxResources {
		return store.Invalid("send 1 to %d resources", maxResources)
	}
	for _, r := range in {
		if r.ExternalID == "" || len(r.ExternalID) > 256 || r.Name == "" || len(r.Name) > 200 {
			return store.Invalid("externalId and name are required")
		}
		if r.Status != "" && validStatus(r.Status) != r.Status {
			return store.Invalid("status must be healthy, degraded, down or unknown")
		}
		if err := validView(r.View); err != nil {
			return err
		}
	}
	return s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		// One writer at a time: neither may two keys claim one id, nor one key
		// pass its limit with parallel requests.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('custom', 0))`); err != nil {
			return err
		}
		for _, c := range in {
			var taken bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM resources r JOIN api_keys k ON k.id = r.api_key_id
				WHERE r.host_id IS NULL AND r.kind = 'custom' AND r.external_id = $1 AND r.removed_at IS NULL
				AND k.id <> $2 AND k.revoked_at IS NULL)`, c.ExternalID, keyID).Scan(&taken); err != nil {
				return err
			}
			if taken {
				return store.Invalid("externalId %q belongs to another key", c.ExternalID)
			}
			r := domain.Resource{
				Kind: domain.KindCustom, ExternalID: c.ExternalID, Name: c.Name,
				Status: validStatus(c.Status), Attributes: clipMap(c.Attributes),
			}
			changed, err := upsertResource(ctx, tx, &r)
			if err != nil {
				return err
			}
			// New, removed and abandoned resources belong to the writer.
			if _, err := tx.Exec(ctx, `UPDATE resources SET api_key_id = $2 WHERE id = $1
				AND api_key_id IS DISTINCT FROM $2`, r.ID, keyID); err != nil {
				return err
			}
			if c.View != nil {
				if _, err := tx.Exec(ctx, `UPDATE resources SET view = $2 WHERE id = $1`, r.ID, c.View); err != nil {
					return err
				}
			}
			if changed {
				out.add(clientmsg.ResourceUpserted, r)
			}
			sig := incident.Signal{At: time.Now(), Obs: incident.Good}
			switch r.Status {
			case domain.StatusDown:
				sig.Obs, sig.Severity, sig.Title = incident.Bad, domain.SeverityCritical, r.Name+" is down"
			case domain.StatusDegraded:
				sig.Obs, sig.Severity, sig.Title = incident.Bad, domain.SeverityWarning, r.Name+" is degraded"
			case domain.StatusUnknown:
				continue
			}
			if err := s.observe(ctx, tx, resourceTarget(fpCustom, "", r.ID), "", sig, out); err != nil {
				return err
			}
		}
		var owned int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM resources WHERE api_key_id = $1 AND removed_at IS NULL`, keyID).
			Scan(&owned); err != nil {
			return err
		}
		if owned > maxCustomPerKey {
			return store.Invalid("an API key owns at most %d resources", maxCustomPerKey)
		}
		return nil
	})
}

// DeleteCustomResource removes a resource and ends its incident. A key may
// delete what it owns and what a revoked key left behind.
func (s *Service) DeleteCustomResource(ctx context.Context, keyID, externalID string) error {
	return s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		var id string
		err := tx.QueryRow(ctx, `UPDATE resources r SET removed_at = now()
			WHERE r.host_id IS NULL AND r.kind = 'custom' AND r.external_id = $1 AND r.removed_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM api_keys k WHERE k.id = r.api_key_id AND k.id <> $2 AND k.revoked_at IS NULL)
			RETURNING r.id::text`, externalID, keyID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		out.add(clientmsg.ResourceRemoved, clientmsg.IDRequest{ID: id})
		return s.observe(ctx, tx, resourceTarget(fpCustom, "", id), "",
			incident.Signal{At: time.Now(), Obs: incident.Cancel}, out)
	})
}

// customIDs maps external ids to the custom resources the key may write to:
// its own and those no live key owns.
func (s *Service) customIDs(ctx context.Context, keyID string, external []string) (map[string]string, error) {
	rows, err := s.DB.Query(ctx, `SELECT r.external_id, r.id::text FROM resources r
		WHERE r.host_id IS NULL AND r.kind = 'custom' AND r.removed_at IS NULL AND r.external_id = ANY($1)
		AND NOT EXISTS (SELECT 1 FROM api_keys k WHERE k.id = r.api_key_id AND k.id <> $2 AND k.revoked_at IS NULL)`,
		external, keyID)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	var ext, id string
	_, err = pgx.ForEachRow(rows, []any{&ext, &id}, func() error {
		out[ext] = id
		return nil
	})
	return out, err
}

// CustomEvents stores events of custom sources.
func (s *Service) CustomEvents(ctx context.Context, keyID string, in ingest.Events) error {
	events := in.Events
	if len(events) == 0 || len(events) > maxEvents {
		return store.Invalid("send 1 to %d events", maxEvents)
	}
	external := make([]string, len(events))
	for i := range events {
		if !validEvent(&events[i]) {
			return store.Invalid("every event needs an id and a type")
		}
		external[i] = events[i].ResourceID
	}
	ids, err := s.customIDs(ctx, keyID, external)
	if err != nil {
		return err
	}
	for i := range events {
		if external[i] != "" && ids[external[i]] == "" {
			return store.Invalid("unknown resource %q", external[i])
		}
		events[i].HostID, events[i].ResourceID = "", ids[external[i]]
	}
	for _, e := range events {
		if err := s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
			fresh, err := insertEvent(ctx, tx, e)
			if fresh {
				out.add(clientmsg.EventCreated, e)
			}
			return err
		}); err != nil {
			return fmt.Errorf("store event: %w", err)
		}
	}
	return nil
}

// CustomMetrics stores samples of custom resources.
func (s *Service) CustomMetrics(ctx context.Context, keyID string, in ingest.Metrics) error {
	samples := in.Samples
	if len(samples) == 0 || len(samples) > maxSamples {
		return store.Invalid("send 1 to %d samples", maxSamples)
	}
	external := make([]string, len(samples))
	for i, m := range samples {
		external[i] = m.EntityID
	}
	ids, err := s.customIDs(ctx, keyID, external)
	if err != nil {
		return err
	}
	for i := range samples {
		id := ids[external[i]]
		if id == "" {
			return store.Invalid("unknown resource %q", external[i])
		}
		samples[i].EntityID = id
	}
	return s.writeSamples(ctx, samples)
}
