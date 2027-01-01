// Package api serves the WebSocket protocol of clients and agents.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"
	"github.com/patrolon/patrolon-protocol/envelope"

	"github.com/patrolon/patrolon-core/src/internal/auth"
	"github.com/patrolon/patrolon-core/src/internal/monitor"
	"github.com/patrolon/patrolon-core/src/internal/notify"
	"github.com/patrolon/patrolon-core/src/internal/store"
	"github.com/patrolon/patrolon-core/src/internal/wshub"
)

const (
	clientReadLimit = 64 << 10
	// Only the administrator sends app icons.
	adminReadLimit = clientReadLimit + 2*clientmsg.MaxAppIconBytes
	requestTimeout = 30 * time.Second
)

// API answers the requests of paired devices and the administrator.
type API struct {
	DB       store.DB
	Registry *auth.Registry
	Monitor  *monitor.Service
	Notify   *notify.Service
	Hub      *wshub.Hub
	Log      *slog.Logger
	Version  string

	framesOnce sync.Once
	frames     *auth.Limiter
}

var adminOnly = []string{
	clientmsg.PairingCreate, clientmsg.PairingCancel, clientmsg.ChannelsList, clientmsg.ChannelsSet,
	clientmsg.ChannelsTest, clientmsg.APIKeysCreate, clientmsg.APIKeysList, clientmsg.APIKeysRevoke,
	clientmsg.PresenceList, clientmsg.DevicesList, clientmsg.AgentsList, clientmsg.AgentsRemove,
	clientmsg.IntegrationsCreate, clientmsg.IntegrationsRemove,
	clientmsg.AppsSave, clientmsg.AppsRemove, clientmsg.AppsSuggestions,
	clientmsg.DomainsSave, clientmsg.DomainsRemove, clientmsg.DomainsSuggestions,
}

var (
	errForbidden   = errors.New("forbidden")
	errUnsupported = errors.New("unsupported")
)

func decode[T any](raw json.RawMessage) (T, error) {
	var v T
	if len(raw) == 0 {
		return v, nil
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return v, store.Invalid("malformed payload")
	}
	return v, nil
}

func list[T any](items []T, next string) clientmsg.List[T] {
	if items == nil {
		items = []T{}
	}
	return clientmsg.List[T]{Items: items, NextCursor: next}
}

// call decodes the payload and runs fn.
func call[T any](raw json.RawMessage, fn func(T) (any, error)) (any, error) {
	req, err := decode[T](raw)
	if err != nil {
		return nil, err
	}
	return fn(req)
}

// handle runs one request and returns the reply payload.
func (a *API) handle(ctx context.Context, who auth.Identity, msgType string, raw json.RawMessage) (any, error) {
	if slices.Contains(adminOnly, msgType) && who.Kind != auth.KindAdmin {
		return nil, errForbidden
	}
	switch msgType {
	case clientmsg.OverviewGet:
		return a.overview(ctx)
	case clientmsg.HostsList:
		return call(raw, func(p clientmsg.PageRequest) (any, error) {
			items, next, err := store.Hosts(ctx, a.DB, p.Cursor, p.Limit)
			return list(items, next), err
		})
	case clientmsg.HostsGet:
		return call(raw, func(p clientmsg.IDRequest) (any, error) {
			host, err := store.Host(ctx, a.DB, p.ID)
			if err != nil {
				return nil, err
			}
			resources, err := store.HostResources(ctx, a.DB, p.ID)
			return clientmsg.HostDetail{Host: host, Resources: resources}, err
		})
	case clientmsg.ResourcesList:
		return call(raw, func(p clientmsg.PageRequest) (any, error) {
			items, next, err := store.Resources(ctx, a.DB, p.HostID, p.Cursor, p.Limit)
			return list(items, next), err
		})
	case clientmsg.ResourcesGet:
		return call(raw, func(p clientmsg.IDRequest) (any, error) {
			r, view, err := store.Resource(ctx, a.DB, p.ID)
			return clientmsg.ResourceDetail{Resource: r, View: view}, err
		})
	case clientmsg.MetricsQuery:
		return call(raw, func(p clientmsg.MetricsQueryRequest) (any, error) { return a.Monitor.Query(ctx, p) })
	case clientmsg.MetricsLatest:
		return call(raw, func(p clientmsg.MetricsLatestRequest) (any, error) {
			items, err := a.Monitor.Latest(ctx, p.EntityIDs)
			return list(items, ""), err
		})
	case clientmsg.AvailabilityGet:
		return call(raw, func(p clientmsg.AvailabilityRequest) (any, error) { return a.Monitor.Availability(ctx, p) })
	case clientmsg.IntegrationsList:
		items, err := a.Monitor.Integrations(ctx)
		return list(items, ""), err
	case clientmsg.IntegrationsCreate:
		return call(raw, func(p clientmsg.Integration) (any, error) {
			created, err := a.Monitor.CreateIntegration(ctx, p)
			if err != nil {
				return nil, err
			}
			return created, store.Audit(ctx, a.DB, who.ID, "integrations.create", created.ID)
		})
	case clientmsg.IntegrationsRemove:
		return call(raw, func(p clientmsg.IDRequest) (any, error) {
			if err := a.Monitor.RemoveIntegration(ctx, p.ID); err != nil {
				return nil, err
			}
			return nil, store.Audit(ctx, a.DB, who.ID, "integrations.remove", p.ID)
		})
	case clientmsg.AppsList:
		return a.Monitor.Apps(ctx)
	case clientmsg.AppsSuggestions:
		items, err := a.Monitor.AppSuggestions(ctx)
		return list(items, ""), err
	case clientmsg.AppsSave:
		return call(raw, func(p clientmsg.App) (any, error) {
			saved, err := a.Monitor.SaveApp(ctx, p)
			if err != nil {
				return nil, err
			}
			return saved, store.Audit(ctx, a.DB, who.ID, "apps.save", saved.ID)
		})
	case clientmsg.AppsRemove:
		return call(raw, func(p clientmsg.IDRequest) (any, error) {
			if err := a.Monitor.RemoveApp(ctx, p.ID); err != nil {
				return nil, err
			}
			return nil, store.Audit(ctx, a.DB, who.ID, "apps.remove", p.ID)
		})
	case clientmsg.DomainsList:
		items, err := a.Monitor.Domains(ctx)
		return list(items, ""), err
	case clientmsg.DomainsHistory:
		return call(raw, func(p clientmsg.IDRequest) (any, error) {
			items, err := a.Monitor.DomainHistory(ctx, p.ID)
			return list(items, ""), err
		})
	case clientmsg.DomainsRefresh:
		return call(raw, func(p clientmsg.IDRequest) (any, error) { return a.Monitor.RefreshDomain(ctx, p.ID) })
	case clientmsg.DomainsSuggestions:
		items, err := a.Monitor.DomainSuggestions(ctx)
		return list(items, ""), err
	case clientmsg.DomainsSave:
		return call(raw, func(p clientmsg.DomainRequest) (any, error) {
			saved, err := a.Monitor.SaveDomain(ctx, p)
			if err != nil {
				return nil, err
			}
			return saved, store.Audit(ctx, a.DB, who.ID, "domains.save", saved.ID)
		})
	case clientmsg.DomainsRemove:
		return call(raw, func(p clientmsg.IDRequest) (any, error) {
			if err := a.Monitor.RemoveDomain(ctx, p.ID); err != nil {
				return nil, err
			}
			return nil, store.Audit(ctx, a.DB, who.ID, "domains.remove", p.ID)
		})
	case clientmsg.EventsList:
		return call(raw, func(p clientmsg.PageRequest) (any, error) {
			items, next, err := store.Events(ctx, a.DB, p.HostID, p.Cursor, p.Limit)
			return list(items, next), err
		})
	case clientmsg.IncidentsList:
		return call(raw, func(p clientmsg.PageRequest) (any, error) {
			items, next, err := store.Incidents(ctx, a.DB, p.State, p.HostID, p.Cursor, p.Limit)
			return list(items, next), err
		})
	case clientmsg.IncidentsAck:
		return call(raw, func(p clientmsg.IDRequest) (any, error) { return a.ack(ctx, who, p.ID) })
	case clientmsg.DevicesList:
		devices, err := a.Registry.Devices(ctx)
		online := a.Hub.IDs()
		for i := range devices {
			devices[i].Online = slices.Contains(online, devices[i].ID)
		}
		return list(devices, ""), err
	case clientmsg.DevicesRevoke:
		return call(raw, func(p clientmsg.IDRequest) (any, error) {
			// A device may only remove itself (deleting the profile).
			if who.Kind != auth.KindAdmin && p.ID != who.ID {
				return nil, errForbidden
			}
			if err := a.Registry.RevokeDevice(ctx, p.ID, who.ID); err != nil {
				return nil, err
			}
			// A device revoking itself still gets the sweep to close it.
			if p.ID != who.ID {
				a.Hub.Kick(p.ID)
			}
			return nil, nil
		})
	case clientmsg.PushStatus:
		available, err := a.Notify.PushAvailable(ctx)
		return clientmsg.PushStatusResponse{Available: available}, err
	case clientmsg.PushRegister:
		return call(raw, func(p clientmsg.PushRegisterRequest) (any, error) { return nil, a.registerPush(ctx, who, p) })
	case clientmsg.PushUnregister:
		if who.Kind != auth.KindDevice {
			return nil, store.Invalid("only a device has a push token")
		}
		_, err := a.DB.Exec(ctx, `UPDATE devices SET push_token = NULL WHERE id = $1`, who.ID)
		return nil, err
	case clientmsg.PreferencesGet:
		return a.preferences(ctx, who)
	case clientmsg.PreferencesSet:
		return call(raw, func(p clientmsg.Preferences) (any, error) { return a.setPreferences(ctx, who, p) })
	case clientmsg.ChecksList:
		checks, err := a.Monitor.Checks(ctx)
		return list(checks, ""), err
	case clientmsg.ChecksCreate:
		return call(raw, func(p clientmsg.Check) (any, error) {
			p.ID = ""
			return a.saveCheck(ctx, who, "checks.create", p)
		})
	case clientmsg.ChecksUpdate:
		return call(raw, func(p clientmsg.Check) (any, error) {
			if p.ID == "" {
				return nil, store.Invalid("id is required")
			}
			return a.saveCheck(ctx, who, "checks.update", p)
		})
	case clientmsg.ChecksDelete:
		return call(raw, func(p clientmsg.IDRequest) (any, error) {
			if err := a.Monitor.DeleteCheck(ctx, p.ID); err != nil {
				return nil, err
			}
			return nil, store.Audit(ctx, a.DB, who.ID, "checks.delete", p.ID)
		})
	case clientmsg.AgentsList:
		agents, err := a.Registry.Agents(ctx)
		online := a.Hub.IDs()
		for i := range agents {
			agents[i].Online = slices.Contains(online, agents[i].ID)
		}
		return list(agents, ""), err
	case clientmsg.AgentsRemove:
		return call(raw, func(p clientmsg.IDRequest) (any, error) {
			if err := a.Registry.RemoveAgent(ctx, p.ID, who.ID); err != nil {
				return nil, err
			}
			a.Hub.Kick(p.ID)
			// Its hosts, resources and incidents are gone.
			a.Hub.Publish(clientmsg.ResyncRequired, nil)
			return nil, nil
		})
	case clientmsg.PairingCreate:
		return call(raw, func(p clientmsg.PairingCreateRequest) (any, error) {
			return a.Registry.CreateCode(ctx, p.Kind, who.ID)
		})
	case clientmsg.PairingCancel:
		return call(raw, func(p clientmsg.IDRequest) (any, error) { return nil, a.Registry.CancelCode(ctx, p.ID, who.ID) })
	case clientmsg.ChannelsList:
		channels, err := a.Notify.List(ctx)
		return list(channels, ""), err
	case clientmsg.ChannelsSet:
		return call(raw, func(p clientmsg.Channel) (any, error) { return nil, a.Notify.Set(ctx, p, who.ID) })
	case clientmsg.ChannelsTest:
		return call(raw, func(p clientmsg.ChannelTestRequest) (any, error) { return nil, a.Notify.Test(ctx, p.Type) })
	case clientmsg.APIKeysCreate:
		return call(raw, func(p clientmsg.APIKey) (any, error) { return a.Registry.CreateAPIKey(ctx, p.Name, who.ID) })
	case clientmsg.APIKeysList:
		keys, err := a.Registry.APIKeys(ctx)
		return list(keys, ""), err
	case clientmsg.APIKeysRevoke:
		return call(raw, func(p clientmsg.IDRequest) (any, error) { return nil, a.Registry.RevokeAPIKey(ctx, p.ID, who.ID) })
	case clientmsg.PresenceList:
		return list(a.Hub.Presence(), ""), nil
	default:
		return nil, errUnsupported
	}
}

func (a *API) saveCheck(ctx context.Context, who auth.Identity, action string, p clientmsg.Check) (any, error) {
	saved, err := a.Monitor.SaveCheck(ctx, p)
	if err != nil {
		return nil, err
	}
	return saved, store.Audit(ctx, a.DB, who.ID, action, saved.ID)
}

func (a *API) overview(ctx context.Context) (clientmsg.Overview, error) {
	var out clientmsg.Overview
	var err error
	if out.Hosts, err = store.StatusCounts(ctx, a.DB, false); err != nil {
		return out, err
	}
	if out.Resources, err = store.StatusCounts(ctx, a.DB, true); err != nil {
		return out, err
	}
	if out.OpenIncidents, err = store.ActiveIncidents(ctx, a.DB); err != nil {
		return out, err
	}
	out.RecentEvents, _, err = store.Events(ctx, a.DB, "", "", 20)
	return out, err
}

func (a *API) ack(ctx context.Context, who auth.Identity, id string) (domain.Incident, error) {
	if err := store.ParseID(id); err != nil {
		return domain.Incident{}, err
	}
	tag, err := a.DB.Exec(ctx, `UPDATE incidents SET state = 'acknowledged', acknowledged_at = now()
		WHERE id = $1 AND state = 'open'`, id)
	if err != nil {
		return domain.Incident{}, err
	}
	inc, err := store.Incident(ctx, a.DB, id)
	if err != nil || tag.RowsAffected() == 0 {
		return inc, err
	}
	a.Hub.Publish(clientmsg.IncidentUpdated, inc)
	return inc, store.Audit(ctx, a.DB, who.ID, "incidents.ack", id)
}

func (a *API) registerPush(ctx context.Context, who auth.Identity, p clientmsg.PushRegisterRequest) error {
	if who.Kind != auth.KindDevice {
		return store.Invalid("only a device can register for push")
	}
	if p.Token == "" || len(p.Token) > 4096 || (p.Platform != "ios" && p.Platform != "android") {
		return store.Invalid("token and platform (ios or android) are required")
	}
	// A token belongs to one record, otherwise a phone is notified twice.
	if _, err := a.DB.Exec(ctx, `UPDATE devices SET push_token = NULL WHERE push_token = $1 AND id <> $2`, p.Token, who.ID); err != nil {
		return err
	}
	_, err := a.DB.Exec(ctx, `UPDATE devices SET push_token = $2, platform = $3 WHERE id = $1`, who.ID, p.Token, p.Platform)
	return err
}

func (a *API) preferences(ctx context.Context, who auth.Identity) (clientmsg.Preferences, error) {
	var p clientmsg.Preferences
	if who.Kind != auth.KindDevice {
		return p, store.Invalid("only a device has preferences")
	}
	err := a.DB.QueryRow(ctx, `SELECT preferences FROM devices WHERE id = $1`, who.ID).Scan(&p)
	if p.MinSeverity == "" {
		p.MinSeverity = domain.SeverityInfo
	}
	return p, err
}

func (a *API) setPreferences(ctx context.Context, who auth.Identity, p clientmsg.Preferences) (clientmsg.Preferences, error) {
	if who.Kind != auth.KindDevice {
		return p, store.Invalid("only a device has preferences")
	}
	switch p.MinSeverity {
	case "":
		p.MinSeverity = domain.SeverityInfo
	case domain.SeverityInfo, domain.SeverityWarning, domain.SeverityCritical:
	default:
		return p, store.Invalid("unknown severity")
	}
	if len(p.HostIDs) > 200 {
		return p, store.Invalid("too many hosts")
	}
	for _, id := range p.HostIDs {
		if err := store.ParseID(id); err != nil {
			return p, err
		}
	}
	_, err := a.DB.Exec(ctx, `UPDATE devices SET preferences = $2 WHERE id = $1`, who.ID, p)
	return p, err
}

// protocolError maps an error to what the client may see.
func (a *API) protocolError(msgType string, err error) *envelope.Error {
	switch {
	case errors.Is(err, store.ErrInvalid):
		return &envelope.Error{Code: envelope.CodeBadRequest, Message: err.Error()}
	case errors.Is(err, store.ErrNotFound):
		return &envelope.Error{Code: envelope.CodeNotFound, Message: "not found"}
	case errors.Is(err, errForbidden):
		return &envelope.Error{Code: envelope.CodeForbidden, Message: "administrator only"}
	case errors.Is(err, errUnsupported):
		return &envelope.Error{Code: envelope.CodeUnsupported, Message: "unknown request type"}
	}
	a.Log.Error("request failed", "type", msgType, "error", err)
	return &envelope.Error{Code: envelope.CodeInternal, Message: "internal error"}
}

func (a *API) respond(ctx context.Context, who auth.Identity, req envelope.Envelope) envelope.Envelope {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	payload, err := a.handle(ctx, who, req.Type, req.Payload)
	if err == nil {
		var res envelope.Envelope
		if res, err = envelope.New(req.Type, req.ID, payload); err == nil {
			return res
		}
	}
	return envelope.Envelope{
		V: envelope.Version, Type: req.Type, ID: req.ID, SentAt: time.Now().UTC(),
		Error: a.protocolError(req.Type, err),
	}
}

func (a *API) seen(ctx context.Context, who auth.Identity) {
	if who.Kind != auth.KindDevice {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := a.DB.Exec(ctx, `UPDATE devices SET last_seen_at = now() WHERE id = $1`, who.ID); err != nil {
		a.Log.Warn("update last seen", "error", err)
	}
}

// ended reports whether the session behind a connection is over. Sessions of
// devices have no such channel.
func ended(who auth.Identity) bool {
	select {
	case <-who.Ended:
		return true
	default:
		return false
	}
}

// ServeStream runs the connection of a device or administrator until it ends.
func (a *API) ServeStream(ctx context.Context, conn *websocket.Conn, who auth.Identity, ip string) {
	if who.Kind == auth.KindAdmin {
		conn.SetReadLimit(adminReadLimit)
	} else {
		conn.SetReadLimit(clientReadLimit)
	}
	client := a.Hub.Join(ctx, conn, wshub.Info{ID: who.ID, Kind: who.Kind, Name: who.Name, Platform: who.Platform, IP: ip})
	a.seen(ctx, who)
	done := make(chan struct{})
	defer func() {
		close(done)
		a.Hub.Leave(client)
		a.seen(ctx, who)
		_ = conn.CloseNow()
	}()
	// The session may have ended between the upgrade and Join.
	if ended(who) {
		client.Close(websocket.StatusPolicyViolation, "access revoked")
		return
	}
	if who.Ended != nil {
		go func() {
			select {
			case <-who.Ended:
				client.Close(websocket.StatusPolicyViolation, "access revoked")
			case <-done:
			}
		}()
	}
	for {
		_, data, err := conn.Read(ctx)
		if err != nil || ended(who) {
			return
		}
		var req envelope.Envelope
		if json.Unmarshal(data, &req) != nil || req.Validate() != nil {
			client.Close(websocket.StatusUnsupportedData, "invalid envelope")
			return
		}
		client.Reply(ctx, a.respond(ctx, who, req))
	}
}

// SweepRevoked closes connections revoked by another process, such as the CLI.
func (a *API) SweepRevoked(ctx context.Context) error {
	ids := a.Hub.IDs()
	if len(ids) == 0 {
		return nil
	}
	gone, err := a.Registry.Gone(ctx, ids)
	for _, id := range gone {
		a.Hub.Kick(id)
	}
	return err
}
