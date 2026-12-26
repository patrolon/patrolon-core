package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/coder/websocket"

	"github.com/patrolon/patrolon-protocol/agentmsg"
	"github.com/patrolon/patrolon-protocol/envelope"

	"github.com/patrolon/patrolon-core/src/internal/auth"
	"github.com/patrolon/patrolon-core/src/internal/store"
	"github.com/patrolon/patrolon-core/src/internal/wshub"
)

const (
	agentReadLimit  = 4 << 20
	helloTimeout    = 10 * time.Second
	agentIdle       = time.Minute
	metricsSeconds  = 10
	heartbeatSecond = 15
)

func readFrame(ctx context.Context, conn *websocket.Conn, timeout time.Duration) (envelope.Envelope, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var e envelope.Envelope
	_, data, err := conn.Read(ctx)
	if err != nil {
		return e, err
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return e, fmt.Errorf("%w: %w", envelope.ErrInvalid, err)
	}
	return e, e.Validate()
}

// An agent may send a backlog at once and then 20 frames a second.
const (
	agentBurst  = 200
	agentRefill = 50 * time.Millisecond
)

// agentFrames is shared by the connections, so reconnecting gains nothing.
func (a *API) agentFrames() *auth.Limiter {
	a.framesOnce.Do(func() { a.frames = auth.NewLimiter(agentBurst, agentRefill) })
	return a.frames
}

// ServeAgent runs the connection of an agent until it ends.
func (a *API) ServeAgent(ctx context.Context, conn *websocket.Conn, who auth.Identity, ip string) {
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(agentReadLimit)

	first, err := readFrame(ctx, conn, helloTimeout)
	var hello agentmsg.Hello
	if err != nil || first.Type != agentmsg.TypeHello || json.Unmarshal(first.Payload, &hello) != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "expected hello")
		return
	}
	hostID, err := a.Monitor.Hello(ctx, who.ID, ip, hello)
	if err != nil {
		a.Log.Error("agent hello", "agentId", who.ID, "error", err)
		_ = conn.Close(websocket.StatusInternalError, "hello failed")
		return
	}

	client := a.Hub.Join(ctx, conn, wshub.Info{
		ID: who.ID, Kind: wshub.KindAgent, Name: hello.Host.Name, Platform: hello.Host.OS,
		Version: hello.AgentVersion, IP: ip,
	})
	defer a.Hub.Leave(client)

	reply := func(msgType, id string, payload any, failure *envelope.Error) {
		e, err := envelope.New(msgType, id, payload)
		if err != nil {
			a.Log.Error("encode agent frame", "error", err)
			return
		}
		e.Error = failure
		client.Reply(ctx, e)
	}
	reply(agentmsg.TypeWelcome, first.ID, agentmsg.Welcome{
		CoreVersion: a.Version,
		Config:      agentmsg.Config{MetricsIntervalSeconds: metricsSeconds, HeartbeatIntervalSeconds: heartbeatSecond},
	}, nil)

	for {
		frame, err := readFrame(ctx, conn, agentIdle)
		if err != nil {
			return
		}
		// Too fast an agent is slowed down, so no data is lost.
		if !a.agentFrames().Wait(ctx, who.ID) {
			return
		}
		ack, err := a.ingest(ctx, who.ID, hostID, frame)
		switch {
		case errors.Is(err, store.ErrInvalid):
			// Retrying cannot help, so the frame is reported and acknowledged.
			reply(agentmsg.TypeError, frame.ID, nil, &envelope.Error{Code: envelope.CodeBadRequest, Message: err.Error()})
		case err != nil:
			// Without an ack the agent sends the frame again after reconnecting.
			a.Log.Error("agent ingest", "agentId", who.ID, "type", frame.Type, "error", err)
			_ = conn.Close(websocket.StatusInternalError, "could not store data")
			return
		}
		if ack {
			reply(agentmsg.TypeAck, frame.ID, agentmsg.Ack{Seq: frame.Seq}, nil)
		}
	}
}

func payload[T any](frame envelope.Envelope) (T, error) {
	var v T
	if err := json.Unmarshal(frame.Payload, &v); err != nil {
		return v, store.Invalid("malformed payload")
	}
	return v, nil
}

// ingest stores one frame and reports whether it needs an acknowledgement.
func (a *API) ingest(ctx context.Context, agentID, hostID string, frame envelope.Envelope) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	switch frame.Type {
	case agentmsg.TypeHeartbeat:
		return false, a.Monitor.Heartbeat(ctx, agentID, hostID)
	case agentmsg.TypeInventorySnapshot:
		p, err := payload[agentmsg.InventorySnapshot](frame)
		if err == nil {
			err = a.Monitor.Inventory(ctx, hostID, p)
		}
		return true, err
	case agentmsg.TypeEventsBatch:
		p, err := payload[agentmsg.EventsBatch](frame)
		if err == nil {
			err = a.Monitor.Events(ctx, hostID, p.Events)
		}
		return true, err
	case agentmsg.TypeMetricsBatch:
		p, err := payload[agentmsg.MetricsBatch](frame)
		if err == nil {
			err = a.Monitor.Metrics(ctx, hostID, p.Samples)
		}
		return true, err
	default:
		return false, store.Invalid("unknown message type")
	}
}
