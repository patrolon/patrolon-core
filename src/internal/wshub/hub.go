// Package wshub keeps the live WebSocket connections, broadcasts changes and
// tracks presence. Presence lives in memory only.
package wshub

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/envelope"
)

// Connection kinds.
const (
	KindDevice = "device"
	KindAgent  = "agent"
	KindAdmin  = "admin"
)

const (
	queueSize    = 256
	writeTimeout = 10 * time.Second
	pingInterval = 20 * time.Second
)

// Info describes who is on a connection.
type Info struct {
	ID       string // device or agent id; "admin" for the administrator
	Kind     string
	Name     string
	Platform string
	Version  string
	IP       string
}

type broadcast struct {
	msgType string
	payload json.RawMessage
}

// Client is one connection. All writes go through its writer goroutine.
type Client struct {
	conn        *websocket.Conn
	serial      uint64
	info        Info
	connectedAt time.Time

	replies    chan envelope.Envelope
	broadcasts chan broadcast
	dropped    atomic.Bool
	done       chan struct{} // closed by Leave
	gone       chan struct{} // closed when the writer stops
}

// Hub is the set of connected clients.
type Hub struct {
	log *slog.Logger

	mu      sync.Mutex
	clients map[*Client]struct{}
	serial  uint64
	closed  bool
}

// New returns an empty hub.
func New(log *slog.Logger) *Hub {
	return &Hub{log: log, clients: map[*Client]struct{}{}}
}

func (c *Client) presence(online bool) clientmsg.Presence {
	id := c.info.ID
	if c.info.Kind == KindAdmin {
		id += "-" + strconv.FormatUint(c.serial, 10)
	}
	return clientmsg.Presence{
		ID: id, Kind: c.info.Kind, Name: c.info.Name, Platform: c.info.Platform,
		Version: c.info.Version, IP: c.info.IP, ConnectedAt: c.connectedAt, Online: online,
	}
}

// Join registers a connection and starts its writer and pinger. A second
// connection of an agent replaces the first. Call Leave when reading ends.
func (h *Hub) Join(ctx context.Context, conn *websocket.Conn, info Info) *Client {
	c := &Client{
		conn: conn, info: info, connectedAt: time.Now().UTC(),
		replies:    make(chan envelope.Envelope, 16),
		broadcasts: make(chan broadcast, queueSize),
		done:       make(chan struct{}),
		gone:       make(chan struct{}),
	}
	h.mu.Lock()
	h.serial++
	c.serial = h.serial
	var replaced []*Client
	if info.Kind == KindAgent {
		for other := range h.clients {
			if other.info.Kind == KindAgent && other.info.ID == info.ID {
				replaced = append(replaced, other)
			}
		}
	}
	h.clients[c] = struct{}{}
	closed := h.closed
	h.mu.Unlock()

	go c.write(ctx)
	go c.ping(ctx)
	for _, other := range replaced {
		go other.Close(websocket.StatusPolicyViolation, "replaced by a new connection")
	}
	if closed {
		go c.Close(websocket.StatusGoingAway, "server shutting down")
	}
	h.Publish(clientmsg.PresenceChanged, c.presence(true))
	return c
}

// Leave removes a connection.
func (h *Hub) Leave(c *Client) {
	h.mu.Lock()
	delete(h.clients, c)
	stillOnline := false
	for other := range h.clients {
		if c.info.Kind != KindAdmin && other.info.ID == c.info.ID {
			stillOnline = true
		}
	}
	h.mu.Unlock()
	close(c.done)
	if !stillOnline {
		h.Publish(clientmsg.PresenceChanged, c.presence(false))
	}
}

// Publish queues a change for devices and administrators. Presence goes to
// administrators only. A client that cannot keep up is told to resync.
func (h *Hub) Publish(msgType string, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		h.log.Error("marshal broadcast", "type", msgType, "error", err)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		if c.info.Kind == KindAgent || (msgType == clientmsg.PresenceChanged && c.info.Kind != KindAdmin) {
			continue
		}
		select {
		case c.broadcasts <- broadcast{msgType, raw}:
		default:
			c.dropped.Store(true)
		}
	}
}

// Presence lists the current connections.
func (h *Hub) Presence() []clientmsg.Presence {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]clientmsg.Presence, 0, len(h.clients))
	for c := range h.clients {
		out = append(out, c.presence(true))
	}
	slices.SortFunc(out, func(a, b clientmsg.Presence) int { return a.ConnectedAt.Compare(b.ConnectedAt) })
	return out
}

// IDs returns the device and agent ids that are connected.
func (h *Hub) IDs() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for c := range h.clients {
		if c.info.Kind != KindAdmin {
			out = append(out, c.info.ID)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (h *Hub) matching(match func(*Client) bool) []*Client {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []*Client
	for c := range h.clients {
		if match(c) {
			out = append(out, c)
		}
	}
	return out
}

// Kick closes every connection of a revoked device or removed agent.
func (h *Hub) Kick(id string) {
	for _, c := range h.matching(func(c *Client) bool { return c.info.ID == id }) {
		go c.Close(websocket.StatusPolicyViolation, "access revoked")
	}
}

// Shutdown closes every connection and refuses new ones.
func (h *Hub) Shutdown() {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	var wg sync.WaitGroup
	for _, c := range h.matching(func(*Client) bool { return true }) {
		wg.Go(func() { c.Close(websocket.StatusGoingAway, "server shutting down") })
	}
	wg.Wait()
}

// Close ends the connection with a reason.
func (c *Client) Close(code websocket.StatusCode, reason string) {
	// The peer may already be gone; there is nothing left to do then.
	_ = c.conn.Close(code, reason)
}

// Reply queues a response. It blocks while the client is slow.
func (c *Client) Reply(ctx context.Context, e envelope.Envelope) {
	select {
	case c.replies <- e:
	case <-c.gone:
	case <-ctx.Done():
	}
}

// write sends queued frames. Broadcast sequence numbers are consecutive per
// connection.
func (c *Client) write(ctx context.Context) {
	defer close(c.gone)
	var seq uint64
	send := func(e envelope.Envelope) bool {
		raw, err := json.Marshal(e)
		if err != nil {
			return false
		}
		writeCtx, cancel := context.WithTimeout(ctx, writeTimeout)
		defer cancel()
		return c.conn.Write(writeCtx, websocket.MessageText, raw) == nil
	}
	push := func(msgType string, payload json.RawMessage) bool {
		seq++
		return send(envelope.Envelope{
			V: envelope.Version, Type: msgType, ID: "b" + strconv.FormatUint(seq, 10),
			Seq: seq, SentAt: time.Now().UTC(), Payload: payload,
		})
	}
	for {
		ok := true
		select {
		case <-c.done:
			return
		case <-ctx.Done():
			return
		case e := <-c.replies:
			ok = send(e)
		case b := <-c.broadcasts:
			if c.dropped.Swap(false) {
				ok = push(clientmsg.ResyncRequired, nil)
			}
			ok = ok && push(b.msgType, b.payload)
		}
		if !ok {
			c.Close(websocket.StatusInternalError, "write failed")
			return
		}
	}
}

// ping drops dead connections. Reading must be active for pongs to arrive.
func (c *Client) ping(ctx context.Context) {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			pingCtx, cancel := context.WithTimeout(ctx, writeTimeout)
			err := c.conn.Ping(pingCtx)
			cancel()
			if err != nil {
				c.Close(websocket.StatusPolicyViolation, "ping timeout")
				return
			}
		}
	}
}
