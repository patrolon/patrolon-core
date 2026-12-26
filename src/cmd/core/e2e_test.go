package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/patrolon/patrolon-protocol/agentmsg"
	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"
	"github.com/patrolon/patrolon-protocol/envelope"
	"github.com/patrolon/patrolon-protocol/ingest"
	"github.com/patrolon/patrolon-protocol/relayapi"
	"github.com/patrolon/patrolon-protocol/restapi"

	"github.com/patrolon/patrolon-core/src/internal/testdb"
)

const adminToken = "test-admin-token-0123456789"

type env struct {
	t    *testing.T
	ctx  context.Context
	base string
}

func (e env) rest(method, path, bearer string, in, out any) int {
	e.t.Helper()
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			e.t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(e.ctx, method, "http://"+e.base+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if out != nil && res.StatusCode == http.StatusOK {
		if err := json.NewDecoder(res.Body).Decode(out); err != nil {
			e.t.Fatal(err)
		}
	}
	return res.StatusCode
}

type socket struct {
	t      *testing.T
	ctx    context.Context
	conn   *websocket.Conn
	frames chan envelope.Envelope
	seen   []envelope.Envelope
	next   int
}

func (e env) dial(path, token, origin string) (*websocket.Conn, int, error) {
	opts := &websocket.DialOptions{Subprotocols: []string{restapi.Subprotocol, restapi.BearerPrefix + token}}
	if origin != "" {
		opts.HTTPHeader = http.Header{"Origin": []string{origin}}
	}
	conn, res, err := websocket.Dial(e.ctx, "ws://"+e.base+path, opts) //nolint:bodyclose // closed by the library
	status := 0
	if res != nil {
		status = res.StatusCode
	}
	return conn, status, err
}

func (e env) socket(path, token string) *socket {
	e.t.Helper()
	conn, _, err := e.dial(path, token, "http://"+e.base)
	if err != nil {
		e.t.Fatal(err)
	}
	if conn.Subprotocol() != restapi.Subprotocol {
		e.t.Fatalf("subprotocol = %q", conn.Subprotocol())
	}
	conn.SetReadLimit(1 << 22)
	s := &socket{t: e.t, ctx: e.ctx, conn: conn, frames: make(chan envelope.Envelope, 1024)}
	go func() {
		defer close(s.frames)
		for {
			_, data, err := conn.Read(e.ctx)
			if err != nil {
				return
			}
			var f envelope.Envelope
			if json.Unmarshal(data, &f) == nil {
				s.frames <- f
			}
		}
	}()
	return s
}

func (s *socket) send(msgType, id string, seq uint64, payload any) {
	s.t.Helper()
	f, err := envelope.New(msgType, id, payload)
	if err != nil {
		s.t.Fatal(err)
	}
	f.Seq = seq
	raw, err := json.Marshal(f)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := s.conn.Write(s.ctx, websocket.MessageText, raw); err != nil {
		s.t.Fatal(err)
	}
}

// wait returns the first frame not yet consumed that matches.
func (s *socket) wait(what string, match func(envelope.Envelope) bool) envelope.Envelope {
	s.t.Helper()
	for i, f := range s.seen {
		if match(f) {
			s.seen = slices.Delete(s.seen, i, i+1)
			return f
		}
	}
	timeout := time.After(15 * time.Second)
	for {
		select {
		case f, ok := <-s.frames:
			if !ok {
				s.t.Fatalf("connection closed while waiting for %s", what)
			}
			if match(f) {
				return f
			}
			s.seen = append(s.seen, f)
		case <-timeout:
			s.t.Fatalf("timeout waiting for %s", what)
		}
	}
}

func (s *socket) event(msgType string) envelope.Envelope {
	s.t.Helper()
	return s.wait(msgType, func(f envelope.Envelope) bool { return f.Type == msgType })
}

func (s *socket) call(msgType string, payload, out any) *envelope.Error {
	s.t.Helper()
	s.next++
	id := "r" + strconv.Itoa(s.next)
	s.send(msgType, id, 0, payload)
	f := s.wait(msgType+" reply", func(f envelope.Envelope) bool { return f.ID == id })
	if f.Error == nil && out != nil {
		if err := json.Unmarshal(f.Payload, out); err != nil {
			s.t.Fatal(err)
		}
	}
	return f.Error
}

func (s *socket) must(msgType string, payload, out any) {
	s.t.Helper()
	if err := s.call(msgType, payload, out); err != nil {
		s.t.Fatalf("%s: %s %s", msgType, err.Code, err.Message)
	}
}

// ship sends an agent batch and waits for its acknowledgement.
func (s *socket) ship(msgType string, seq uint64, payload any) {
	s.t.Helper()
	id := "f" + strconv.FormatUint(seq, 10)
	s.send(msgType, id, seq, payload)
	f := s.wait("ack "+msgType, func(f envelope.Envelope) bool { return f.Type == agentmsg.TypeAck && f.ID == id })
	var ack agentmsg.Ack
	if err := json.Unmarshal(f.Payload, &ack); err != nil || ack.Seq != seq {
		s.t.Fatalf("ack = %+v, %v", ack, err)
	}
}

// closed drains the socket and reports whether the server ended it.
func (s *socket) closed() bool {
	for {
		select {
		case _, ok := <-s.frames:
			if !ok {
				return true
			}
		default:
			return false
		}
	}
}

func decodeAs[T any](t *testing.T, f envelope.Envelope) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(f.Payload, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// identity pairs a new key with code and returns its id and access token.
func (e env) identity(code, platform string) (restapi.PairingResponse, string) {
	e.t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		e.t.Fatal(err)
	}
	var paired restapi.PairingResponse
	req := restapi.PairingRequest{Code: code, PublicKey: base64.StdEncoding.EncodeToString(public), Name: "test " + platform, Platform: platform}
	if got := e.rest(http.MethodPost, "/api/v1/pairing", "", req, &paired); got != http.StatusOK {
		e.t.Fatalf("pairing %s = %d", platform, got)
	}
	var challenge restapi.ChallengeResponse
	e.rest(http.MethodPost, "/api/v1/auth/challenge", "", restapi.ChallengeRequest{ID: paired.ID}, &challenge)
	tokenReq := restapi.TokenRequest{
		ID: paired.ID, Challenge: challenge.Challenge,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(restapi.ChallengePrefix+challenge.Challenge))),
	}
	var token restapi.TokenResponse
	if got := e.rest(http.MethodPost, "/api/v1/auth/token", "", tokenReq, &token); got != http.StatusOK {
		e.t.Fatalf("token = %d", got)
	}
	if got := e.rest(http.MethodPost, "/api/v1/auth/token", "", tokenReq, nil); got != http.StatusUnauthorized {
		e.t.Fatalf("replayed challenge = %d", got)
	}
	return paired, token.AccessToken
}

// recorder is a fake webhook and relay.
type recorder struct {
	mu       sync.Mutex
	webhooks []relayapi.Notification
	sends    []relayapi.SendRequest
	public   ed25519.PublicKey
	badSig   int
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	switch req.URL.Path {
	case "/hook":
		var n relayapi.Notification
		if json.Unmarshal(body, &n) == nil {
			r.webhooks = append(r.webhooks, n)
		}
	case "/v1/instances":
		var reg relayapi.RegisterRequest
		_ = json.Unmarshal(body, &reg)
		r.public, _ = base64.StdEncoding.DecodeString(reg.PublicKey)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(relayapi.RegisterResponse{InstanceID: "inst-1"})
	case "/v1/notifications":
		sig, _ := base64.StdEncoding.DecodeString(req.Header.Get(relayapi.HeaderSignature))
		nonce := req.Header.Get(relayapi.HeaderNonce)
		signed := relayapi.SigningString(req.Header.Get(relayapi.HeaderTimestamp), nonce, body)
		if !ed25519.Verify(r.public, []byte(signed), sig) || len(nonce) < 16 || len(nonce) > 128 {
			r.badSig++
		}
		var send relayapi.SendRequest
		_ = json.Unmarshal(body, &send)
		r.sends = append(r.sends, send)
		_ = json.NewEncoder(w).Encode(relayapi.SendResponse{Result: relayapi.ResultSent})
	case "/down":
		w.WriteHeader(http.StatusInternalServerError)
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 300 {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("never happened: %s", what)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// TestEndToEnd drives a real Core over HTTP and WebSocket against PostgreSQL.
func TestEndToEnd(t *testing.T) {
	db := testdb.New(t)
	fake := &recorder{}
	outside := httptest.NewServer(fake)
	defer outside.Close()

	addr := freeAddr(t)
	t.Setenv("PATROLON_DATABASE_URL", db)
	t.Setenv("PATROLON_HTTP_ADDR", addr)
	t.Setenv("PATROLON_ADMIN_TOKEN", adminToken)
	t.Setenv("PATROLON_KEY_FILE", filepath.Join(t.TempDir(), "master.key"))
	t.Setenv("PATROLON_PUBLIC_URLS", "http://"+addr)
	t.Setenv("PATROLON_LOG_LEVEL", "error")
	t.Setenv("PATROLON_TRUSTED_PROXIES", "127.0.0.1")

	serveCtx, stop := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- serve(serveCtx, nil) }()
	defer func() {
		stop()
		select {
		case err := <-served:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Error("serve did not stop")
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	e := env{t: t, ctx: ctx, base: addr}
	eventually(t, "listening", func() bool {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	})
	if got := e.rest(http.MethodGet, "/readyz", "", nil, nil); got != http.StatusOK {
		t.Fatalf("readyz = %d", got)
	}

	// Admin.
	if got := e.rest(http.MethodPost, "/api/v1/auth/admin", "", restapi.AdminTokenRequest{AdminToken: "nope"}, nil); got != http.StatusUnauthorized {
		t.Fatalf("wrong admin token = %d", got)
	}
	var login restapi.TokenResponse
	e.rest(http.MethodPost, "/api/v1/auth/admin", "", restapi.AdminTokenRequest{AdminToken: adminToken}, &login)
	admin := e.socket("/api/v1/stream", login.AccessToken)

	if _, status, err := e.dial("/api/v1/stream", login.AccessToken, "http://evil.example"); err == nil || status != http.StatusForbidden {
		t.Errorf("foreign origin: %d %v", status, err)
	}
	if _, status, err := e.dial("/api/v1/stream", "bogus", ""); err == nil || status != http.StatusUnauthorized {
		t.Errorf("bogus token: %d %v", status, err)
	}

	admin.must(clientmsg.ChannelsSet, clientmsg.Channel{Type: "webhook", Enabled: true, Settings: map[string]string{"url": outside.URL + "/hook", "secret": "s3cret"}}, nil)
	admin.must(clientmsg.ChannelsSet, clientmsg.Channel{Type: "native", Enabled: true, Settings: map[string]string{"relayUrl": outside.URL, "invite": "INVITE"}}, nil)
	// Omitted keys and "set" keep the stored values.
	admin.must(clientmsg.ChannelsSet, clientmsg.Channel{Type: "webhook", Enabled: true, Settings: map[string]string{"secret": "set"}}, nil)
	var channels clientmsg.List[clientmsg.Channel]
	admin.must(clientmsg.ChannelsList, nil, &channels)
	for _, c := range channels.Items {
		if c.Type == "webhook" && (c.Settings["secret"] != "set" || c.Settings["url"] == "") {
			t.Errorf("webhook settings = %v", c.Settings)
		}
		if c.Type == "native" && (c.Settings["instanceId"] != "inst-1" || c.Settings["privateKey"] != "" || c.Settings["invite"] != "") {
			t.Errorf("native settings = %v", c.Settings)
		}
	}
	admin.must(clientmsg.ChannelsTest, clientmsg.ChannelTestRequest{Type: "webhook"}, nil)

	// Device.
	var code clientmsg.PairingCreated
	admin.must(clientmsg.PairingCreate, clientmsg.PairingCreateRequest{Kind: "device"}, &code)
	var qr clientmsg.PairingQR
	if err := json.Unmarshal([]byte(code.QR), &qr); err != nil || qr.Code != code.Code || len(qr.Addresses) != 1 {
		t.Fatalf("qr = %q, %v", code.QR, err)
	}
	phone, phoneToken := e.identity(code.Code, "ios")
	// The phone pins the key from the QR and lets Core prove it on reconnect.
	pinned, err := base64.StdEncoding.DecodeString(qr.CorePublicKey)
	if err != nil || len(pinned) != ed25519.PublicKeySize || phone.CorePublicKey != qr.CorePublicKey {
		t.Fatalf("core key: qr %q, pairing %q", qr.CorePublicKey, phone.CorePublicKey)
	}
	var proof restapi.ChallengeResponse
	e.rest(http.MethodPost, "/api/v1/auth/challenge", "", restapi.ChallengeRequest{ID: phone.ID, ClientNonce: "nonce-0123456789"}, &proof)
	signature, err := base64.StdEncoding.DecodeString(proof.CoreSignature)
	if err != nil || !ed25519.Verify(pinned, []byte(restapi.CorePrefix+"nonce-0123456789"), signature) {
		t.Fatalf("core signature = %q", proof.CoreSignature)
	}
	long := restapi.ChallengeRequest{ID: phone.ID, ClientNonce: string(make([]byte, 129))}
	if got := e.rest(http.MethodPost, "/api/v1/auth/challenge", "", long, nil); got != http.StatusBadRequest {
		t.Errorf("long nonce = %d", got)
	}
	reuse := restapi.PairingRequest{Code: code.Code, PublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Name: "x", Platform: "ios"}
	if got := e.rest(http.MethodPost, "/api/v1/pairing", "", reuse, nil); got != http.StatusUnauthorized {
		t.Fatalf("reused code = %d", got)
	}
	device := e.socket("/api/v1/stream", phoneToken)
	online := admin.wait("device presence", func(f envelope.Envelope) bool {
		return f.Type == clientmsg.PresenceChanged && decodeAs[clientmsg.Presence](t, f).ID == phone.ID
	})
	if !decodeAs[clientmsg.Presence](t, online).Online || online.Seq == 0 {
		t.Errorf("presence = %s", online.Payload)
	}
	if err := device.call(clientmsg.ChannelsList, nil, nil); err == nil || err.Code != envelope.CodeForbidden {
		t.Errorf("device reached an admin request: %v", err)
	}
	if err := device.call("nope", nil, nil); err == nil || err.Code != envelope.CodeUnsupported {
		t.Errorf("unknown type: %v", err)
	}
	device.must(clientmsg.PushRegister, clientmsg.PushRegisterRequest{Token: "apns-token", Platform: "ios"}, nil)
	device.must(clientmsg.PreferencesSet, clientmsg.Preferences{MinSeverity: domain.SeverityWarning}, nil)

	// Agent.
	admin.must(clientmsg.PairingCreate, clientmsg.PairingCreateRequest{Kind: "agent"}, &code)
	paired, agentToken := e.identity(code.Code, "agent")
	if _, status, err := e.dial("/api/v1/stream", agentToken, ""); err == nil || status != http.StatusForbidden {
		t.Errorf("agent on the client stream: %d %v", status, err)
	}
	agent := e.socket("/api/v1/agent/connect", agentToken)
	agent.send(agentmsg.TypeHello, "h1", 1, agentmsg.Hello{AgentVersion: "0.0.1", Host: domain.Host{Name: "nas", OS: "linux", Arch: "amd64"}})
	agent.event(agentmsg.TypeWelcome)
	agent.ship(agentmsg.TypeInventorySnapshot, 2, agentmsg.InventorySnapshot{Resources: []domain.Resource{
		{Kind: domain.KindContainer, ExternalID: "c1", Name: "web", Status: domain.StatusHealthy},
	}})
	web := decodeAs[domain.Resource](t, device.event(clientmsg.ResourceUpserted))
	if web.ID == "" || web.Name != "web" {
		t.Fatalf("resource = %+v", web)
	}

	oom := agentmsg.EventsBatch{Events: []domain.Event{{
		ID: "ev-1", ResourceID: "c1", Type: domain.EventContainerOOM, Severity: domain.SeverityCritical, OccurredAt: time.Now(),
	}}}
	agent.ship(agentmsg.TypeEventsBatch, 3, oom)
	agent.ship(agentmsg.TypeEventsBatch, 4, oom) // redelivery
	opened := decodeAs[domain.Incident](t, device.event(clientmsg.IncidentOpened))
	if opened.ResourceID != web.ID || opened.Severity != domain.SeverityCritical {
		t.Fatalf("incident = %+v", opened)
	}

	agent.ship(agentmsg.TypeMetricsBatch, 5, agentmsg.MetricsBatch{Samples: []domain.MetricSample{
		{EntityID: "", At: time.Now(), Values: map[string]float64{domain.MetricCPUPercent: 12}},
		{EntityID: "c1", At: time.Now(), Values: map[string]float64{domain.MetricCPUPercent: 3}},
	}})
	var metrics clientmsg.MetricsQueryResponse
	device.must(clientmsg.MetricsQuery, clientmsg.MetricsQueryRequest{EntityID: web.ID, From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Minute)}, &metrics)
	if len(metrics.Points) != 1 || metrics.Points[0].Values[domain.MetricCPUPercent] != 3 {
		t.Errorf("metrics = %+v", metrics.Points)
	}

	// Both channels deliver; the push is signed and only the phone key opens it.
	eventually(t, "notifications", func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return len(fake.sends) == 1 && len(fake.webhooks) == 2 // test message and incident
	})
	fake.mu.Lock()
	push, badSig := fake.sends[0], fake.badSig
	fake.mu.Unlock()
	key, _ := base64.StdEncoding.DecodeString(qr.PushKey)
	sealed, _ := base64.StdEncoding.DecodeString(push.Ciphertext)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, sealed[:12], sealed[12:], []byte(relayapi.AAD))
	var note relayapi.Notification
	if err != nil || json.Unmarshal(plain, &note) != nil || note.IncidentID != opened.ID || note.NotificationID != push.CollapseID {
		t.Fatalf("push = %s, %v", plain, err)
	}
	if badSig != 0 || push.Token != "apns-token" {
		t.Errorf("bad signatures %d, token %q", badSig, push.Token)
	}

	var acked domain.Incident
	device.must(clientmsg.IncidentsAck, clientmsg.IDRequest{ID: opened.ID}, &acked)
	if acked.State != domain.IncidentAcknowledged {
		t.Errorf("state = %s", acked.State)
	}
	agent.ship(agentmsg.TypeEventsBatch, 6, agentmsg.EventsBatch{Events: []domain.Event{{
		ID: "ev-2", ResourceID: "c1", Type: domain.EventContainerStop, Severity: domain.SeverityInfo, OccurredAt: time.Now(),
	}}})
	if got := decodeAs[domain.Incident](t, device.event(clientmsg.IncidentResolved)); got.ID != opened.ID {
		t.Errorf("resolved %s", got.ID)
	}

	var overview clientmsg.Overview
	device.must(clientmsg.OverviewGet, nil, &overview)
	if overview.Hosts[domain.StatusHealthy] != 1 || len(overview.RecentEvents) != 2 || len(overview.OpenIncidents) != 0 {
		t.Errorf("overview = %+v", overview)
	}
	var hosts clientmsg.List[domain.Host]
	device.must(clientmsg.HostsList, nil, &hosts)
	var detail clientmsg.HostDetail
	device.must(clientmsg.HostsGet, clientmsg.IDRequest{ID: hosts.Items[0].ID}, &detail)
	if len(detail.Resources) != 1 {
		t.Errorf("host detail = %+v", detail)
	}
	var page, second clientmsg.List[domain.Event]
	device.must(clientmsg.EventsList, clientmsg.PageRequest{Limit: 1}, &page)
	device.must(clientmsg.EventsList, clientmsg.PageRequest{Limit: 1, Cursor: page.NextCursor}, &second)
	if len(second.Items) != 1 || second.Items[0].ID == page.Items[0].ID || second.NextCursor != "" {
		t.Errorf("paging: %+v then %+v", page, second)
	}
	var incidents clientmsg.List[domain.Incident]
	device.must(clientmsg.IncidentsList, clientmsg.PageRequest{State: domain.IncidentResolved}, &incidents)
	if len(incidents.Items) != 1 {
		t.Errorf("incidents = %+v", incidents)
	}

	// Checks.
	var check clientmsg.Check
	device.must(clientmsg.ChecksCreate, clientmsg.Check{Name: "api", Type: "http", Target: outside.URL + "/down", IntervalSeconds: 10, Enabled: true}, &check)
	device.wait("failed check", func(f envelope.Envelope) bool {
		if f.Type != clientmsg.ResourceUpserted {
			return false
		}
		r := decodeAs[domain.Resource](t, f)
		return r.Kind == domain.KindCheck && r.Status == domain.StatusDown
	})
	var checks clientmsg.List[clientmsg.Check]
	device.must(clientmsg.ChecksList, nil, &checks)
	if len(checks.Items) != 1 || checks.Items[0].Target != check.Target {
		t.Errorf("checks = %+v", checks)
	}
	device.must(clientmsg.ChecksDelete, clientmsg.IDRequest{ID: check.ID}, nil)

	// Custom ingest.
	var apiKey clientmsg.APIKey
	admin.must(clientmsg.APIKeysCreate, clientmsg.APIKey{Name: "script"}, &apiKey)
	custom := ingest.Resources{Resources: []ingest.Resource{{
		ExternalID: "ip", Name: "Public IP", Status: domain.StatusDown,
		View: &domain.View{Blocks: []domain.Block{{Type: "stat", Title: "IP", Key: "ip"}}},
	}}}
	if got := e.rest(http.MethodPut, "/api/v1/ingest/resources", "ptk_wrong", custom, nil); got != http.StatusUnauthorized {
		t.Fatalf("wrong api key = %d", got)
	}
	if got := e.rest(http.MethodPut, "/api/v1/ingest/resources", apiKey.Key, custom, nil); got != http.StatusNoContent {
		t.Fatalf("ingest resources = %d", got)
	}
	down := decodeAs[domain.Incident](t, device.event(clientmsg.IncidentOpened))
	var resource clientmsg.ResourceDetail
	device.must(clientmsg.ResourcesGet, clientmsg.IDRequest{ID: down.ResourceID}, &resource)
	if resource.View == nil || len(resource.View.Blocks) != 1 {
		t.Errorf("view = %+v", resource.View)
	}
	events := ingest.Events{Events: []domain.Event{{ID: "custom-1", ResourceID: "ip", Type: "ip.changed", Severity: domain.SeverityInfo}}}
	if got := e.rest(http.MethodPost, "/api/v1/ingest/events", apiKey.Key, events, nil); got != http.StatusNoContent {
		t.Errorf("ingest events = %d", got)
	}
	samples := ingest.Metrics{Samples: []domain.MetricSample{{EntityID: "ip", Values: map[string]float64{"changes": 1}}}}
	if got := e.rest(http.MethodPost, "/api/v1/ingest/metrics", apiKey.Key, samples, nil); got != http.StatusNoContent {
		t.Errorf("ingest metrics = %d", got)
	}

	// Presence, then revocation from another process.
	var presence clientmsg.List[clientmsg.Presence]
	admin.must(clientmsg.PresenceList, nil, &presence)
	if len(presence.Items) != 3 {
		t.Errorf("presence = %+v", presence.Items)
	}
	var devicesList clientmsg.List[clientmsg.Device]
	admin.must(clientmsg.DevicesList, nil, &devicesList)
	if len(devicesList.Items) != 1 || !devicesList.Items[0].Online {
		t.Errorf("devices = %+v", devicesList.Items)
	}
	if err := run(ctx, []string{"devices", "revoke", phone.ID}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "revoked device disconnected", device.closed)
	if _, status, err := e.dial("/api/v1/stream", phoneToken, ""); err == nil || status != http.StatusUnauthorized {
		t.Errorf("revoked token: %d %v", status, err)
	}
	admin.must(clientmsg.AgentsRemove, clientmsg.IDRequest{ID: paired.ID}, nil)
	eventually(t, "removed agent disconnected", agent.closed)
	var agents clientmsg.List[clientmsg.Agent]
	admin.must(clientmsg.AgentsList, nil, &agents)
	if len(agents.Items) != 0 {
		t.Errorf("agents = %+v", agents.Items)
	}

	// Deleting a custom resource ends its incident.
	if got := e.rest(http.MethodDelete, "/api/v1/ingest/resources/ip", apiKey.Key, nil, nil); got != http.StatusNoContent {
		t.Errorf("delete resource = %d", got)
	}
	if got := e.rest(http.MethodDelete, "/api/v1/ingest/resources/a%2Fb", apiKey.Key, nil, nil); got != http.StatusNotFound {
		t.Errorf("delete unknown resource = %d", got)
	}

	// Wrong codes exhaust only the address that guesses.
	admin.must(clientmsg.PairingCreate, clientmsg.PairingCreateRequest{Kind: "device"}, &code)
	guess := func(address, candidate string) int {
		body, err := json.Marshal(restapi.PairingRequest{
			Code: candidate, PublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), Name: "x", Platform: "ios",
		})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+"/api/v1/pairing", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", address)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		return res.StatusCode
	}
	for i := range 5 {
		if got := guess("198.51.100.7", "WRONGCOD"); got != http.StatusUnauthorized {
			t.Fatalf("wrong guess %d = %d", i, got)
		}
	}
	if got := guess("198.51.100.7", code.Code); got != http.StatusTooManyRequests {
		t.Errorf("guesser not limited: %d", got)
	}
	if got := guess("203.0.113.5", code.Code); got != http.StatusOK {
		t.Errorf("the code of another client was spoiled: %d", got)
	}

	// The login limit answers 429.
	limited := false
	for range 6 {
		limited = e.rest(http.MethodPost, "/api/v1/auth/admin", "", restapi.AdminTokenRequest{AdminToken: "x"}, nil) == http.StatusTooManyRequests || limited
	}
	if !limited {
		t.Error("admin login is not rate limited")
	}
}
