package cloud

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/grexie/vault/internal/vaultwire"
)

var sshClientWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  64 * 1024,
	WriteBufferSize: 64 * 1024,
	CheckOrigin:     func(*http.Request) bool { return true }, // Authenticated via Bearer OAuth 2.1 MCP token, never cookies.
}

type proxiedSSHStream struct {
	id       string
	ac       *agentConn
	incoming chan vaultwire.TunnelFrame
	once     sync.Once
}

func (p *proxiedSSHStream) sendData(data []byte) error {
	return p.ac.send(vaultwire.TunnelFrame{ID: p.id, Type: "ssh_data", Payload: data})
}

func (p *proxiedSSHStream) sendResize(cols, rows int) error {
	return p.ac.send(vaultwire.TunnelFrame{ID: p.id, Type: "ssh_resize", Cols: cols, Rows: rows})
}

func (p *proxiedSSHStream) sendEOF() error {
	return p.ac.send(vaultwire.TunnelFrame{ID: p.id, Type: "ssh_eof"})
}

func (p *proxiedSSHStream) close(notifyAgent bool) {
	p.once.Do(func() {
		p.ac.mu.Lock()
		delete(p.ac.streams, p.id)
		p.ac.mu.Unlock()
		if notifyAgent {
			_ = p.ac.send(vaultwire.TunnelFrame{ID: p.id, Type: "ssh_close"})
		}
	})
}

func (r *tunnelRegistry) OpenSSHStream(ctx context.Context, ownerID, agentID, tokenID string, grant *vaultwire.Signed, req vaultwire.SSHStreamOpen) (*proxiedSSHStream, vaultwire.TunnelFrame, error) {
	r.mu.RLock()
	ac := r.conns[tunnelKey(ownerID, agentID)]
	r.mu.RUnlock()
	if ac == nil {
		return nil, vaultwire.TunnelFrame{}, errors.New("decrypting node offline")
	}

	streamID := "ssh_" + token()[:20]
	ch := make(chan vaultwire.TunnelFrame, 128)
	ac.mu.Lock()
	if ac.closed {
		ac.mu.Unlock()
		return nil, vaultwire.TunnelFrame{}, errors.New("decrypting node offline")
	}
	ac.streams[streamID] = ch
	ac.mu.Unlock()

	ps := &proxiedSSHStream{id: streamID, ac: ac, incoming: ch}
	payload, _ := json.Marshal(req)
	if err := ac.send(vaultwire.TunnelFrame{
		ID:      streamID,
		Type:    "ssh_open",
		TokenID: tokenID,
		Grant:   grant,
		Payload: payload,
	}); err != nil {
		ps.close(false)
		return nil, vaultwire.TunnelFrame{}, errors.New("decrypting node connection lost")
	}

	select {
	case frame, ok := <-ch:
		if !ok {
			ps.close(false)
			return nil, vaultwire.TunnelFrame{}, errors.New("decrypting node disconnected")
		}
		if frame.Type == "ssh_opened" {
			return ps, frame, nil
		}
		ps.close(false)
		msg := frame.Error
		if msg == "" {
			msg = "SSH proxy stream rejected by decrypting node"
		}
		return nil, frame, errors.New(msg)
	case <-ctx.Done():
		ps.close(true)
		return nil, vaultwire.TunnelFrame{}, ctx.Err()
	}
}

// handleMCPSSHWS exposes a public HTTPS-upgraded WebSocket endpoint at
// /mcp/ssh/ws authenticated by the MCP OAuth 2.1 Bearer token. Central relays
// stdin/stdout/stderr/resize frames over the authenticated agent tunnel to the
// paired decrypting node, which opens the real SSH connection using the
// approved in-memory lease key and tears it down immediately on revocation.
func (s *Server) handleMCPSSHWS(w http.ResponseWriter, r *http.Request) {
	origin := strings.TrimRight(s.cfg.Origin, "/")
	challenge := `Bearer resource_metadata="` + origin + `/.well-known/oauth-protected-resource"`

	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(auth, "Bearer ") {
		w.Header().Set("WWW-Authenticate", challenge)
		fail(w, 401, "Bearer token required")
		return
	}
	rawTok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	if rawTok == "" {
		w.Header().Set("WWW-Authenticate", challenge)
		fail(w, 401, "Bearer token required")
		return
	}

	var rec mcpTokenRecord
	if _, err := s.store.Get(r.Context(), "mcp-tokens", hash(rawTok), &rec); err != nil || rec.Revoked || !time.Now().Before(rec.ExpiresAt) {
		w.Header().Set("WWW-Authenticate", challenge)
		fail(w, 401, "Invalid or expired MCP token")
		return
	}
	if !slices.Contains(rec.Scopes, "vault:request") {
		fail(w, 403, "MCP token lacks vault:request scope")
		return
	}
	var agent deviceRecord
	if _, err := s.store.Get(r.Context(), "devices", rec.AgentID, &agent); err != nil || agent.Revoked || agent.OwnerID != rec.OwnerID || agent.Device.Role != "agent" {
		fail(w, 403, "Bound decrypting node was unpaired or revoked")
		return
	}
	if !s.tunnels.IsOnline(rec.OwnerID, rec.AgentID) {
		fail(w, 502, "Your Grexie Vault decrypting node is offline. Start `vault agent serve` on your paired signing device.")
		return
	}

	q := r.URL.Query()
	cols, _ := strconv.Atoi(q.Get("cols"))
	rows, _ := strconv.Atoi(q.Get("rows"))
	binaryFormat := q.Get("format") == "binary"
	e2eEnabled := q.Get("e2e") == "1" || strings.EqualFold(q.Get("e2e"), "true")
	var clientPub []byte
	if e2eEnabled {
		rawPub := strings.TrimSpace(q.Get("client_pub"))
		if rawPub == "" {
			fail(w, 400, "client_pub (base64url P-256 public key) is required when e2e=1")
			return
		}
		var decErr error
		clientPub, decErr = decodeBase64Flex(rawPub)
		if decErr != nil || !vaultwire.ValidPublic(clientPub) {
			fail(w, 400, "client_pub must be a valid P-256 uncompressed public key")
			return
		}
	}
	openReq := vaultwire.SSHStreamOpen{
		Session:       strings.TrimSpace(q.Get("session")),
		RequestID:     strings.TrimSpace(q.Get("request_id")),
		Identity:      strings.TrimSpace(q.Get("identity")),
		Host:          strings.TrimSpace(q.Get("host")),
		User:          strings.TrimSpace(q.Get("user")),
		Mode:          strings.TrimSpace(q.Get("mode")),
		Command:       q.Get("command"),
		Subsystem:     strings.TrimSpace(q.Get("subsystem")),
		ForwardTarget: strings.TrimSpace(q.Get("target")),
		Term:          strings.TrimSpace(q.Get("term")),
		Cols:          cols,
		Rows:          rows,
		E2E:           e2eEnabled,
		ClientPub:     clientPub,
	}

	openCtx, openCancel := context.WithTimeout(r.Context(), 20*time.Second)
	ps, openedFrame, err := s.tunnels.OpenSSHStream(openCtx, rec.OwnerID, rec.AgentID, rec.ID, &rec.Grant, openReq)
	openCancel()
	if err != nil {
		fail(w, 403, err.Error())
		return
	}

	conn, err := sshClientWSUpgrader.Upgrade(w, r, nil)
	if err != nil {
		ps.close(true)
		return
	}
	defer func() {
		ps.close(true)
		_ = conn.Close()
	}()

	conn.SetReadLimit(1024 * 1024)
	_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
		return nil
	})

	var writeMu sync.Mutex
	writeJSON := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return conn.WriteJSON(v)
	}
	writeBinary := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return conn.WriteMessage(websocket.BinaryMessage, b)
	}

	if !binaryFormat || e2eEnabled {
		// Send initial ready event with resolved target host/user/hops metadata
		// (and the decrypting node's signed E2EHandshake when e2e=1).
		readyMsg := map[string]any{"type": "ready"}
		var meta map[string]any
		if json.Unmarshal(openedFrame.Payload, &meta) == nil {
			for k, v := range meta {
				readyMsg[k] = v
			}
		}
		if err := writeJSON(readyMsg); err != nil {
			return
		}
	}

	done := make(chan struct{})
	defer close(done)

	// Keepalive pings to client WS.
	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				err := conn.WriteMessage(websocket.PingMessage, nil)
				writeMu.Unlock()
				if err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	// Pump decrypting node -> client WS.
	go func() {
		defer conn.Close()
		for {
			select {
			case <-done:
				return
			case frame, ok := <-ps.incoming:
				if !ok {
					if !binaryFormat {
						_ = writeJSON(map[string]any{"type": "error", "error": "decrypting node disconnected"})
					}
					return
				}
				switch frame.Type {
				case "ssh_data":
					if binaryFormat {
						if err := writeBinary(frame.Payload); err != nil {
							return
						}
					} else if e2eEnabled {
						if err := writeJSON(map[string]any{
							"type": "e2e",
							"data": base64.StdEncoding.EncodeToString(frame.Payload),
						}); err != nil {
							return
						}
					} else if err := writeJSON(map[string]any{
						"type": "stdout",
						"data": base64.StdEncoding.EncodeToString(frame.Payload),
					}); err != nil {
						return
					}
				case "ssh_stderr":
					if !binaryFormat && !e2eEnabled {
						if err := writeJSON(map[string]any{
							"type": "stderr",
							"data": base64.StdEncoding.EncodeToString(frame.Payload),
						}); err != nil {
							return
						}
					}
				case "ssh_exit":
					if !binaryFormat && !e2eEnabled {
						code := 0
						if frame.ExitCode != nil {
							code = *frame.ExitCode
						}
						_ = writeJSON(map[string]any{"type": "exit", "code": code})
					}
				case "ssh_close":
					if !binaryFormat && !e2eEnabled && frame.Error != "" {
						_ = writeJSON(map[string]any{"type": "error", "error": frame.Error})
					}
					return
				}
			}
		}
	}()

	// Pump client WS -> decrypting node.
	for {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
		if msgType == websocket.BinaryMessage {
			if err := ps.sendData(data); err != nil {
				return
			}
			continue
		}
		if msgType == websocket.TextMessage {
			var in struct {
				Type string `json:"type"`
				Data string `json:"data,omitempty"`
				Text string `json:"text,omitempty"`
				Cols int    `json:"cols,omitempty"`
				Rows int    `json:"rows,omitempty"`
			}
			if json.Unmarshal(data, &in) != nil {
				continue
			}
			switch in.Type {
			case "e2e":
				decoded, err := decodeBase64Flex(in.Data)
				if err == nil && len(decoded) > 0 {
					if err := ps.sendData(decoded); err != nil {
						return
					}
				}
			case "stdin":
				if e2eEnabled {
					continue
				}
				decoded, err := base64.StdEncoding.DecodeString(in.Data)
				if err == nil && len(decoded) > 0 {
					if err := ps.sendData(decoded); err != nil {
						return
					}
				}
			case "stdin_text":
				if e2eEnabled {
					continue
				}
				if len(in.Text) > 0 {
					if err := ps.sendData([]byte(in.Text)); err != nil {
						return
					}
				}
			case "resize":
				if e2eEnabled {
					continue
				}
				if in.Cols > 0 && in.Rows > 0 {
					_ = ps.sendResize(in.Cols, in.Rows)
				}
			case "eof":
				if e2eEnabled {
					continue
				}
				_ = ps.sendEOF()
			case "close":
				return
			}
		}
	}
}

func decodeBase64Flex(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.StdEncoding,
		base64.RawStdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 encoding")
}
