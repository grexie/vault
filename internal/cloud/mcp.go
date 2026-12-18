package cloud

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/grexie/vault/internal/vaultwire"
)

var (
	errDecryptingNodeOffline      = errors.New("decrypting node offline")
	errDecryptingNodeDisconnected = errors.New("decrypting node disconnected during call")
	mcpScopesSupported            = []string{"vault:read", "vault:request", "vault:renew"}
	customSchemeRe     = regexp.MustCompile(`^[a-z][a-z0-9+.-]{1,31}$`)
	wsUpgrader         = websocket.Upgrader{
		ReadBufferSize:  64 * 1024,
		WriteBufferSize: 64 * 1024,
		CheckOrigin:     func(*http.Request) bool { return true }, // Device proof rejects browser Origin in withDevice.
	}
)

type agentConn struct {
	ownerID     string
	agentID     string
	agentName   string
	connectedAt time.Time
	conn        *websocket.Conn
	writeMu     sync.Mutex
	mu          sync.Mutex
	pending     map[string]chan vaultwire.TunnelFrame
	streams     map[string]chan vaultwire.TunnelFrame
	closed      bool
}

func (c *agentConn) send(frame vaultwire.TunnelFrame) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return c.conn.WriteJSON(frame)
}

func (c *agentConn) close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	for id, ch := range c.streams {
		close(ch)
		delete(c.streams, id)
	}
	c.mu.Unlock()
	_ = c.conn.Close()
}

type tunnelRegistry struct {
	mu    sync.RWMutex
	conns map[string]*agentConn // ownerID+"\x00"+agentID -> active connection
}

func newTunnelRegistry() *tunnelRegistry {
	return &tunnelRegistry{conns: map[string]*agentConn{}}
}

func tunnelKey(ownerID, agentID string) string { return ownerID + "\x00" + agentID }

func (r *tunnelRegistry) Register(ownerID, agentID, agentName string, conn *websocket.Conn) *agentConn {
	ac := &agentConn{
		ownerID:     ownerID,
		agentID:     agentID,
		agentName:   agentName,
		connectedAt: time.Now().UTC(),
		conn:        conn,
		pending:     map[string]chan vaultwire.TunnelFrame{},
		streams:     map[string]chan vaultwire.TunnelFrame{},
	}
	key := tunnelKey(ownerID, agentID)
	r.mu.Lock()
	old := r.conns[key]
	r.conns[key] = ac
	r.mu.Unlock()
	if old != nil {
		old.close()
	}
	return ac
}

func (r *tunnelRegistry) Unregister(ac *agentConn) {
	key := tunnelKey(ac.ownerID, ac.agentID)
	r.mu.Lock()
	if r.conns[key] == ac {
		delete(r.conns, key)
	}
	r.mu.Unlock()
	ac.close()
}

func (r *tunnelRegistry) Disconnect(ownerID, agentID string) {
	key := tunnelKey(ownerID, agentID)
	r.mu.Lock()
	ac := r.conns[key]
	delete(r.conns, key)
	r.mu.Unlock()
	if ac != nil {
		ac.close()
	}
}

func (r *tunnelRegistry) IsOnline(ownerID, agentID string) bool {
	r.mu.RLock()
	_, ok := r.conns[tunnelKey(ownerID, agentID)]
	r.mu.RUnlock()
	return ok
}

type onlineAgentInfo struct {
	AgentID     string    `json:"agentId"`
	Name        string    `json:"name"`
	ConnectedAt time.Time `json:"connectedAt"`
}

func (r *tunnelRegistry) ListOnline(ownerID string) []onlineAgentInfo {
	prefix := ownerID + "\x00"
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []onlineAgentInfo{}
	for k, ac := range r.conns {
		if strings.HasPrefix(k, prefix) {
			out = append(out, onlineAgentInfo{
				AgentID:     ac.agentID,
				Name:        ac.agentName,
				ConnectedAt: ac.connectedAt,
			})
		}
	}
	return out
}

func (r *tunnelRegistry) NotifyRevokeToken(ownerID, agentID, tokenID string) {
	r.mu.RLock()
	ac := r.conns[tunnelKey(ownerID, agentID)]
	r.mu.RUnlock()
	if ac != nil {
		_ = ac.send(vaultwire.TunnelFrame{Type: "revoke_token", TokenID: tokenID})
	}
}

func (r *tunnelRegistry) NotifyRevokeRequest(ownerID, agentID, requestID string) {
	if ownerID == "" || agentID == "" || requestID == "" {
		return
	}
	r.mu.RLock()
	ac := r.conns[tunnelKey(ownerID, agentID)]
	r.mu.RUnlock()
	if ac != nil {
		_ = ac.send(vaultwire.TunnelFrame{ID: requestID, Type: "revoke_request"})
	}
}

func (r *tunnelRegistry) CallMCP(ctx context.Context, ownerID, agentID, tokenID string, grant *vaultwire.Signed, payload []byte) (vaultwire.TunnelFrame, error) {
	r.mu.RLock()
	ac := r.conns[tunnelKey(ownerID, agentID)]
	r.mu.RUnlock()
	if ac == nil {
		return vaultwire.TunnelFrame{}, errDecryptingNodeOffline
	}
	callID := token()[:24]
	ch := make(chan vaultwire.TunnelFrame, 1)
	ac.mu.Lock()
	if ac.closed {
		ac.mu.Unlock()
		return vaultwire.TunnelFrame{}, errDecryptingNodeOffline
	}
	ac.pending[callID] = ch
	ac.mu.Unlock()

	defer func() {
		ac.mu.Lock()
		delete(ac.pending, callID)
		ac.mu.Unlock()
	}()

	err := ac.send(vaultwire.TunnelFrame{
		ID:      callID,
		Type:    "mcp_call",
		TokenID: tokenID,
		Grant:   grant,
		Payload: payload,
	})
	if err != nil {
		ac.close()
		return vaultwire.TunnelFrame{}, errDecryptingNodeDisconnected
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return vaultwire.TunnelFrame{}, errDecryptingNodeDisconnected
		}
		return resp, nil
	case <-ctx.Done():
		return vaultwire.TunnelFrame{}, ctx.Err()
	}
}

func (s *Server) mcpRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.wellKnownProtectedResource)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.wellKnownProtectedResource)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.wellKnownAuthServer)
	mux.HandleFunc("POST /oauth/register", s.oauthRegister)
	mux.HandleFunc("OPTIONS /oauth/register", s.oauthCORS)
	mux.HandleFunc("POST /oauth/token", s.oauthToken)
	mux.HandleFunc("OPTIONS /oauth/token", s.oauthCORS)
	mux.HandleFunc("POST /mcp", s.handleMCP)
	mux.HandleFunc("OPTIONS /mcp", s.oauthCORS)
	mux.HandleFunc("GET /mcp/ssh/ws", s.handleMCPSSHWS)
	mux.HandleFunc("POST /api/v1/oauth/client-info", s.requireSession(s.oauthClientInfo))
	mux.HandleFunc("POST /api/v1/oauth/authorize/finish", s.requireSession(s.oauthAuthorizeFinish))
	mux.HandleFunc("GET /api/v1/mcp/tokens", s.requireSession(s.listMCPTokens))
	mux.HandleFunc("POST /api/v1/mcp/tokens/{id}/revoke", s.requireSession(s.revokeMCPToken))
}

func setMCPCORS(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id")
	w.Header().Set("Cache-Control", "no-store")
}

func (s *Server) oauthCORS(w http.ResponseWriter, r *http.Request) {
	setMCPCORS(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) wellKnownProtectedResource(w http.ResponseWriter, r *http.Request) {
	setMCPCORS(w)
	origin := strings.TrimRight(s.cfg.Origin, "/")
	reply(w, 200, map[string]any{
		"resource":                 origin + "/mcp",
		"authorization_servers":    []string{origin},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         mcpScopesSupported,
	})
}

func (s *Server) wellKnownAuthServer(w http.ResponseWriter, r *http.Request) {
	setMCPCORS(w)
	origin := strings.TrimRight(s.cfg.Origin, "/")
	reply(w, 200, map[string]any{
		"issuer":                                origin,
		"authorization_endpoint":                origin + "/oauth/authorize",
		"token_endpoint":                        origin + "/oauth/token",
		"registration_endpoint":                 origin + "/oauth/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported":                      mcpScopesSupported,
	})
}

func (s *Server) agentTunnel(w http.ResponseWriter, r *http.Request, d deviceRecord) {
	if d.Device.Role != "agent" {
		fail(w, 403, "Only paired signing/decrypting agents may open an agent tunnel")
		return
	}
	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ac := s.tunnels.Register(d.OwnerID, d.Device.ID, d.Device.Name, conn)
	defer s.tunnels.Unregister(ac)

	conn.SetReadLimit(8 * 1024 * 1024)
	_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
	conn.SetPingHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
		ac.writeMu.Lock()
		defer ac.writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return conn.WriteMessage(websocket.PongMessage, []byte(appData))
	})
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
		return nil
	})

	done := make(chan struct{})
	defer close(done)

	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				ac.writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				err := conn.WriteMessage(websocket.PingMessage, nil)
				ac.writeMu.Unlock()
				if err != nil {
					ac.close()
					return
				}
			}
		}
	}()

	for {
		var frame vaultwire.TunnelFrame
		if err := conn.ReadJSON(&frame); err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
		switch frame.Type {
		case "mcp_reply":
			ac.mu.Lock()
			ch := ac.pending[frame.ID]
			ac.mu.Unlock()
			if ch != nil {
				select {
				case ch <- frame:
				default:
				}
			}
		case "ssh_opened", "ssh_data", "ssh_stderr", "ssh_exit", "ssh_close":
			ac.mu.Lock()
			ch := ac.streams[frame.ID]
			ac.mu.Unlock()
			if ch != nil {
				select {
				case ch <- frame:
				default:
					// Drop slow consumer stream cleanly if buffer saturates.
					_ = ac.send(vaultwire.TunnelFrame{ID: frame.ID, Type: "ssh_close"})
				}
			}
		case "ping":
			_ = ac.send(vaultwire.TunnelFrame{ID: frame.ID, Type: "pong"})
		}
	}
}

func (s *Server) listOnlineAgents(w http.ResponseWriter, r *http.Request, session Session, user User) {
	reply(w, 200, map[string]any{"agents": s.tunnels.ListOnline(user.key())})
}

func (s *Server) verifyIdentityExport(w http.ResponseWriter, r *http.Request, session Session, user User) {
	var in struct {
		IdentityID   string `json:"identityId"`
		Verification string `json:"verification"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !idPattern.MatchString(in.IdentityID) {
		fail(w, 400, "Invalid identity ID")
		return
	}
	if !s.consumeVerification(r, user.key(), "export:"+in.IdentityID, in.Verification) {
		fail(w, 403, "Verify your passkey to export this private key")
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}

type oauthClientRecord struct {
	ClientID     string    `json:"clientId"`
	ClientName   string    `json:"clientName"`
	RedirectURIs []string  `json:"redirectUris"`
	CreatedAt    time.Time `json:"createdAt"`
}

type oauthCodeRecord struct {
	Code                string           `json:"code"`
	ClientID            string           `json:"clientId"`
	ClientName          string           `json:"clientName"`
	RedirectURI         string           `json:"redirectUri"`
	CodeChallenge       string           `json:"codeChallenge"`
	CodeChallengeMethod string           `json:"codeChallengeMethod"`
	OwnerID             string           `json:"ownerId"`
	AgentID             string           `json:"agentId"`
	TokenID             string           `json:"tokenId"`
	Scopes              []string         `json:"scopes"`
	Grant               vaultwire.Signed `json:"grant"`
	Used                bool             `json:"used"`
	ExpiresAt           time.Time        `json:"expiresAt"`
}

type mcpTokenRecord struct {
	ID         string           `json:"id"`
	TokenHash  string           `json:"tokenHash"`
	OwnerID    string           `json:"ownerId"`
	AgentID    string           `json:"agentId"`
	ClientID   string           `json:"clientId"`
	ClientName string           `json:"clientName"`
	Scopes     []string         `json:"scopes"`
	Grant      vaultwire.Signed `json:"grant"`
	CreatedAt  time.Time        `json:"createdAt"`
	ExpiresAt  time.Time        `json:"expiresAt"`
	Revoked    bool             `json:"revoked"`
}

func validRedirectURI(raw string) bool {
	if len(raw) < 4 || len(raw) > 2048 || strings.ContainsAny(raw, "\x00\r\n") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return u.Host != "" && u.User == nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return u.User == nil
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback() && u.User == nil
	case "javascript", "data", "vbscript", "file", "blob":
		return false
	default:
		// Allow desktop app custom URI schemes (e.g. cursor://, antigravity://, claude://).
		return customSchemeRe.MatchString(scheme)
	}
}

func (s *Server) oauthRegister(w http.ResponseWriter, r *http.Request) {
	setMCPCORS(w)
	if !s.allowIP(w, r, "oauth-reg-ip", "Please wait before registering another client") {
		return
	}
	var in struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		GrantTypes              []string `json:"grant_types,omitempty"`
		ResponseTypes           []string `json:"response_types,omitempty"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
		Scope                   string   `json:"scope,omitempty"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	if d.Decode(&in) != nil {
		fail(w, 400, "Invalid client registration")
		return
	}
	if len(in.RedirectURIs) == 0 || len(in.RedirectURIs) > 10 {
		fail(w, 400, "Between 1 and 10 redirect_uris are required")
		return
	}
	for _, uri := range in.RedirectURIs {
		if !validRedirectURI(uri) {
			fail(w, 400, "Invalid redirect_uri")
			return
		}
	}
	name := strings.TrimSpace(in.ClientName)
	if name == "" {
		name = "MCP Client"
	}
	if len(name) > 80 {
		name = name[:80]
	}
	clientID := "mcp_" + token()[:24]
	rec := oauthClientRecord{
		ClientID:     clientID,
		ClientName:   name,
		RedirectURIs: in.RedirectURIs,
		CreatedAt:    time.Now().UTC(),
	}
	exp := time.Now().Add(90 * 24 * time.Hour)
	if err := s.store.Put(r.Context(), "oauth-clients", clientID, 0, rec, &exp); err != nil {
		fail(w, 503, "Could not register client")
		return
	}
	reply(w, 201, map[string]any{
		"client_id":                  rec.ClientID,
		"client_name":                rec.ClientName,
		"redirect_uris":              rec.RedirectURIs,
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code"},
		"response_types":             []string{"code"},
	})
}

func (s *Server) oauthClientInfo(w http.ResponseWriter, r *http.Request, session Session, user User) {
	var in struct {
		ClientID    string `json:"clientId"`
		RedirectURI string `json:"redirectUri"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !validRedirectURI(in.RedirectURI) {
		fail(w, 400, "Invalid redirect_uri")
		return
	}
	clientName := ""
	registered := false
	if in.ClientID != "" {
		var rec oauthClientRecord
		if _, err := s.store.Get(r.Context(), "oauth-clients", in.ClientID, &rec); err == nil {
			registered = true
			clientName = rec.ClientName
			if !slices.Contains(rec.RedirectURIs, in.RedirectURI) {
				fail(w, 400, "redirect_uri is not registered for this client")
				return
			}
		}
	}
	reply(w, 200, map[string]any{
		"registered": registered,
		"clientName": clientName,
		"online":     s.tunnels.ListOnline(user.key()),
	})
}

func (s *Server) oauthAuthorizeFinish(w http.ResponseWriter, r *http.Request, session Session, user User) {
	var in struct {
		ClientID            string           `json:"clientId"`
		ClientName          string           `json:"clientName"`
		RedirectURI         string           `json:"redirectUri"`
		State               string           `json:"state"`
		CodeChallenge       string           `json:"codeChallenge"`
		CodeChallengeMethod string           `json:"codeChallengeMethod"`
		AgentID             string           `json:"agentId"`
		TokenID             string           `json:"tokenId"`
		Scopes              []string         `json:"scopes"`
		Grant               vaultwire.Signed `json:"grant"`
		Verification        string           `json:"verification"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !validRedirectURI(in.RedirectURI) {
		fail(w, 400, "Invalid redirect_uri")
		return
	}
	if !idPattern.MatchString(in.TokenID) || !idPattern.MatchString(in.AgentID) {
		fail(w, 400, "Invalid token or agent identifier")
		return
	}
	if in.CodeChallenge == "" || (in.CodeChallengeMethod != "" && in.CodeChallengeMethod != "S256") {
		fail(w, 400, "PKCE S256 code_challenge is required")
		return
	}
	if len(in.Grant.Signature) != 64 || len(in.Grant.Payload) == 0 || len(in.Grant.Payload) > 16384 {
		fail(w, 400, "Owner-signed MCP grant is required")
		return
	}
	var grantPayload vaultwire.MCPGrant
	if json.Unmarshal(in.Grant.Payload, &grantPayload) != nil || grantPayload.TokenID != in.TokenID || grantPayload.OwnerID != user.key() || grantPayload.AgentID != in.AgentID || !time.Now().Before(grantPayload.ExpiresAt) || time.Until(grantPayload.ExpiresAt) > 91*24*time.Hour {
		fail(w, 400, "Owner-signed MCP grant fields do not match")
		return
	}
	if !s.consumeVerification(r, user.key(), "mcp-oauth:"+in.TokenID, in.Verification) {
		fail(w, 403, "Verify your passkey to authorize this MCP client")
		return
	}
	// Verify the target decrypting node is a paired, active signing agent of this user.
	var agent deviceRecord
	if _, err := s.store.Get(r.Context(), "devices", in.AgentID, &agent); err != nil || agent.Revoked || agent.OwnerID != user.key() || agent.Device.Role != "agent" {
		fail(w, 403, "Select a paired signing/decrypting node before authorizing MCP access")
		return
	}
	clientName := strings.TrimSpace(in.ClientName)
	if in.ClientID != "" {
		var rec oauthClientRecord
		if _, err := s.store.Get(r.Context(), "oauth-clients", in.ClientID, &rec); err == nil {
			if !slices.Contains(rec.RedirectURIs, in.RedirectURI) {
				fail(w, 400, "redirect_uri is not registered for this client")
				return
			}
			if clientName == "" {
				clientName = rec.ClientName
			}
		}
	}
	if clientName == "" {
		clientName = "MCP Client"
	}
	if len(clientName) > 80 {
		clientName = clientName[:80]
	}

	scopes := []string{}
	for _, sc := range in.Scopes {
		if slices.Contains(mcpScopesSupported, sc) && !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	if len(scopes) == 0 {
		scopes = append([]string{}, mcpScopesSupported...)
	}

	code := "gvc_" + token()
	codeRec := oauthCodeRecord{
		Code:                code,
		ClientID:            in.ClientID,
		ClientName:          clientName,
		RedirectURI:         in.RedirectURI,
		CodeChallenge:       in.CodeChallenge,
		CodeChallengeMethod: "S256",
		OwnerID:             user.key(),
		AgentID:             in.AgentID,
		TokenID:             in.TokenID,
		Scopes:              scopes,
		Grant:               in.Grant,
		ExpiresAt:           time.Now().Add(5 * time.Minute),
	}
	if err := s.store.Put(r.Context(), "oauth-codes", hash(code), 0, codeRec, &codeRec.ExpiresAt); err != nil {
		fail(w, 503, "Could not issue authorization code")
		return
	}

	redir, err := url.Parse(in.RedirectURI)
	if err != nil {
		fail(w, 400, "Invalid redirect_uri")
		return
	}
	q := redir.Query()
	q.Set("code", code)
	if in.State != "" {
		q.Set("state", in.State)
	}
	redir.RawQuery = q.Encode()
	reply(w, 200, map[string]any{
		"redirectUrl": redir.String(),
		"tokenId":     in.TokenID,
		"agentId":     in.AgentID,
		"scopes":      scopes,
	})
}

func (s *Server) oauthToken(w http.ResponseWriter, r *http.Request) {
	setMCPCORS(w)
	var grantType, code, codeVerifier, redirectURI, clientID string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			GrantType    string `json:"grant_type"`
			Code         string `json:"code"`
			CodeVerifier string `json:"code_verifier"`
			RedirectURI  string `json:"redirect_uri"`
			ClientID     string `json:"client_id"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body) != nil {
			reply(w, 400, map[string]string{"error": "invalid_request"})
			return
		}
		grantType, code, codeVerifier, redirectURI, clientID = body.GrantType, body.Code, body.CodeVerifier, body.RedirectURI, body.ClientID
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		_ = r.ParseForm()
		grantType = r.FormValue("grant_type")
		code = r.FormValue("code")
		codeVerifier = r.FormValue("code_verifier")
		redirectURI = r.FormValue("redirect_uri")
		clientID = r.FormValue("client_id")
	}

	if grantType != "authorization_code" || code == "" {
		reply(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	var rec oauthCodeRecord
	v, err := s.store.Get(r.Context(), "oauth-codes", hash(code), &rec)
	if err != nil || rec.Used || !time.Now().Before(rec.ExpiresAt) {
		reply(w, 400, map[string]string{"error": "invalid_grant", "error_description": "code invalid or expired"})
		return
	}
	// Mark consumed atomically via CAS before verifying/issuing.
	rec.Used = true
	if err := s.store.Put(r.Context(), "oauth-codes", hash(code), v, rec, &rec.ExpiresAt); err != nil {
		reply(w, 400, map[string]string{"error": "invalid_grant", "error_description": "code already used"})
		return
	}
	if rec.RedirectURI != "" && redirectURI != "" && rec.RedirectURI != redirectURI {
		reply(w, 400, map[string]string{"error": "invalid_grant", "error_description": "redirect_uri mismatch"})
		return
	}
	if rec.ClientID != "" && clientID != "" && rec.ClientID != clientID {
		reply(w, 400, map[string]string{"error": "invalid_grant", "error_description": "client_id mismatch"})
		return
	}
	if codeVerifier == "" {
		reply(w, 400, map[string]string{"error": "invalid_grant", "error_description": "missing code_verifier"})
		return
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != rec.CodeChallenge {
		reply(w, 400, map[string]string{"error": "invalid_grant", "error_description": "PKCE verification failed"})
		return
	}

	var grantPayload vaultwire.MCPGrant
	_ = json.Unmarshal(rec.Grant.Payload, &grantPayload)
	exp := grantPayload.ExpiresAt
	if exp.IsZero() || time.Until(exp) > 90*24*time.Hour {
		exp = time.Now().UTC().Add(30 * 24 * time.Hour)
	}
	rawToken := "gxv_" + token()
	tokHash := hash(rawToken)
	tokRec := mcpTokenRecord{
		ID:         rec.TokenID,
		TokenHash:  tokHash,
		OwnerID:    rec.OwnerID,
		AgentID:    rec.AgentID,
		ClientID:   rec.ClientID,
		ClientName: rec.ClientName,
		Scopes:     rec.Scopes,
		Grant:      rec.Grant,
		CreatedAt:  time.Now().UTC(),
		ExpiresAt:  exp,
	}
	if err := s.store.Put(r.Context(), "mcp-tokens", tokHash, 0, tokRec, &tokRec.ExpiresAt); err != nil {
		reply(w, 500, map[string]string{"error": "server_error"})
		return
	}
	if err := s.store.Put(r.Context(), "mcp-tokens-owner:"+rec.OwnerID, tokRec.ID, 0, tokRec, &tokRec.ExpiresAt); err != nil {
		_ = s.store.Delete(r.Context(), "mcp-tokens", tokHash)
		reply(w, 500, map[string]string{"error": "server_error"})
		return
	}
	resp := map[string]any{
		"access_token": rawToken,
		"token_type":   "Bearer",
		"expires_in":   max(1, int(time.Until(exp).Seconds())),
		"scope":        strings.Join(rec.Scopes, " "),
		"token_id":     rec.TokenID,
		"agent_id":     rec.AgentID,
	}
	if len(grantPayload.AgentPublic) > 0 {
		resp["agent_public"] = base64.StdEncoding.EncodeToString(grantPayload.AgentPublic)
	}
	if len(grantPayload.AgentBoxPublic) > 0 {
		resp["agent_box_public"] = base64.StdEncoding.EncodeToString(grantPayload.AgentBoxPublic)
	}
	reply(w, 200, resp)
}

func (s *Server) listMCPTokens(w http.ResponseWriter, r *http.Request, session Session, user User) {
	docs, err := s.store.List(r.Context(), "mcp-tokens-owner:"+user.key())
	if err != nil {
		fail(w, 503, "MCP clients unavailable")
		return
	}
	out := []map[string]any{}
	for _, doc := range docs {
		var rec mcpTokenRecord
		if s.store.Open(doc, &rec) == nil && !rec.Revoked && time.Now().Before(rec.ExpiresAt) {
			out = append(out, map[string]any{
				"id":          rec.ID,
				"clientName":  rec.ClientName,
				"agentId":     rec.AgentID,
				"agentOnline": s.tunnels.IsOnline(user.key(), rec.AgentID),
				"scopes":      rec.Scopes,
				"createdAt":   rec.CreatedAt,
				"expiresAt":   rec.ExpiresAt,
			})
		}
	}
	reply(w, 200, map[string]any{"tokens": out})
}

func (s *Server) revokeMCPToken(w http.ResponseWriter, r *http.Request, session Session, user User) {
	id := r.PathValue("id")
	var rec mcpTokenRecord
	v, err := s.store.Get(r.Context(), "mcp-tokens-owner:"+user.key(), id, &rec)
	if err != nil || rec.OwnerID != user.key() {
		fail(w, 404, "MCP connection not found")
		return
	}
	rec.Revoked = true
	shortExp := time.Now().Add(time.Hour)
	_ = s.store.Put(r.Context(), "mcp-tokens-owner:"+user.key(), id, v, rec, &shortExp)
	if tv, err := s.store.Get(r.Context(), "mcp-tokens", rec.TokenHash, &rec); err == nil {
		rec.Revoked = true
		_ = s.store.Put(r.Context(), "mcp-tokens", rec.TokenHash, tv, rec, &shortExp)
	}
	s.tunnels.NotifyRevokeToken(user.key(), rec.AgentID, id)
	reply(w, 200, map[string]bool{"ok": true})
}

func (s *Server) revokeAgentMCPTokens(ctx context.Context, ownerID, agentID string) {
	docs, err := s.store.List(ctx, "mcp-tokens-owner:"+ownerID)
	if err != nil {
		return
	}
	shortExp := time.Now().Add(time.Hour)
	for _, doc := range docs {
		var rec mcpTokenRecord
		if s.store.Open(doc, &rec) == nil && rec.AgentID == agentID && !rec.Revoked {
			rec.Revoked = true
			if v, err := s.store.Get(ctx, "mcp-tokens-owner:"+ownerID, rec.ID, &rec); err == nil {
				rec.Revoked = true
				_ = s.store.Put(ctx, "mcp-tokens-owner:"+ownerID, rec.ID, v, rec, &shortExp)
			}
			if tv, err := s.store.Get(ctx, "mcp-tokens", rec.TokenHash, &rec); err == nil {
				rec.Revoked = true
				_ = s.store.Put(ctx, "mcp-tokens", rec.TokenHash, tv, rec, &shortExp)
			}
		}
	}
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	setMCPCORS(w)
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
	// Verify the bound decrypting node is still paired and active.
	var agent deviceRecord
	if _, err := s.store.Get(r.Context(), "devices", rec.AgentID, &agent); err != nil || agent.Revoked || agent.OwnerID != rec.OwnerID || agent.Device.Role != "agent" {
		w.Header().Set("WWW-Authenticate", challenge)
		fail(w, 403, "Bound decrypting node was unpaired or revoked")
		return
	}
	if !s.allowMCPKey("mcp/" + rec.ID) {
		fail(w, 429, "MCP rate limit reached; wait briefly and retry")
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2*1024*1024))
	if err != nil {
		fail(w, 400, "MCP request too large")
		return
	}

	callCtx, cancel := context.WithTimeout(r.Context(), 310*time.Second)
	defer cancel()
	resp, err := s.tunnels.CallMCP(callCtx, rec.OwnerID, rec.AgentID, rec.ID, &rec.Grant, body)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			w.WriteHeader(http.StatusGatewayTimeout)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"error": map[string]any{
					"code":    -32004,
					"message": "MCP tool call timed out on the decrypting node. The node is online, but the command did not finish before the timeout. For interactive programs like htop, run a non-interactive snapshot command (e.g. top -bn1 or ps aux) or open a PTY stream on /mcp/ssh/ws?mode=shell.",
				},
			})
		case errors.Is(err, context.Canceled):
			w.WriteHeader(http.StatusRequestTimeout)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"error": map[string]any{
					"code":    -32004,
					"message": "MCP request canceled before the decrypting node finished.",
				},
			})
		case errors.Is(err, errDecryptingNodeDisconnected):
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"error": map[string]any{
					"code":    -32002,
					"message": "Your Grexie Vault decrypting node disconnected during the MCP call. Retry in a moment.",
				},
			})
		default:
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"error": map[string]any{
					"code":    -32002,
					"message": "Your Grexie Vault decrypting node is offline. Start `vault agent serve` on your paired signing device.",
				},
			})
		}
		return
	}
	status := resp.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	if status == http.StatusAccepted || len(resp.Payload) == 0 {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(resp.Payload)
}

func (s *Server) allowMCPKey(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	r, exists := s.rates[key]
	if !exists && len(s.rates) >= maxRateKeys {
		for k, v := range s.rates {
			if now.Sub(v.Start) > time.Minute {
				delete(s.rates, k)
			}
		}
		if len(s.rates) >= maxRateKeys {
			return false
		}
	}
	if now.Sub(r.Start) > time.Minute {
		r = rate{Start: now}
	}
	if r.N >= 120 {
		return false
	}
	r.N++
	s.rates[key] = r
	return true
}
