package deviceagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/grexie/vault/internal/ageio"
	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/provider"
	"github.com/grexie/vault/internal/vaultwire"
)

const mcpProtocolVersion = "2025-03-26"

type mcpRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpRPCResponse struct {
	JSONRPC string       `json:"jsonrpc"`
	ID      any          `json:"id"`
	Result  any          `json:"result,omitempty"`
	Error   *mcpRPCError `json:"error,omitempty"`
}

type mcpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

func (a *Agent) RevokeMCPToken(tokenID string) {
	if tokenID == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.revokedTokens[tokenID] = time.Now()
	var toDrop []string
	for id, l := range a.leases {
		if l.mcpTokenID == tokenID {
			toDrop = append(toDrop, id)
		}
	}
	for _, id := range toDrop {
		a.drop(id)
	}
}

func (a *Agent) verifyMCPGrant(signed *vaultwire.Signed) (vaultwire.MCPGrant, error) {
	var grant vaultwire.MCPGrant
	if signed == nil {
		return grant, errors.New("missing owner-signed MCP grant")
	}
	if err := vaultwire.Verify(a.client.Config.OwnerPublic, "mcp-grant", *signed, &grant); err != nil {
		return grant, errors.New("owner MCP grant signature rejected")
	}
	if grant.TokenID == "" || grant.OwnerID != a.client.Config.OwnerID || grant.AgentID != a.client.Config.Device.ID {
		return grant, errors.New("MCP grant is not bound to this owner and decrypting node")
	}
	if len(grant.AgentPublic) > 0 && !bytes.Equal(grant.AgentPublic, a.client.Config.Device.PublicKey) {
		return grant, errors.New("MCP grant agentPublic does not match this decrypting node")
	}
	if len(grant.AgentBoxPublic) > 0 && !bytes.Equal(grant.AgentBoxPublic, a.client.Config.Device.BoxPublic) {
		return grant, errors.New("MCP grant agentBoxPublic does not match this decrypting node")
	}
	if !time.Now().Before(grant.ExpiresAt) {
		return grant, errors.New("MCP grant expired")
	}
	a.mu.Lock()
	_, revoked := a.revokedTokens[grant.TokenID]
	a.mu.Unlock()
	if revoked {
		return grant, errors.New("MCP token was revoked")
	}
	return grant, nil
}

func hasScope(grant vaultwire.MCPGrant, want string) bool {
	if slices.Contains(grant.Scopes, want) || slices.Contains(grant.Scopes, "*") {
		return true
	}
	if want == "vault:renew" && slices.Contains(grant.Scopes, "vault:request") {
		return true
	}
	return false
}

// HandleMCP executes one JSON-RPC 2.0 MCP message on the decrypting node after
// cryptographically verifying the owner-signed MCPGrant.
func (a *Agent) HandleMCP(ctx context.Context, grantSigned *vaultwire.Signed, raw []byte) ([]byte, int) {
	grant, err := a.verifyMCPGrant(grantSigned)
	if err != nil {
		b, _ := json.Marshal(mcpRPCResponse{
			JSONRPC: "2.0",
			Error:   &mcpRPCError{Code: -32001, Message: err.Error()},
		})
		return b, http.StatusUnauthorized
	}

	var req mcpRPCRequest
	if err := json.Unmarshal(raw, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		b, _ := json.Marshal(mcpRPCResponse{
			JSONRPC: "2.0",
			Error:   &mcpRPCError{Code: -32600, Message: "invalid JSON-RPC 2.0 request"},
		})
		return b, http.StatusBadRequest
	}
	var idVal any
	if len(req.ID) > 0 && string(req.ID) != "null" {
		_ = json.Unmarshal(req.ID, &idVal)
	}
	if len(req.ID) == 0 && strings.HasPrefix(req.Method, "notifications/") {
		return nil, http.StatusAccepted
	}

	okResp := func(res any) ([]byte, int) {
		b, _ := json.Marshal(mcpRPCResponse{JSONRPC: "2.0", ID: idVal, Result: res})
		return b, http.StatusOK
	}
	errResp := func(code int, msg string) ([]byte, int) {
		b, _ := json.Marshal(mcpRPCResponse{JSONRPC: "2.0", ID: idVal, Error: &mcpRPCError{Code: code, Message: msg}})
		return b, http.StatusOK
	}

	switch req.Method {
	case "initialize":
		return okResp(map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":           "grexie-vault",
				"version":        "1.0.0",
				"tokenId":        grant.TokenID,
				"agentId":        a.client.Config.Device.ID,
				"agentPublic":    base64.StdEncoding.EncodeToString(a.client.Config.Device.PublicKey),
				"agentBoxPublic": base64.StdEncoding.EncodeToString(a.client.Config.Device.BoxPublic),
			},
			"instructions": "Grexie Vault MCP server running on your paired decrypting node. Call vault_list_identities to see available public identities, vault_request_access to request one or multiple keys grouped in a single passkey approval (including kind='ssh-proxy' with target sshHost/sshUser/sshCommand/useSshConfig/proxyJump), vault_renew_lease to extend an active lease, vault_ssh_exec (or WebSocket wss://<vault>/mcp/ssh/ws) to run SSH commands directly from the decrypting node without outbound SSH on the caller, and vault_get_aws_sts_credentials / vault_get_credential / vault_api_request / vault_age_decrypt once approved.",
		})
	case "ping":
		return okResp(map[string]any{})
	case "tools/list":
		return okResp(map[string]any{"tools": mcpToolDefinitions()})
	case "tools/call":
		var params mcpToolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			return errResp(-32602, "invalid tools/call parameters")
		}
		result, toolErr := a.callMCPTool(ctx, grant, params.Name, params.Arguments)
		if toolErr != nil {
			return okResp(map[string]any{
				"isError": true,
				"content": []map[string]any{{"type": "text", "text": toolErr.Error()}},
			})
		}
		pretty, _ := json.MarshalIndent(result, "", "  ")
		return okResp(map[string]any{
			"content":           []map[string]any{{"type": "text", "text": string(pretty)}},
			"structuredContent": result,
		})
	default:
		return errResp(-32601, "method not found: "+req.Method)
	}
}

func (a *Agent) callMCPTool(ctx context.Context, grant vaultwire.MCPGrant, name string, args json.RawMessage) (any, error) {
	switch name {
	case "vault_e2e_call":
		var in struct {
			SealedRequest vaultwire.Envelope `json:"sealed_request"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, errors.New("invalid vault_e2e_call arguments")
		}
		plain, err := vaultwire.Open(a.client.Config.BoxPrivate, "mcp-e2e-req:"+grant.TokenID, in.SealedRequest)
		if err != nil {
			return nil, errors.New("could not decrypt sealed_request")
		}
		defer clear(plain)
		var req vaultwire.MCPE2ERequest
		if json.Unmarshal(plain, &req) != nil || req.Tool == "" || req.Tool == "vault_e2e_call" || len(req.Nonce) < 16 || len(req.Nonce) > 128 || !vaultwire.ValidPublic(req.ReplyPublic) {
			return nil, errors.New("invalid decrypted E2E MCP request")
		}
		res, toolErr := a.callMCPTool(ctx, grant, req.Tool, req.Arguments)
		resp := vaultwire.MCPE2EResponse{Nonce: req.Nonce}
		if toolErr != nil {
			resp.IsError = true
			resp.Error = toolErr.Error()
		} else {
			resp.Result, _ = json.Marshal(res)
		}
		signedResp, err := vaultwire.Sign(a.client.Config.PrivateKey, "mcp-e2e-res", resp)
		if err != nil {
			return nil, errors.New("failed to sign E2E response")
		}
		signedBytes, _ := json.Marshal(signedResp)
		defer clear(signedBytes)
		box, err := vaultwire.Seal(req.ReplyPublic, "mcp-e2e-res:"+req.Nonce, signedBytes)
		if err != nil {
			return nil, errors.New("failed to encrypt E2E response")
		}
		return map[string]any{"sealed_response": box}, nil

	case "vault_list_identities":
		if !hasScope(grant, "vault:read") {
			return nil, errors.New("missing vault:read scope")
		}
		var in struct {
			Type string `json:"type"`
			Name string `json:"name"`
		}
		if len(args) > 0 {
			_ = json.Unmarshal(args, &in)
		}
		records, err := a.client.Catalog(ctx)
		if err != nil {
			return nil, err
		}
		type publicRow struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Type        string `json:"type"`
			Network     string `json:"network,omitempty"`
			Address     string `json:"address,omitempty"`
			AddressHash string `json:"addressHash,omitempty"`
			PublicKey   string `json:"publicKey,omitempty"`
		}
		out := make([]publicRow, 0, len(records))
		for _, r := range records {
			if in.Type != "" && r.Type != in.Type {
				continue
			}
			if in.Name != "" && r.Name != in.Name {
				continue
			}
			out = append(out, publicRow{
				ID:          r.ID,
				Name:        r.Name,
				Type:        r.Type,
				Network:     r.Network,
				Address:     r.Address,
				AddressHash: r.AddressHash,
				PublicKey:   r.PublicKey,
			})
		}
		return map[string]any{
			"nodeId":     a.client.Config.Device.ID,
			"nodeName":   a.client.Config.Device.Name,
			"identities": out,
		}, nil

	case "vault_request_access":
		if !hasScope(grant, "vault:request") {
			return nil, errors.New("missing vault:request scope")
		}
		var in struct {
			Keys            []vaultwire.RequestItem `json:"keys"`
			Reason          string                  `json:"reason"`
			Session         string                  `json:"session"`
			DurationSeconds int64                   `json:"duration_seconds"`
			WaitSeconds     int64                   `json:"wait_seconds"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, errors.New("invalid vault_request_access arguments")
		}
		if len(in.Keys) == 0 || len(in.Keys) > 32 {
			return nil, errors.New("keys must contain between 1 and 32 items")
		}
		return a.submitMCPBundle(ctx, grant, in.Keys, in.Reason, in.Session, in.DurationSeconds, in.WaitSeconds, "")

	case "vault_renew_lease":
		if !hasScope(grant, "vault:renew") {
			return nil, errors.New("missing vault:renew scope")
		}
		var in struct {
			Session         string `json:"session"`
			RequestID       string `json:"request_id"`
			Reason          string `json:"reason"`
			DurationSeconds int64  `json:"duration_seconds"`
			WaitSeconds     int64  `json:"wait_seconds"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, errors.New("invalid vault_renew_lease arguments")
		}
		prev, err := a.findMCPLease(grant.TokenID, in.RequestID, in.Session)
		if err != nil {
			return nil, err
		}
		reason := strings.TrimSpace(in.Reason)
		if reason == "" {
			reason = "Renew lease " + prev.pending.Request.Session + ": " + prev.pending.Request.Reason
		}
		if len(reason) > 1000 {
			reason = reason[:1000]
		}
		dur := in.DurationSeconds
		if dur <= 0 {
			dur = prev.pending.Request.Duration
		}
		return a.submitMCPBundle(ctx, grant, prev.pending.Request.Items, reason, prev.pending.Request.Session, dur, in.WaitSeconds, prev.pending.Request.ID)

	case "vault_lease_status":
		if !hasScope(grant, "vault:read") {
			return nil, errors.New("missing vault:read scope")
		}
		var in struct {
			Session   string `json:"session"`
			RequestID string `json:"request_id"`
		}
		if len(args) > 0 {
			_ = json.Unmarshal(args, &in)
		}
		a.poll(ctx)
		a.mu.Lock()
		defer a.mu.Unlock()
		type leaseSummary struct {
			RequestID        string                  `json:"requestId"`
			Session          string                  `json:"session"`
			RenewOf          string                  `json:"renewOf,omitempty"`
			Status           string                  `json:"status"`
			ExpiresAt        time.Time               `json:"expiresAt"`
			RemainingSeconds int64                   `json:"remainingSeconds"`
			Items            []vaultwire.RequestItem `json:"items"`
			ApprovalURL      string                  `json:"approvalUrl,omitempty"`
			WSProxyURL       string                  `json:"wsProxyUrl,omitempty"`
		}
		out := []leaseSummary{}
		for _, l := range a.leases {
			if l.mcpTokenID != grant.TokenID {
				continue
			}
			if in.RequestID != "" && l.pending.Request.ID != in.RequestID {
				continue
			}
			if in.Session != "" && l.pending.Request.Session != in.Session {
				continue
			}
			status := "pending"
			exp := l.pending.Request.ExpiresAt
			if l.approval != nil {
				status = "approved"
				exp = l.approval.ExpiresAt
			}
			rem := max(int64(0), int64(time.Until(exp).Seconds()))
			row := leaseSummary{
				RequestID:        l.pending.Request.ID,
				Session:          l.pending.Request.Session,
				RenewOf:          l.pending.Request.RenewOf,
				Status:           status,
				ExpiresAt:        exp,
				RemainingSeconds: rem,
				Items:            l.pending.Request.Items,
			}
			if status == "pending" {
				row.ApprovalURL = a.client.Config.Server + "/app/#requests"
			}
			for _, it := range l.pending.Request.Items {
				if it.Kind == "ssh-proxy" {
					row.WSProxyURL = a.wsSSHProxyURL(l.pending.Request.Session, it.SSHHost)
					break
				}
			}
			out = append(out, row)
		}
		return map[string]any{"leases": out}, nil

	case "vault_revoke_lease":
		if !hasScope(grant, "vault:request") {
			return nil, errors.New("missing vault:request scope")
		}
		var in struct {
			Session   string `json:"session"`
			RequestID string `json:"request_id"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, errors.New("invalid vault_revoke_lease arguments")
		}
		l, err := a.findMCPLease(grant.TokenID, in.RequestID, in.Session)
		if err != nil {
			return nil, err
		}
		reqID := l.pending.Request.ID
		sess := l.pending.Request.Session
		_ = a.client.Revoke(ctx, reqID)
		a.mu.Lock()
		a.drop(reqID)
		a.mu.Unlock()
		return map[string]any{"revoked": true, "requestId": reqID, "session": sess}, nil

	case "vault_get_aws_sts_credentials":
		if !hasScope(grant, "vault:request") {
			return nil, errors.New("missing vault:request scope")
		}
		var in struct {
			Session         string `json:"session"`
			RequestID       string `json:"request_id"`
			Identity        string `json:"identity"`
			RoleARN         string `json:"role_arn"`
			RoleSession     string `json:"role_session"`
			ExternalID      string `json:"external_id"`
			DurationSeconds int64  `json:"duration_seconds"`
			Region          string `json:"region"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, errors.New("invalid vault_get_aws_sts_credentials arguments")
		}
		l, err := a.requireActiveMCPLease(ctx, grant.TokenID, in.RequestID, in.Session)
		if err != nil {
			return nil, err
		}
		raw, err := l.resolveBundleCredential(ctx, vaultwire.BundleCredentialQuery{
			Identity:        in.Identity,
			IdentityType:    "aws",
			AWSMode:         "sts",
			RoleARN:         in.RoleARN,
			RoleSession:     in.RoleSession,
			ExternalID:      in.ExternalID,
			DurationSeconds: in.DurationSeconds,
			Region:          in.Region,
		})
		if err != nil {
			return nil, err
		}
		var reply bundleCredentialReply
		_ = json.Unmarshal(raw, &reply)
		return reply, nil

	case "vault_get_credential":
		if !hasScope(grant, "vault:request") {
			return nil, errors.New("missing vault:request scope")
		}
		var in struct {
			Session         string `json:"session"`
			RequestID       string `json:"request_id"`
			Identity        string `json:"identity"`
			IdentityType    string `json:"identity_type"`
			Network         string `json:"network"`
			AWSMode         string `json:"aws_mode"`
			RoleARN         string `json:"role_arn"`
			RoleSession     string `json:"role_session"`
			ExternalID      string `json:"external_id"`
			DurationSeconds int64  `json:"duration_seconds"`
			Region          string `json:"region"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, errors.New("invalid vault_get_credential arguments")
		}
		l, err := a.requireActiveMCPLease(ctx, grant.TokenID, in.RequestID, in.Session)
		if err != nil {
			return nil, err
		}
		raw, err := l.resolveBundleCredential(ctx, vaultwire.BundleCredentialQuery{
			Identity:        in.Identity,
			IdentityType:    in.IdentityType,
			Network:         in.Network,
			AWSMode:         in.AWSMode,
			RoleARN:         in.RoleARN,
			RoleSession:     in.RoleSession,
			ExternalID:      in.ExternalID,
			DurationSeconds: in.DurationSeconds,
			Region:          in.Region,
		})
		if err != nil {
			return nil, err
		}
		var reply bundleCredentialReply
		_ = json.Unmarshal(raw, &reply)
		return reply, nil

	case "vault_age_encrypt":
		if !hasScope(grant, "vault:read") {
			return nil, errors.New("missing vault:read scope")
		}
		var in struct {
			Identity  string `json:"identity"`
			Plaintext string `json:"plaintext"`
		}
		if err := json.Unmarshal(args, &in); err != nil || in.Plaintext == "" {
			return nil, errors.New("identity and plaintext are required")
		}
		records, err := a.client.Catalog(ctx)
		if err != nil {
			return nil, err
		}
		var pub string
		for _, r := range records {
			if r.Type == "ssh" && (in.Identity == "" || r.Name == in.Identity) {
				if pub != "" {
					return nil, errors.New("multiple SSH identities match; specify identity")
				}
				pub = r.PublicKey
			}
		}
		if pub == "" {
			return nil, errors.New("no matching SSH identity in catalog")
		}
		recip, err := ageio.ParseRecipient(pub)
		if err != nil {
			return nil, err
		}
		var out bytes.Buffer
		if err := ageio.Encrypt(&out, strings.NewReader(in.Plaintext), []age.Recipient{recip}, true); err != nil {
			return nil, err
		}
		return map[string]any{"ciphertext": out.String()}, nil

	case "vault_age_decrypt":
		if !hasScope(grant, "vault:request") {
			return nil, errors.New("missing vault:request scope")
		}
		var in struct {
			Session    string `json:"session"`
			RequestID  string `json:"request_id"`
			Identity   string `json:"identity"`
			Ciphertext string `json:"ciphertext"`
		}
		if err := json.Unmarshal(args, &in); err != nil || in.Ciphertext == "" {
			return nil, errors.New("ciphertext is required")
		}
		l, err := a.requireActiveMCPLease(ctx, grant.TokenID, in.RequestID, in.Session)
		if err != nil {
			return nil, err
		}
		ageID, err := l.findBundleAge(in.Identity)
		if err != nil {
			return nil, err
		}
		var plain bytes.Buffer
		if err := ageio.Decrypt(&plain, strings.NewReader(in.Ciphertext), func(header []byte) ([]byte, error) {
			return age.DecryptHeader(header, ageID)
		}); err != nil {
			return nil, err
		}
		return map[string]any{"plaintext": plain.String()}, nil

	case "vault_ssh_exec":
		if !hasScope(grant, "vault:request") {
			return nil, errors.New("missing vault:request scope")
		}
		var in struct {
			Session        string `json:"session"`
			RequestID      string `json:"request_id"`
			Identity       string `json:"identity"`
			Host           string `json:"host"`
			User           string `json:"user"`
			Command        string `json:"command"`
			Stdin          string `json:"stdin"`
			TimeoutSeconds int64  `json:"timeout_seconds"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, errors.New("invalid vault_ssh_exec arguments")
		}
		return a.execSSHProxy(ctx, grant, in.Session, in.RequestID, in.Identity, in.Host, in.User, in.Command, in.Stdin, in.TimeoutSeconds)

	case "vault_scp_upload":
		if !hasScope(grant, "vault:request") {
			return nil, errors.New("missing vault:request scope")
		}
		var in struct {
			Session       string `json:"session"`
			RequestID     string `json:"request_id"`
			Identity      string `json:"identity"`
			Host          string `json:"host"`
			User          string `json:"user"`
			RemotePath    string `json:"remote_path"`
			Mode          string `json:"mode"`
			ContentBase64 string `json:"content_base64"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, errors.New("invalid vault_scp_upload arguments")
		}
		return a.scpUploadSSHProxy(ctx, grant, in.Session, in.RequestID, in.Identity, in.Host, in.User, in.RemotePath, in.Mode, in.ContentBase64)

	case "vault_scp_download":
		if !hasScope(grant, "vault:request") {
			return nil, errors.New("missing vault:request scope")
		}
		var in struct {
			Session    string `json:"session"`
			RequestID  string `json:"request_id"`
			Identity   string `json:"identity"`
			Host       string `json:"host"`
			User       string `json:"user"`
			RemotePath string `json:"remote_path"`
		}
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, errors.New("invalid vault_scp_download arguments")
		}
		return a.scpDownloadSSHProxy(ctx, grant, in.Session, in.RequestID, in.Identity, in.Host, in.User, in.RemotePath)

	case "vault_api_request":
		if !hasScope(grant, "vault:request") {
			return nil, errors.New("missing vault:request scope")
		}
		var in struct {
			Session   string `json:"session"`
			RequestID string `json:"request_id"`
			Identity  string `json:"identity"`
			Provider  string `json:"provider"`
			Method    string `json:"method"`
			Path      string `json:"path"`
			Body      string `json:"body"`
		}
		if err := json.Unmarshal(args, &in); err != nil || in.Provider == "" || in.Method == "" || in.Path == "" {
			return nil, errors.New("provider, method, and path are required")
		}
		p, ok := provider.Builtins()[provider.Alias(in.Provider)]
		if !ok || p.HTTP == nil {
			return nil, errors.New("provider does not have a built-in HTTPS API profile")
		}
		u, err := url.Parse(in.Path)
		if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(in.Path, "/") || strings.HasPrefix(in.Path, "//") || u.Fragment != "" {
			return nil, errors.New("path must be relative to the provider origin")
		}
		l, err := a.requireActiveMCPLease(ctx, grant.TokenID, in.RequestID, in.Session)
		if err != nil {
			return nil, err
		}
		entry, err := l.findBundleCredentialEntry(vaultwire.BundleCredentialQuery{
			Identity:     in.Identity,
			IdentityType: p.Name,
		})
		if err != nil {
			return nil, err
		}
		httpReq, err := http.NewRequestWithContext(ctx, strings.ToUpper(in.Method), p.HTTP.Origin+in.Path, strings.NewReader(in.Body))
		if err != nil {
			return nil, err
		}
		if in.Body != "" {
			httpReq.Header.Set("Content-Type", "application/json")
		}
		httpReq.Header.Set("Accept", "application/json")
		httpReq.Header.Set("User-Agent", "grexie-vault-mcp")
		if err := p.Authorize(httpReq, *entry.creds); err != nil {
			return nil, err
		}
		hc := &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		res, err := hc.Do(httpReq)
		if err != nil {
			return nil, errors.New("provider API request failed")
		}
		defer res.Body.Close()
		bodyBytes, err := io.ReadAll(io.LimitReader(res.Body, 2*1024*1024))
		if err != nil {
			return nil, errors.New("failed to read provider API response")
		}
		return map[string]any{
			"status":      res.StatusCode,
			"contentType": res.Header.Get("Content-Type"),
			"body":        string(bodyBytes),
		}, nil

	default:
		return nil, fmt.Errorf("unknown tool: %s", name)
	}
}

func (a *Agent) submitMCPBundle(ctx context.Context, grant vaultwire.MCPGrant, items []vaultwire.RequestItem, reason, session string, durationSec, waitSec int64, renewOf string) (any, error) {
	reason = strings.TrimSpace(reason)
	if len(reason) < 8 || len(reason) > 1000 {
		return nil, errors.New("reason must be between 8 and 1000 characters")
	}
	if durationSec <= 0 {
		durationSec = 1800 // 30 minutes default for reusable credential bundles
	}
	if durationSec < 60 || durationSec > 172800 {
		return nil, errors.New("duration_seconds must be between 60 and 172800 (48h)")
	}
	if session == "" {
		session = "mcp-" + device.RandomID()[:12]
	}
	// Normalize item kinds / networks.
	normalized := make([]vaultwire.RequestItem, 0, len(items))
	for _, it := range items {
		it.IdentityType = provider.Alias(strings.TrimSpace(it.IdentityType))
		it.Network = strings.TrimSpace(it.Network)
		it.Identity = strings.TrimSpace(it.Identity)
		it.Kind = strings.TrimSpace(it.Kind)
		it.SSHHost = strings.TrimSpace(it.SSHHost)
		it.SSHUser = strings.TrimSpace(it.SSHUser)
		it.ProxyJump = strings.TrimSpace(it.ProxyJump)
		if it.Kind == "" {
			switch it.IdentityType {
			case "ssh":
				if it.SSHHost != "" {
					it.Kind = "ssh-proxy"
				} else {
					it.Kind = "ssh"
				}
			case "aws":
				if it.AWSMode == "" || it.AWSMode == "sts" {
					it.Kind = "aws-sts"
					it.AWSMode = "sts"
				} else {
					it.Kind = "credentials"
				}
			default:
				it.Kind = "credentials"
			}
		}
		if it.Kind == "aws-sts" && it.AWSMode == "" {
			it.AWSMode = "sts"
		}
		if err := vaultwire.ValidateRequestItem(it); err != nil {
			return nil, err
		}
		normalized = append(normalized, it)
	}

	q := vaultwire.Request{
		AgentID:      a.client.Config.Device.ID,
		Session:      session,
		Reason:       reason,
		Kind:         "bundle",
		Identity:     "",
		IdentityType: "bundle",
		Items:        normalized,
		RenewOf:      renewOf,
		ClientName:   grant.ClientName,
		Duration:     durationSec,
		Managed:      true,
	}
	pending, err := a.client.Submit(ctx, q)
	if err != nil {
		return nil, err
	}
	key, err := vaultwire.NewKey()
	if err != nil {
		a.client.CloseRequest(pending.Request.ID)
		return nil, err
	}
	receiver, err := vaultwire.Sign(a.client.Config.PrivateKey, "receiver", vaultwire.Receiver{
		RequestID:   pending.Request.ID,
		RequestHash: vaultwire.Digest(pending.Signed.Payload),
		PublicKey:   key.PublicKey().Bytes(),
		ExpiresAt:   pending.Request.ExpiresAt.Add(time.Duration(pending.Request.Duration) * time.Second),
	})
	if err != nil {
		a.client.CloseRequest(pending.Request.ID)
		return nil, err
	}
	if err := a.client.Call(ctx, "/api/v1/device/requests/"+pending.Request.ID+"/receiver", map[string]any{"receiver": receiver}, nil); err != nil {
		a.client.CloseRequest(pending.Request.ID)
		return nil, err
	}
	pending.Private = key.Bytes()
	pending.Receiver = &receiver

	a.mu.Lock()
	a.leases[pending.Request.ID] = &lease{
		pending:    pending,
		used:       map[string]time.Time{},
		mcpTokenID: grant.TokenID,
		stsClient:  a.stsClient,
	}
	if renewOf == "" {
		a.mcpSessions[grant.TokenID+"\x00"+pending.Request.Session] = pending.Request.ID
	}
	a.mu.Unlock()

	var wsURL string
	for _, it := range normalized {
		if it.Kind == "ssh-proxy" {
			wsURL = a.wsSSHProxyURL(pending.Request.Session, it.SSHHost)
			break
		}
	}

	if waitSec > 25 {
		waitSec = 25
	}
	if waitSec > 0 {
		deadline := time.Now().Add(time.Duration(waitSec) * time.Second)
		for time.Now().Before(deadline) {
			a.poll(ctx)
			a.mu.Lock()
			l := a.leases[pending.Request.ID]
			approved := l != nil && l.approval != nil
			var exp time.Time
			if approved {
				exp = l.approval.ExpiresAt
			}
			a.mu.Unlock()
			if approved {
				out := map[string]any{
					"status":    "approved",
					"requestId": pending.Request.ID,
					"session":   pending.Request.Session,
					"renewOf":   renewOf,
					"expiresAt": exp,
					"items":     normalized,
				}
				if wsURL != "" {
					out["wsProxyUrl"] = wsURL
				}
				return out, nil
			}
			if l == nil {
				return map[string]any{
					"status":    "declined_or_revoked",
					"requestId": pending.Request.ID,
					"session":   pending.Request.Session,
				}, nil
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
	}

	out := map[string]any{
		"status":      "pending_approval",
		"requestId":   pending.Request.ID,
		"session":     pending.Request.Session,
		"renewOf":     renewOf,
		"approvalUrl": a.client.Config.Server + "/app/#requests",
		"expiresAt":   pending.Request.ExpiresAt,
		"items":       normalized,
		"message":     fmt.Sprintf("Approval request %s (%d keys) sent to Vault. Approve with your passkey at %s/app/#requests, then call vault_lease_status or use the session.", pending.Request.ID, len(normalized), a.client.Config.Server),
	}
	if wsURL != "" {
		out["wsProxyUrl"] = wsURL
	}
	return out, nil
}

func (a *Agent) wsSSHProxyURL(session, host string) string {
	base := a.client.Config.Server
	if strings.HasPrefix(base, "https://") {
		base = "wss://" + strings.TrimPrefix(base, "https://")
	} else if strings.HasPrefix(base, "http://") {
		base = "ws://" + strings.TrimPrefix(base, "http://")
	}
	u := strings.TrimRight(base, "/") + "/mcp/ssh/ws?session=" + url.QueryEscape(session)
	if host != "" {
		u += "&host=" + url.QueryEscape(host)
	}
	return u
}

func (a *Agent) findMCPLease(tokenID, requestID, session string) (*lease, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if requestID != "" {
		l := a.leases[requestID]
		if l == nil || l.mcpTokenID != tokenID {
			return nil, errors.New("lease not found for this MCP client")
		}
		return l, nil
	}
	if session != "" {
		if id, ok := a.mcpSessions[tokenID+"\x00"+session]; ok {
			if l := a.leases[id]; l != nil && l.mcpTokenID == tokenID {
				return l, nil
			}
		}
		for _, l := range a.leases {
			if l.mcpTokenID == tokenID && l.pending.Request.Session == session {
				return l, nil
			}
		}
	}
	return nil, errors.New("supply session or request_id for an active lease")
}

func (a *Agent) requireActiveMCPLease(ctx context.Context, tokenID, requestID, session string) (*lease, error) {
	a.poll(ctx)
	l, err := a.findMCPLease(tokenID, requestID, session)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	approved := l.approval != nil && time.Now().Before(l.approval.ExpiresAt)
	reqID := l.pending.Request.ID
	a.mu.Unlock()
	if !approved {
		return nil, errors.New("lease is awaiting passkey approval or has expired")
	}
	state, err := a.client.Status(ctx, reqID)
	if err != nil || state.Status != "approved" || !time.Now().Before(state.ExpiresAt) {
		a.mu.Lock()
		a.drop(reqID)
		a.mu.Unlock()
		return nil, errors.New("lease is no longer active")
	}
	return l, nil
}

func mcpToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "vault_e2e_call",
			"description": "Execute any Vault MCP tool end-to-end encrypted directly between the client and the decrypting node (P-256 ECDH + AES-256-GCM to agentBoxPublic, reply signed by agentPublic and sealed to an ephemeral replyPublic) so central never sees arguments, SSH commands, SCP files, credentials, or outputs.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"sealed_request"},
				"properties": map[string]any{
					"sealed_request": map[string]any{"type": "object", "description": "vaultwire.Envelope sealing MCPE2ERequest to agentBoxPublic with context 'mcp-e2e-req:<tokenId>'."},
				},
			},
		},
		{
			"name":        "vault_list_identities",
			"description": "List public metadata of identities in the user's encrypted Vault catalog (names, types, addresses/public keys; never returns secrets).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"type": map[string]any{"type": "string", "description": "Optional identity type filter (ssh, aws, github, cloudflare, docker, ethereum, bitcoin, fortitude, login, credentials)."},
					"name": map[string]any{"type": "string", "description": "Optional exact identity name filter."},
				},
			},
		},
		{
			"name":        "vault_request_access",
			"description": "Request passkey-approved leased access to one or multiple keys grouped together in a single authorization request (e.g. AWS STS + GitHub + Cloudflare + SSH/age for 30 minutes). Triggers the user's usual mobile/tablet/browser passkey decryption.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"keys", "reason"},
				"properties": map[string]any{
					"keys": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type":     "object",
							"required": []string{"identityType"},
							"properties": map[string]any{
								"kind":         map[string]any{"type": "string", "enum": []string{"credentials", "aws-sts", "ssh", "ssh-proxy", "age"}, "description": "Access kind. Use 'ssh-proxy' when the decrypting node should open the SSH connection itself (no outbound SSH needed on caller)."},
								"identity":     map[string]any{"type": "string", "description": "Identity name (required if multiple identities of this type exist)."},
								"identityType": map[string]any{"type": "string", "description": "Identity type: aws, github, cloudflare, docker, ssh, login, or credentials."},
								"network":      map[string]any{"type": "string", "description": "Custom provider name when identityType is credentials."},
								"awsMode":      map[string]any{"type": "string", "enum": []string{"sts", "direct"}, "description": "For AWS: 'sts' (recommended, mints temporary STS credentials on the decrypting node) or 'direct'."},
								"roleArn":      map[string]any{"type": "string", "description": "Optional AWS IAM Role ARN to assume via STS AssumeRole."},
								"roleSession":  map[string]any{"type": "string", "description": "Optional AWS STS RoleSessionName."},
								"externalId":   map[string]any{"type": "string", "description": "Optional AWS STS ExternalId."},
								"sshHost":      map[string]any{"type": "string", "description": "For ssh-proxy: target host or ~/.ssh/config alias (e.g. 'node-1' or 'node-1.grexie.com'). Required for ssh-proxy."},
								"sshPort":      map[string]any{"type": "integer", "description": "For ssh-proxy: optional TCP port override (1-65535)."},
								"sshUser":      map[string]any{"type": "string", "description": "For ssh-proxy: optional SSH login username."},
								"sshCommand":   map[string]any{"type": "string", "description": "For ssh-proxy: optional exact command restriction. Omit to allow multiple commands or interactive shell on that host during the lease."},
								"proxyJump":         map[string]any{"type": "string", "description": "For ssh-proxy: optional jumphost chain override (e.g. 'bastion' or 'tim@bastion:22')."},
								"useSshConfig":      map[string]any{"type": "boolean", "description": "For ssh-proxy: resolve HostName, User, Port, ProxyJump, and HostKeyAlias from the decrypting node's ~/.ssh/config."},
								"sshAllowScp":       map[string]any{"type": "boolean", "description": "For ssh-proxy: authorize SCP/SFTP file transfers (vault_scp_upload, vault_scp_download, WebSocket sftp subsystem)."},
								"sshForwardTargets": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "For ssh-proxy: explicit host:port allowlist for SSH direct-tcpip port forwarding over WebSocket mode=forward (e.g. ['127.0.0.1:8080'])."},
							},
						},
					},
					"reason":           map[string]any{"type": "string", "description": "Clear justification shown on the user's phone/browser (8–1000 characters)."},
					"session":          map[string]any{"type": "string", "description": "Optional short session name (letters, digits, ., _, -)."},
					"duration_seconds": map[string]any{"type": "integer", "description": "Lease duration in seconds (60–172800; default 1800 = 30 minutes)."},
					"wait_seconds":     map[string]any{"type": "integer", "description": "Optional seconds to wait inline for passkey approval (0–25)."},
				},
			},
		},
		{
			"name":        "vault_renew_lease",
			"description": "Request a renewal on an existing lease with the same grouped keys. Sends a renewal prompt for passkey approval and seamlessly extends the session.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session":          map[string]any{"type": "string", "description": "Existing session name to renew."},
					"request_id":       map[string]any{"type": "string", "description": "Existing request ID to renew."},
					"reason":           map[string]any{"type": "string", "description": "Reason for extending the lease."},
					"duration_seconds": map[string]any{"type": "integer", "description": "New lease duration in seconds (60–172800)."},
					"wait_seconds":     map[string]any{"type": "integer", "description": "Optional seconds to wait inline for passkey approval (0–25)."},
				},
			},
		},
		{
			"name":        "vault_lease_status",
			"description": "Check pending/approved status and remaining time for leases created by this MCP connection.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session":    map[string]any{"type": "string"},
					"request_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "vault_revoke_lease",
			"description": "Immediately revoke an active or pending Vault lease.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session":    map[string]any{"type": "string"},
					"request_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "vault_get_aws_sts_credentials",
			"description": "Mint short-lived AWS STS temporary credentials (GetSessionToken or AssumeRole) on the decrypting node from an approved AWS lease. Long-lived IAM keys never leave the decrypting node.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session":          map[string]any{"type": "string"},
					"request_id":       map[string]any{"type": "string"},
					"identity":         map[string]any{"type": "string"},
					"role_arn":         map[string]any{"type": "string"},
					"role_session":     map[string]any{"type": "string"},
					"external_id":      map[string]any{"type": "string"},
					"duration_seconds": map[string]any{"type": "integer"},
					"region":           map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "vault_get_credential",
			"description": "Obtain a leased credential from an approved multi-key or single-key bundle lease. For AWS STS leases, returns temporary STS credentials.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session":          map[string]any{"type": "string"},
					"request_id":       map[string]any{"type": "string"},
					"identity":         map[string]any{"type": "string"},
					"identity_type":    map[string]any{"type": "string"},
					"network":          map[string]any{"type": "string"},
					"aws_mode":         map[string]any{"type": "string", "enum": []string{"sts", "direct"}},
					"role_arn":         map[string]any{"type": "string"},
					"role_session":     map[string]any{"type": "string"},
					"external_id":      map[string]any{"type": "string"},
					"duration_seconds": map[string]any{"type": "integer"},
					"region":           map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "vault_ssh_exec",
			"description": "Execute a non-interactive command over SSH directly from the decrypting node using an approved ssh-proxy lease (strict known_hosts verification, optional decrypting-node ~/.ssh/config & ProxyJump; private key never leaves the decrypting node; revoking the lease immediately kills the SSH connection). Waits for the command to exit (no PTY): do not run interactive TUIs like htop or vim—use a one-shot command (e.g. 'top -bn1', 'ps aux') or connect to wsProxyUrl (wss://<vault>/mcp/ssh/ws?mode=shell) for an interactive PTY.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"command"},
				"properties": map[string]any{
					"session":         map[string]any{"type": "string", "description": "Approved session name containing an ssh-proxy key."},
					"request_id":      map[string]any{"type": "string", "description": "Approved request ID (alternative to session)."},
					"identity":        map[string]any{"type": "string", "description": "Optional SSH identity name if multiple ssh-proxy entries exist."},
					"host":            map[string]any{"type": "string", "description": "Target SSH host matching the approved sshHost."},
					"user":            map[string]any{"type": "string", "description": "Optional login user (must match approved sshUser if pinned)."},
					"command":         map[string]any{"type": "string", "description": "Non-interactive command to execute on the remote host (must match approved sshCommand if pinned)."},
					"stdin":           map[string]any{"type": "string", "description": "Optional stdin text sent to the remote command."},
					"timeout_seconds": map[string]any{"type": "integer", "description": "Command timeout in seconds (1-300, default 30)."},
				},
			},
		},
		{
			"name":        "vault_scp_upload",
			"description": "Upload a file to a remote host over SCP directly from the decrypting node using an approved ssh-proxy lease with sshAllowScp: true.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"remote_path", "content_base64"},
				"properties": map[string]any{
					"session":        map[string]any{"type": "string"},
					"request_id":     map[string]any{"type": "string"},
					"identity":       map[string]any{"type": "string"},
					"host":           map[string]any{"type": "string"},
					"user":           map[string]any{"type": "string"},
					"remote_path":    map[string]any{"type": "string", "description": "Destination file path on the remote server."},
					"mode":           map[string]any{"type": "string", "description": "Optional 4-digit octal file permissions (default 0644)."},
					"content_base64": map[string]any{"type": "string", "description": "Base64-encoded file contents (up to 4 MiB)."},
				},
			},
		},
		{
			"name":        "vault_scp_download",
			"description": "Download a file from a remote host over SCP directly from the decrypting node using an approved ssh-proxy lease with sshAllowScp: true.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"remote_path"},
				"properties": map[string]any{
					"session":     map[string]any{"type": "string"},
					"request_id":  map[string]any{"type": "string"},
					"identity":    map[string]any{"type": "string"},
					"host":        map[string]any{"type": "string"},
					"user":        map[string]any{"type": "string"},
					"remote_path": map[string]any{"type": "string", "description": "Source file path on the remote server."},
				},
			},
		},
		{
			"name":        "vault_api_request",
			"description": "Execute an authenticated HTTPS API call (GitHub or Cloudflare) directly inside the decrypting node using an approved lease so the API token never leaves the node.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"provider", "method", "path"},
				"properties": map[string]any{
					"session":    map[string]any{"type": "string"},
					"request_id": map[string]any{"type": "string"},
					"identity":   map[string]any{"type": "string"},
					"provider":   map[string]any{"type": "string", "enum": []string{"github", "cloudflare"}},
					"method":     map[string]any{"type": "string", "enum": []string{"GET", "POST", "PUT", "PATCH", "DELETE"}},
					"path":       map[string]any{"type": "string"},
					"body":       map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "vault_age_encrypt",
			"description": "Encrypt text using a named SSH identity's public key from the catalog (no approval required).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"plaintext"},
				"properties": map[string]any{
					"identity":  map[string]any{"type": "string"},
					"plaintext": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "vault_age_decrypt",
			"description": "Decrypt an age-armored ciphertext using an approved age lease on the decrypting node.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"ciphertext"},
				"properties": map[string]any{
					"session":    map[string]any{"type": "string"},
					"request_id": map[string]any{"type": "string"},
					"identity":   map[string]any{"type": "string"},
					"ciphertext": map[string]any{"type": "string"},
				},
			},
		},
	}
}

// Keep unused imports check clean if needed.
var _ = base64.RawURLEncoding
