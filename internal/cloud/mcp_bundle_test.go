package cloud

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/grexie/vault/internal/awssts"
	"github.com/grexie/vault/internal/cloudstore"
	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/deviceagent"
	"github.com/grexie/vault/internal/identity"
	"github.com/grexie/vault/internal/vaultwire"
	"golang.org/x/crypto/ssh"
)

func TestMCPOAuthTunnelGroupedBundleRenewalSTSAndKeyExport(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	backend := cloudstore.NewMemory()
	store, err := cloudstore.New(backend, random(32))
	if err != nil {
		t.Fatal(err)
	}

	// Build mock AWS STS server to verify STS temporary credentials minting on the decrypting node.
	stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`
<GetSessionTokenResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetSessionTokenResult>
    <Credentials>
      <AccessKeyId>ASIAVAULTMCPE2E000001</AccessKeyId>
      <SecretAccessKey>tempStsSecretKeyExampleValue1234567890</SecretAccessKey>
      <SessionToken>AQoDYXdzVAULTMCPTOKEN</SessionToken>
      <Expiration>2027-01-01T00:00:00Z</Expiration>
    </Credentials>
  </GetSessionTokenResult>
</GetSessionTokenResponse>`))
	}))
	defer stsSrv.Close()

	var srv *httptest.Server
	var cloudSrv *Server
	// Create listener first via httptest.NewUnstartedServer so cloud.Config.Origin matches its URL.
	unstarted := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudSrv.Handler().ServeHTTP(w, r)
	}))
	unstarted.Start()
	srv = unstarted
	defer srv.Close()

	origin := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	cloudSrv, err = New(ctx, Config{Origin: origin, Development: true, Version: "test"}, store, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Setup user + browser session + owner P-256 signing/box keys.
	ownerKey, _ := vaultwire.NewKey()
	boxKey, _ := vaultwire.NewKey()
	user := User{ID: random(32), Name: "Tim"}
	if err := store.Put(ctx, "users", user.key(), 0, user, nil); err != nil {
		t.Fatal(err)
	}
	sess := Session{UserID: user.key(), Wrap: random(32), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	cookieVal := token()
	if err := store.Put(ctx, "sessions", hash(cookieVal), 0, sess, &sess.ExpiresAt); err != nil {
		t.Fatal(err)
	}

	browserCall := func(method, path string, input any) *httptest.ResponseRecorder {
		t.Helper()
		var body *bytes.Reader
		if input != nil {
			raw, _ := json.Marshal(input)
			body = bytes.NewReader(raw)
		} else {
			body = bytes.NewReader(nil)
		}
		r := httptest.NewRequest(method, origin+path, body)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: cloudSrv.cookie, Value: cookieVal})
		w := httptest.NewRecorder()
		cloudSrv.Handler().ServeHTTP(w, r)
		return w
	}

	ticket := func(purpose string) string {
		v := token()
		exp := time.Now().Add(2 * time.Minute)
		_ = store.Put(ctx, "verifications", hash(v), 0, verification{UserID: user.key(), Purpose: purpose}, &exp)
		return v
	}

	// 1. Pair a dedicated decrypting node (role: "agent").
	agentCfg, err := device.NewConfig(srv.URL, "Sentinel Decrypting Node")
	if err != nil {
		t.Fatal(err)
	}
	agentCfg.Device.Role = "agent"
	agentClient := device.New(agentCfg)
	if _, err := agentClient.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	pairing := vaultwire.Pairing{
		DeviceID:       agentCfg.Device.ID,
		OwnerID:        user.key(),
		OwnerPublic:    ownerKey.PublicKey().Bytes(),
		OwnerBoxPublic: boxKey.PublicKey().Bytes(),
	}
	pairMeta, _ := json.Marshal(struct {
		DeviceID       string `json:"deviceId"`
		OwnerID        string `json:"ownerId"`
		OwnerPublic    []byte `json:"ownerPublic"`
		OwnerBoxPublic []byte `json:"ownerBoxPublic"`
	}{pairing.DeviceID, pairing.OwnerID, pairing.OwnerPublic, pairing.OwnerBoxPublic})
	pairing.MAC = vaultwire.PairMAC(agentCfg.PairingSecret, pairMeta)
	pairPlain, _ := json.Marshal(pairing)
	pairBox, _ := vaultwire.Seal(agentCfg.Device.BoxPublic, "pair:"+agentCfg.Device.ID, pairPlain)
	if w := browserCall("POST", "/api/v1/devices/pair", map[string]any{
		"deviceId":     agentCfg.Device.ID,
		"pairingHash":  vaultwire.Digest(agentCfg.PairingSecret),
		"box":          pairBox,
		"verification": ticket("pair:" + agentCfg.Device.ID),
	}); w.Code != 200 {
		t.Fatalf("pair agent failed: %d %s", w.Code, w.Body.String())
	}
	if err := agentClient.FinishPair(ctx); err != nil {
		t.Fatal(err)
	}

	// Publish encrypted public catalog for the agent (AWS + GitHub + SSH identities).
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	sshBlock, _ := ssh.MarshalPrivateKey(edPriv, "deploy")
	sshPEM := pem.EncodeToMemory(sshBlock)
	sshRec, err := identity.Import("work-ssh", "ssh", "", sshPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	awsRec, err := identity.Import("aws2026", "aws", "aws", []byte(`{"provider":"aws","fields":{"accessKeyId":"AKIAEXAMPLE00000001","secretAccessKey":"long-lived-secret-never-leaves-node","region":"eu-west-1"}}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	ghRec, err := identity.Import("github", "github", "github", []byte(`{"provider":"github","fields":{"token":"ghp_fixture_token_123456","host":"github.com"}}`), nil)
	if err != nil {
		t.Fatal(err)
	}

	pubCatalog := device.PublicCatalog{
		OwnerID: user.key(),
		Identities: []identity.Record{
			{ID: sshRec.ID, Name: sshRec.Name, Type: sshRec.Type, PublicKey: sshRec.PublicKey, Address: sshRec.Address},
			{ID: awsRec.ID, Name: awsRec.Name, Type: awsRec.Type, Network: awsRec.Network, PublicKey: awsRec.PublicKey, Address: awsRec.Address},
			{ID: ghRec.ID, Name: ghRec.Name, Type: ghRec.Type, Network: ghRec.Network, PublicKey: ghRec.PublicKey, Address: ghRec.Address},
		},
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	signedCat, _ := vaultwire.Sign(ownerKey.Bytes(), "catalog", pubCatalog)
	catRaw, _ := json.Marshal(signedCat)
	catBox, _ := vaultwire.Seal(agentCfg.Device.BoxPublic, "catalog:"+agentCfg.Device.ID, catRaw)
	if w := browserCall("POST", "/api/v1/catalog", map[string]any{"deviceId": agentCfg.Device.ID, "box": catBox}); w.Code != 200 {
		t.Fatalf("publish catalog failed: %d %s", w.Code, w.Body.String())
	}

	// Start the decrypting node with custom STS HTTP transport pointing at our mock STS server.
	agent := deviceagent.New(agentClient)
	agent.SetSTSClient(&awssts.Client{
		HTTP: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				u, _ := url.Parse(stsSrv.URL)
				req2 := req.Clone(req.Context())
				req2.URL.Scheme = u.Scheme
				req2.URL.Host = u.Host
				return stsSrv.Client().Transport.RoundTrip(req2)
			}),
		},
	})
	go agent.Run(ctx)

	// Wait until agent tunnel connects to central.
	deadline := time.Now().Add(5 * time.Second)
	for !cloudSrv.tunnels.IsOnline(user.key(), agentCfg.Device.ID) {
		if time.Now().After(deadline) {
			t.Fatal("decrypting node tunnel did not connect to central")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 2. Test OAuth 2.1 Discovery + Dynamic Client Registration.
	res, err := http.Get(srv.URL + "/.well-known/oauth-protected-resource")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("protected resource metadata failed: %v", err)
	}
	res.Body.Close()

	// Reject javascript: redirect URI.
	badReg, _ := http.Post(srv.URL+"/oauth/register", "application/json", strings.NewReader(`{"client_name":"Bad","redirect_uris":["javascript:alert(1)"]}`))
	if badReg.StatusCode != 400 {
		t.Fatalf("expected 400 for javascript redirect_uri, got %d", badReg.StatusCode)
	}
	badReg.Body.Close()

	regResp, err := http.Post(srv.URL+"/oauth/register", "application/json", strings.NewReader(`{"client_name":"Claude Code","redirect_uris":["http://127.0.0.1:43210/cb"]}`))
	if err != nil || regResp.StatusCode != 201 {
		t.Fatalf("oauth register failed: %v", err)
	}
	var regData struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(regResp.Body).Decode(&regData)
	regResp.Body.Close()

	// 3. Browser Passkey OAuth 2.1 authorization with owner-signed MCPGrant.
	verifier := "pkce-verifier-secret-value-for-grexie-vault-mcp-test-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	tokenID := device.RandomID()
	grant := vaultwire.MCPGrant{
		TokenID:    tokenID,
		OwnerID:    user.key(),
		ClientID:   regData.ClientID,
		ClientName: "Claude Code",
		AgentID:    agentCfg.Device.ID,
		Scopes:     []string{"vault:read", "vault:request", "vault:renew"},
		IssuedAt:   time.Now().UTC(),
		ExpiresAt:  time.Now().UTC().Add(24 * time.Hour),
	}
	signedGrant, err := vaultwire.Sign(ownerKey.Bytes(), "mcp-grant", grant)
	if err != nil {
		t.Fatal(err)
	}
	authW := browserCall("POST", "/api/v1/oauth/authorize/finish", map[string]any{
		"clientId":            regData.ClientID,
		"clientName":          "Claude Code",
		"redirectUri":         "http://127.0.0.1:43210/cb",
		"state":               "xyz123",
		"codeChallenge":       challenge,
		"codeChallengeMethod": "S256",
		"agentId":             agentCfg.Device.ID,
		"tokenId":             tokenID,
		"scopes":              grant.Scopes,
		"grant":               signedGrant,
		"verification":        ticket("mcp-oauth:" + tokenID),
	})
	if authW.Code != 200 {
		t.Fatalf("oauth authorize finish failed: %d %s", authW.Code, authW.Body.String())
	}
	var authOut struct {
		RedirectURL string `json:"redirectUrl"`
	}
	_ = json.Unmarshal(authW.Body.Bytes(), &authOut)
	parsedRedir, _ := url.Parse(authOut.RedirectURL)
	authCode := parsedRedir.Query().Get("code")
	if authCode == "" || parsedRedir.Query().Get("state") != "xyz123" {
		t.Fatalf("unexpected redirect URL: %s", authOut.RedirectURL)
	}

	// Exchange authorization code + PKCE verifier for Bearer token.
	tokBody, _ := json.Marshal(map[string]string{
		"grant_type":    "authorization_code",
		"code":          authCode,
		"code_verifier": verifier,
		"redirect_uri":  "http://127.0.0.1:43210/cb",
		"client_id":     regData.ClientID,
	})
	tokResp, err := http.Post(srv.URL+"/oauth/token", "application/json", bytes.NewReader(tokBody))
	if err != nil || tokResp.StatusCode != 200 {
		t.Fatalf("oauth token exchange failed: %v", err)
	}
	var tokOut struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokOut)
	tokResp.Body.Close()
	if !strings.HasPrefix(tokOut.AccessToken, "gxv_") {
		t.Fatalf("unexpected access token: %q", tokOut.AccessToken)
	}

	// Code replay must fail.
	replayResp, _ := http.Post(srv.URL+"/oauth/token", "application/json", bytes.NewReader(tokBody))
	if replayResp.StatusCode != 400 {
		t.Fatalf("expected 400 on auth code replay, got %d", replayResp.StatusCode)
	}
	replayResp.Body.Close()

	// Unauthenticated POST /mcp must return 401 with WWW-Authenticate resource_metadata.
	unauthReq, _ := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	unauthRes, _ := http.DefaultClient.Do(unauthReq)
	if unauthRes.StatusCode != 401 || !strings.Contains(unauthRes.Header.Get("WWW-Authenticate"), "/.well-known/oauth-protected-resource") {
		t.Fatalf("expected 401 with resource_metadata, got %d %q", unauthRes.StatusCode, unauthRes.Header.Get("WWW-Authenticate"))
	}
	unauthRes.Body.Close()

	mcpCall := func(method string, params any) map[string]any {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  method,
			"params":  params,
		})
		req, _ := http.NewRequest("POST", srv.URL+"/mcp", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+tokOut.AccessToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mcp call %s failed: %v", method, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("mcp call %s HTTP %d", method, resp.StatusCode)
		}
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 4. Call vault_list_identities over public /mcp -> tunnel -> decrypting node!
	listRes := mcpCall("tools/call", map[string]any{"name": "vault_list_identities", "arguments": map[string]any{}})
	resultObj := listRes["result"].(map[string]any)
	structured := resultObj["structuredContent"].(map[string]any)
	idents := structured["identities"].([]any)
	if len(idents) != 3 {
		t.Fatalf("expected 3 catalog identities, got %d", len(idents))
	}

	// 5. Request grouped multi-key bundle (AWS STS + GitHub + SSH) in ONE authorization request!
	reqRes := mcpCall("tools/call", map[string]any{
		"name": "vault_request_access",
		"arguments": map[string]any{
			"session":          "deploy-bundle",
			"reason":           "Deploy release with AWS STS, GitHub, and SSH",
			"duration_seconds": 1800,
			"keys": []map[string]any{
				{"kind": "aws-sts", "identity": "aws2026", "identityType": "aws", "awsMode": "sts"},
				{"kind": "credentials", "identity": "github", "identityType": "github"},
				{"kind": "ssh", "identity": "work-ssh", "identityType": "ssh"},
			},
		},
	})
	reqStruct := reqRes["result"].(map[string]any)["structuredContent"].(map[string]any)
	reqID := reqStruct["requestId"].(string)
	if reqStruct["status"] != "pending_approval" {
		t.Fatalf("expected pending_approval, got %v", reqStruct["status"])
	}

	// Helper simulating browser passkey decryption & multi-key bundle approval.
	approveBundleInBrowser := func(targetReqID string) {
		t.Helper()
		listW := browserCall("GET", "/api/v1/requests", nil)
		if listW.Code != 200 {
			t.Fatalf("list requests failed: %d", listW.Code)
		}
		var listed struct {
			Requests []vaultwire.RequestState `json:"requests"`
		}
		_ = json.Unmarshal(listW.Body.Bytes(), &listed)
		var st *vaultwire.RequestState
		for i := range listed.Requests {
			if listed.Requests[i].ID == targetReqID {
				st = &listed.Requests[i]
				break
			}
		}
		if st == nil || st.Receiver == nil {
			t.Fatalf("pending request %s missing receiver", targetReqID)
		}
		var recv vaultwire.Receiver
		if err := vaultwire.Verify(agentCfg.Device.PublicKey, "receiver", *st.Receiver, &recv); err != nil {
			t.Fatalf("receiver verify failed: %v", err)
		}
		var spec vaultwire.Request
		_ = json.Unmarshal(st.Signed.Payload, &spec)
		exp := time.Now().UTC().Add(time.Duration(spec.Duration) * time.Second)
		reqHash := vaultwire.Digest(st.Signed.Payload)
		recvHash := vaultwire.Digest(st.Receiver.Payload)
		approval := vaultwire.Approval{
			RequestID:       spec.ID,
			RequestHash:     reqHash,
			ReceiverHash:    recvHash,
			IdentityID:      "bundle",
			IdentityType:    "bundle",
			ExpiresAt:       exp,
			RequesterPublic: agentCfg.Device.PublicKey,
			Items: []vaultwire.ApprovalItem{
				{Kind: "aws-sts", Identity: awsRec.Name, IdentityID: awsRec.ID, IdentityType: awsRec.Type, Network: awsRec.Network, PublicKey: awsRec.PublicKey, Secret: awsRec.Secret, AWSMode: "sts"},
				{Kind: "credentials", Identity: ghRec.Name, IdentityID: ghRec.ID, IdentityType: ghRec.Type, Network: ghRec.Network, PublicKey: ghRec.PublicKey, Secret: ghRec.Secret},
				{Kind: "ssh", Identity: sshRec.Name, IdentityID: sshRec.ID, IdentityType: sshRec.Type, PublicKey: sshRec.PublicKey, Secret: sshRec.Secret},
			},
		}
		signedApproval, _ := vaultwire.Sign(ownerKey.Bytes(), "approval", approval)
		appPlain, _ := json.Marshal(signedApproval)
		box, _ := vaultwire.Seal(recv.PublicKey, "approval:"+spec.ID, appPlain)
		authz, _ := vaultwire.Sign(ownerKey.Bytes(), "authorization", vaultwire.Authorization{
			RequestID:    spec.ID,
			RequestHash:  reqHash,
			ReceiverHash: recvHash,
			AgentPublic:  agentCfg.Device.PublicKey,
			PublicKey:    sshRec.PublicKey,
			ExpiresAt:    exp,
		})
		w := browserCall("POST", "/api/v1/requests/"+spec.ID+"/approve", map[string]any{
			"box":           box,
			"verification":  ticket("approve:" + spec.ID),
			"authorization": authz,
			"vaultVersion":  0,
		})
		if w.Code != 200 {
			t.Fatalf("approve bundle failed: %d %s", w.Code, w.Body.String())
		}
	}

	approveBundleInBrowser(reqID)

	// 6. Mint AWS STS temporary credentials from the active grouped lease!
	stsRes := mcpCall("tools/call", map[string]any{
		"name": "vault_get_aws_sts_credentials",
		"arguments": map[string]any{
			"session":  "deploy-bundle",
			"identity": "aws2026",
		},
	})
	stsStruct := stsRes["result"].(map[string]any)["structuredContent"].(map[string]any)
	stsObj := stsStruct["sts"].(map[string]any)
	if stsObj["accessKeyId"] != "ASIAVAULTMCPE2E000001" {
		t.Fatalf("unexpected STS credentials: %+v", stsObj)
	}

	// Attempting to downgrade STS-only AWS lease to direct IAM keys MUST FAIL!
	downgradeRes := mcpCall("tools/call", map[string]any{
		"name": "vault_get_credential",
		"arguments": map[string]any{
			"session":       "deploy-bundle",
			"identity":      "aws2026",
			"identity_type": "aws",
			"aws_mode":      "direct",
		},
	})
	if downgradeRes["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected error attempting to downgrade STS-only lease to direct IAM keys: %+v", downgradeRes)
	}

	// Reusing the SAME lease multiple times for GitHub works without re-prompting!
	for i := 0; i < 2; i++ {
		ghRes := mcpCall("tools/call", map[string]any{
			"name": "vault_get_credential",
			"arguments": map[string]any{
				"session":       "deploy-bundle",
				"identity":      "github",
				"identity_type": "github",
			},
		})
		ghCreds := ghRes["result"].(map[string]any)["structuredContent"].(map[string]any)["credentials"].(map[string]any)
		fields := ghCreds["fields"].(map[string]any)
		if fields["token"] != "ghp_fixture_token_123456" {
			t.Fatalf("unexpected github token on call %d: %+v", i, fields)
		}
	}

	// 7. Request renewal on the active lease!
	renewRes := mcpCall("tools/call", map[string]any{
		"name": "vault_renew_lease",
		"arguments": map[string]any{
			"session":          "deploy-bundle",
			"reason":           "Need 30 more minutes to verify rollout",
			"duration_seconds": 1800,
		},
	})
	renewStruct := renewRes["result"].(map[string]any)["structuredContent"].(map[string]any)
	renewID := renewStruct["requestId"].(string)
	if renewStruct["renewOf"] != reqID {
		t.Fatalf("expected renewOf=%s, got %v", reqID, renewStruct["renewOf"])
	}
	approveBundleInBrowser(renewID)

	// Verify renewed session continues working seamlessly!
	stsAfterRenew := mcpCall("tools/call", map[string]any{
		"name": "vault_get_aws_sts_credentials",
		"arguments": map[string]any{
			"session":  "deploy-bundle",
			"identity": "aws2026",
		},
	})
	if stsAfterRenew["result"].(map[string]any)["isError"] == true {
		t.Fatalf("STS after renewal failed: %+v", stsAfterRenew)
	}

	// 8. Test Passkey-verified private key export endpoint (single-use + purpose-bound).
	if w := browserCall("POST", "/api/v1/identities/export-verify", map[string]any{
		"identityId":   awsRec.ID,
		"verification": ticket("export:wrong-id"),
	}); w.Code != 403 {
		t.Fatalf("expected 403 for wrong export purpose, got %d", w.Code)
	}
	exportTicket := ticket("export:" + awsRec.ID)
	if w := browserCall("POST", "/api/v1/identities/export-verify", map[string]any{
		"identityId":   awsRec.ID,
		"verification": exportTicket,
	}); w.Code != 200 {
		t.Fatalf("expected 200 for valid export passkey verification, got %d %s", w.Code, w.Body.String())
	}
	if w := browserCall("POST", "/api/v1/identities/export-verify", map[string]any{
		"identityId":   awsRec.ID,
		"verification": exportTicket,
	}); w.Code != 403 {
		t.Fatalf("expected 403 on export verification replay, got %d", w.Code)
	}

	// 9. Verify forged MCPGrant is rejected directly by decrypting node.
	attackerKey, _ := vaultwire.NewKey()
	forgedGrant, _ := vaultwire.Sign(attackerKey.Bytes(), "mcp-grant", grant)
	_, forgedStatus := agent.HandleMCP(ctx, &forgedGrant, []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if forgedStatus != http.StatusUnauthorized {
		t.Fatalf("expected 401 for forged MCPGrant, got %d", forgedStatus)
	}

	// 10. Revoke MCP client in Settings -> central rejects token immediately!
	if w := browserCall("POST", "/api/v1/mcp/tokens/"+tokenID+"/revoke", map[string]any{}); w.Code != 200 {
		t.Fatalf("revoke MCP token failed: %d %s", w.Code, w.Body.String())
	}
	revokedReq, _ := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	revokedReq.Header.Set("Authorization", "Bearer "+tokOut.AccessToken)
	revokedRes, _ := http.DefaultClient.Do(revokedReq)
	if revokedRes.StatusCode != 401 {
		t.Fatalf("expected 401 after MCP token revocation, got %d", revokedRes.StatusCode)
	}
	revokedRes.Body.Close()
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
