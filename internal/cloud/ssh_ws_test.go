package cloud

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/grexie/vault/internal/cloudstore"
	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/deviceagent"
	"github.com/grexie/vault/internal/identity"
	"github.com/grexie/vault/internal/vaultwire"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

func startLocalSSHFixture(t *testing.T, allowedPub ssh.PublicKey, allowForward bool, execFn func(cmd string, ch ssh.Channel)) (string, ssh.PublicKey, func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(pub.Marshal(), allowedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				sconn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					switch newCh.ChannelType() {
					case "direct-tcpip":
						if !allowForward {
							_ = newCh.Reject(ssh.Prohibited, "no forwarding")
							continue
						}
						var d struct {
							DestAddr   string
							DestPort   uint32
							OriginAddr string
							OriginPort uint32
						}
						if ssh.Unmarshal(newCh.ExtraData(), &d) != nil {
							_ = newCh.Reject(ssh.ConnectionFailed, "bad payload")
							continue
						}
						target, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", d.DestAddr, d.DestPort), 5*time.Second)
						if err != nil {
							_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
							continue
						}
						ch, r, err := newCh.Accept()
						if err != nil {
							_ = target.Close()
							continue
						}
						go ssh.DiscardRequests(r)
						go func() {
							defer target.Close()
							defer ch.Close()
							go io.Copy(target, ch)
							_, _ = io.Copy(ch, target)
						}()
					case "session":
						ch, r, err := newCh.Accept()
						if err != nil {
							continue
						}
						go func() {
							defer ch.Close()
							for req := range r {
								if req.Type == "exec" {
									var p struct{ Cmd string }
									_ = ssh.Unmarshal(req.Payload, &p)
									_ = req.Reply(true, nil)
									if execFn != nil {
										execFn(p.Cmd, ch)
									}
									return
								}
								_ = req.Reply(false, nil)
							}
						}()
					default:
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), hostSigner.PublicKey(), func() { _ = ln.Close() }
}

func sshExitCode(ch ssh.Channel, code uint32) {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, code)
	_, _ = ch.SendRequest("exit-status", false, b)
}

func TestMCPSSHProxyWebSocketProxyJumpScopeAndRevocationKill(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	backend := cloudstore.NewMemory()
	store, err := cloudstore.New(backend, random(32))
	if err != nil {
		t.Fatal(err)
	}

	var cloudSrv *Server
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudSrv.Handler().ServeHTTP(w, r)
	}))
	srv.Start()
	defer srv.Close()

	origin := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	cloudSrv, err = New(ctx, Config{Origin: origin, Development: true, Version: "test"}, store, nil)
	if err != nil {
		t.Fatal(err)
	}

	ownerKey, _ := vaultwire.NewKey()
	boxKey, _ := vaultwire.NewKey()
	user := User{ID: random(32), Name: "Tim"}
	_ = store.Put(ctx, "users", user.key(), 0, user, nil)
	sess := Session{UserID: user.key(), Wrap: random(32), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	cookieVal := token()
	_ = store.Put(ctx, "sessions", hash(cookieVal), 0, sess, &sess.ExpiresAt)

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

	// Generate SSH identity and spin up real jumphost + target SSH servers.
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	sshBlock, _ := ssh.MarshalPrivateKey(edPriv, "timothy@behrsin.org")
	sshPEM := pem.EncodeToMemory(sshBlock)
	sshRec, err := identity.Import("timothy@behrsin.org", "ssh", "", sshPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, _ := ssh.NewSignerFromKey(edPriv)

	jumpAddr, jumpHostKey, closeJump := startLocalSSHFixture(t, clientSigner.PublicKey(), true, nil)
	defer closeJump()

	// Spin up a local TCP echo service behind target to test SSH direct-tcpip port forwarding!
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	echoAddr := echoLn.Addr().String()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				_, _ = io.Copy(nc, nc)
			}(c)
		}
	}()

	sleepStarted := make(chan struct{}, 2)
	sleepKilled := make(chan struct{}, 2)
	scpFiles := map[string][]byte{}
	targetAddr, targetHostKey, closeTarget := startLocalSSHFixture(t, clientSigner.PublicKey(), true, func(cmd string, ch ssh.Channel) {
		switch {
		case cmd == "docker ps":
			_, _ = ch.Write([]byte("CONTAINER_ID  grexie-vault\n"))
			sshExitCode(ch, 0)
		case cmd == "echo-stdin":
			inBytes, _ := io.ReadAll(ch)
			_, _ = ch.Write(append([]byte("ECHO:"), inBytes...))
			sshExitCode(ch, 0)
		case cmd == "sleep-forever":
			sleepStarted <- struct{}{}
			buf := make([]byte, 16)
			for {
				if _, err := ch.Read(buf); err != nil {
					sleepKilled <- struct{}{}
					return
				}
			}
		case cmd == "hang-forever":
			// Simulates an interactive TUI like htop that ignores stdin EOF and blocks until the connection is killed.
			t := time.NewTimer(10 * time.Second)
			defer t.Stop()
			<-t.C
			return
		case strings.HasPrefix(cmd, "scp -t -- "):
			// Minimal SCP sink fixture.
			_, _ = ch.Write([]byte{0})
			var hdr strings.Builder
			b := make([]byte, 1)
			for {
				if _, err := ch.Read(b); err != nil {
					return
				}
				if b[0] == '\n' {
					break
				}
				hdr.WriteByte(b[0])
			}
			parts := strings.SplitN(hdr.String(), " ", 3)
			var size int
			_, _ = fmt.Sscanf(parts[1], "%d", &size)
			_, _ = ch.Write([]byte{0})
			data := make([]byte, size)
			_, _ = io.ReadFull(ch, data)
			_, _ = io.ReadFull(ch, b) // trailing 0
			scpFiles[parts[2]] = data
			_, _ = ch.Write([]byte{0})
			sshExitCode(ch, 0)
		case strings.HasPrefix(cmd, "scp -f -- "):
			// Minimal SCP source fixture.
			b := make([]byte, 1)
			_, _ = io.ReadFull(ch, b)
			data := scpFiles["demo.txt"]
			_, _ = fmt.Fprintf(ch, "C0644 %d demo.txt\n", len(data))
			_, _ = io.ReadFull(ch, b)
			_, _ = ch.Write(data)
			_, _ = ch.Write([]byte{0})
			_, _ = io.ReadFull(ch, b)
			sshExitCode(ch, 0)
		default:
			sshExitCode(ch, 1)
		}
	})
	defer closeTarget()

	_, jumpPort, _ := net.SplitHostPort(jumpAddr)
	_, targetPort, _ := net.SplitHostPort(targetAddr)
	tmpDir := t.TempDir()
	khPath := filepath.Join(tmpDir, "known_hosts")
	khData := strings.Join([]string{
		knownhosts.Line([]string{knownhosts.Normalize(jumpAddr)}, jumpHostKey),
		knownhosts.Line([]string{knownhosts.Normalize("node-1-aws:" + targetPort)}, targetHostKey),
	}, "\n") + "\n"
	_ = os.WriteFile(khPath, []byte(khData), 0600)

	sshCfgPath := filepath.Join(tmpDir, "config")
	sshCfgData := fmt.Sprintf(`
Host bastion
  HostName 127.0.0.1
  Port %s
  User tim

Host node-1
  HostName 127.0.0.1
  Port %s
  User tim
  ProxyJump bastion
  HostKeyAlias node-1-aws
`, jumpPort, targetPort)
	_ = os.WriteFile(sshCfgPath, []byte(sshCfgData), 0600)

	// Pair decrypting node (agent) and start tunnel.
	agentCfg, _ := device.NewConfig(srv.URL, "Sentinel Decrypting Node")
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
		t.Fatalf("pair failed: %d %s", w.Code, w.Body.String())
	}
	if err := agentClient.FinishPair(ctx); err != nil {
		t.Fatal(err)
	}

	agent := deviceagent.New(agentClient)
	agent.SetSSHProxyConfig(sshCfgPath, []string{khPath})
	go agent.Run(ctx)

	deadline := time.Now().Add(5 * time.Second)
	for !cloudSrv.tunnels.IsOnline(user.key(), agentCfg.Device.ID) {
		if time.Now().After(deadline) {
			t.Fatal("agent tunnel did not connect")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Mint OAuth 2.1 MCP token for Grokbot bound to the decrypting node.
	verifier := "grokbot-pkce-verifier-0123456789abcdef0123456789abcdef"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	tokenID := device.RandomID()
	grant := vaultwire.MCPGrant{
		TokenID:        tokenID,
		OwnerID:        user.key(),
		ClientID:       "grokbot",
		ClientName:     "Grokbot",
		AgentID:        agentCfg.Device.ID,
		AgentPublic:    agentCfg.Device.PublicKey,
		AgentBoxPublic: agentCfg.Device.BoxPublic,
		Scopes:         []string{"vault:read", "vault:request", "vault:renew"},
		IssuedAt:       time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(time.Hour),
	}
	signedGrant, _ := vaultwire.Sign(ownerKey.Bytes(), "mcp-grant", grant)
	authW := browserCall("POST", "/api/v1/oauth/authorize/finish", map[string]any{
		"clientId":            "grokbot",
		"clientName":          "Grokbot",
		"redirectUri":         "http://127.0.0.1:43211/cb",
		"codeChallenge":       challenge,
		"codeChallengeMethod": "S256",
		"agentId":             agentCfg.Device.ID,
		"tokenId":             tokenID,
		"scopes":              grant.Scopes,
		"grant":               signedGrant,
		"verification":        ticket("mcp-oauth:" + tokenID),
	})
	if authW.Code != 200 {
		t.Fatalf("oauth authorize failed: %d %s", authW.Code, authW.Body.String())
	}
	var authOut struct{ RedirectURL string `json:"redirectUrl"` }
	_ = json.Unmarshal(authW.Body.Bytes(), &authOut)
	u, _ := url.Parse(authOut.RedirectURL)
	tokBody, _ := json.Marshal(map[string]string{
		"grant_type":    "authorization_code",
		"code":          u.Query().Get("code"),
		"code_verifier": verifier,
		"redirect_uri":  "http://127.0.0.1:43211/cb",
		"client_id":     "grokbot",
	})
	tokRes, err := http.Post(srv.URL+"/oauth/token", "application/json", bytes.NewReader(tokBody))
	if err != nil || tokRes.StatusCode != 200 {
		t.Fatalf("oauth token failed: %v", err)
	}
	var tokOut struct {
		AccessToken    string `json:"access_token"`
		TokenID        string `json:"token_id"`
		AgentPublic    string `json:"agent_public"`
		AgentBoxPublic string `json:"agent_box_public"`
	}
	_ = json.NewDecoder(tokRes.Body).Decode(&tokOut)
	tokRes.Body.Close()
	if tokOut.TokenID != tokenID {
		t.Fatalf("expected token_id %q from /oauth/token, got %q", tokenID, tokOut.TokenID)
	}
	if tokOut.AgentPublic != base64.StdEncoding.EncodeToString(agentCfg.Device.PublicKey) || tokOut.AgentBoxPublic != base64.StdEncoding.EncodeToString(agentCfg.Device.BoxPublic) {
		t.Fatalf("expected pinned agent_public and agent_box_public from /oauth/token")
	}

	mcpCall := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": tool, "arguments": args},
		})
		req, _ := http.NewRequest("POST", srv.URL+"/mcp", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+tokOut.AccessToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mcp %s failed: %v", tool, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out["result"].(map[string]any)
	}

	approveSSHProxy := func(reqID string) {
		t.Helper()
		listW := browserCall("GET", "/api/v1/requests", nil)
		var listed struct{ Requests []vaultwire.RequestState `json:"requests"` }
		_ = json.Unmarshal(listW.Body.Bytes(), &listed)
		var st *vaultwire.RequestState
		for i := range listed.Requests {
			if listed.Requests[i].ID == reqID {
				st = &listed.Requests[i]
				break
			}
		}
		if st == nil || st.Receiver == nil {
			t.Fatalf("request %s missing receiver", reqID)
		}
		var recv vaultwire.Receiver
		_ = vaultwire.Verify(agentCfg.Device.PublicKey, "receiver", *st.Receiver, &recv)
		var spec vaultwire.Request
		_ = json.Unmarshal(st.Signed.Payload, &spec)
		exp := time.Now().UTC().Add(time.Duration(spec.Duration) * time.Second)
		reqHash := vaultwire.Digest(st.Signed.Payload)
		recvHash := vaultwire.Digest(st.Receiver.Payload)
		var appItems []vaultwire.ApprovalItem
		for _, it := range spec.Items {
			appItems = append(appItems, vaultwire.ApprovalItem{
				Kind:         it.Kind,
				Identity:     sshRec.Name,
				IdentityID:   sshRec.ID,
				IdentityType: sshRec.Type,
				PublicKey:    sshRec.PublicKey,
				Secret:       sshRec.Secret,
				SSHHost:      it.SSHHost,
				SSHPort:      it.SSHPort,
				SSHUser:      it.SSHUser,
				SSHCommand:   it.SSHCommand,
				ProxyJump:         it.ProxyJump,
				UseSSHConfig:      it.UseSSHConfig,
				SSHAllowSCP:       it.SSHAllowSCP,
				SSHForwardTargets: it.SSHForwardTargets,
			})
		}
		approval := vaultwire.Approval{
			RequestID:       spec.ID,
			RequestHash:     reqHash,
			ReceiverHash:    recvHash,
			IdentityID:      "bundle",
			IdentityType:    "bundle",
			ExpiresAt:       exp,
			RequesterPublic: agentCfg.Device.PublicKey,
			Items:           appItems,
		}
		signedApp, _ := vaultwire.Sign(ownerKey.Bytes(), "approval", approval)
		appPlain, _ := json.Marshal(signedApp)
		box, _ := vaultwire.Seal(recv.PublicKey, "approval:"+spec.ID, appPlain)
		authz, _ := vaultwire.Sign(ownerKey.Bytes(), "authorization", vaultwire.Authorization{
			RequestID:    spec.ID,
			RequestHash:  reqHash,
			ReceiverHash: recvHash,
			AgentPublic:  agentCfg.Device.PublicKey,
			PublicKey:    sshRec.PublicKey,
			ExpiresAt:    exp,
		})
		if w := browserCall("POST", "/api/v1/requests/"+spec.ID+"/approve", map[string]any{
			"box":           box,
			"verification":  ticket("approve:" + spec.ID),
			"authorization": authz,
			"vaultVersion":  0,
		}); w.Code != 200 {
			t.Fatalf("approve failed: %d %s", w.Code, w.Body.String())
		}
	}

	// 1. Exact-command pinned ssh-proxy lease (uses decrypting node ~/.ssh/config + ProxyJump bastion + HostKeyAlias!).
	pinnedRes := mcpCall("vault_request_access", map[string]any{
		"session":          "grokbot-docker-ps",
		"reason":           "Check running containers on node-1",
		"duration_seconds": 600,
		"keys": []map[string]any{{
			"kind":         "ssh-proxy",
			"identity":     "timothy@behrsin.org",
			"identityType": "ssh",
			"sshHost":      "node-1",
			"sshUser":      "tim",
			"sshCommand":   "docker ps",
			"useSshConfig": true,
		}},
	})
	pinnedID := pinnedRes["structuredContent"].(map[string]any)["requestId"].(string)
	approveSSHProxy(pinnedID)

	// Allowed exact command succeeds through ProxyJump!
	execRes := mcpCall("vault_ssh_exec", map[string]any{
		"session": "grokbot-docker-ps",
		"host":    "node-1",
		"command": "docker ps",
	})
	if execRes["isError"] == true {
		t.Fatalf("vault_ssh_exec failed: %+v", execRes)
	}
	sc := execRes["structuredContent"].(map[string]any)
	if sc["stdout"] != "CONTAINER_ID  grexie-vault\n" || sc["user"] != "tim" || len(sc["hops"].([]any)) != 1 || sc["hops"].([]any)[0] != "bastion" {
		t.Fatalf("unexpected vault_ssh_exec result: %+v", sc)
	}

	// Different command MUST be refused!
	badCmdRes := mcpCall("vault_ssh_exec", map[string]any{
		"session": "grokbot-docker-ps",
		"host":    "node-1",
		"command": "cat /etc/passwd",
	})
	if badCmdRes["isError"] != true {
		t.Fatalf("expected error for unapproved command, got %+v", badCmdRes)
	}

	// Different login user MUST be refused!
	badUserRes := mcpCall("vault_ssh_exec", map[string]any{
		"session": "grokbot-docker-ps",
		"host":    "node-1",
		"user":    "root",
		"command": "docker ps",
	})
	if badUserRes["isError"] != true {
		t.Fatalf("expected error for unapproved login user, got %+v", badUserRes)
	}

	// 2. Multi-command + SCP + Port-Forwarding + Native TCP/Agent WebSocket SSH proxy lease!
	wsLeaseRes := mcpCall("vault_request_access", map[string]any{
		"session":          "grokbot-ws-live",
		"reason":           "Run SSH, SCP, and port forwarding on node-1 over WebSocket",
		"duration_seconds": 600,
		"keys": []map[string]any{{
			"kind":              "ssh-proxy",
			"identity":          "timothy@behrsin.org",
			"identityType":      "ssh",
			"sshHost":           "node-1",
			"sshUser":           "tim",
			"useSshConfig":      true,
			"sshAllowScp":       true,
			"sshForwardTargets": []string{echoAddr},
		}},
	})
	wsLeaseStruct := wsLeaseRes["structuredContent"].(map[string]any)
	wsLeaseID := wsLeaseStruct["requestId"].(string)
	if !strings.Contains(wsLeaseStruct["wsProxyUrl"].(string), "/mcp/ssh/ws?session=grokbot-ws-live") {
		t.Fatalf("expected wsProxyUrl in response, got %+v", wsLeaseStruct)
	}
	approveSSHProxy(wsLeaseID)

	// 2a. Test SCP upload and download over MCP (and verify unapproved SCP on pinned lease fails!).
	unauthSCP := mcpCall("vault_scp_upload", map[string]any{
		"session":        "grokbot-docker-ps",
		"host":           "node-1",
		"remote_path":    "/tmp/demo.txt",
		"content_base64": base64.StdEncoding.EncodeToString([]byte("nope")),
	})
	if unauthSCP["isError"] != true {
		t.Fatalf("expected SCP to be rejected when sshAllowScp is false: %+v", unauthSCP)
	}
	upRes := mcpCall("vault_scp_upload", map[string]any{
		"session":        "grokbot-ws-live",
		"host":           "node-1",
		"remote_path":    "/tmp/demo.txt",
		"mode":           "0644",
		"content_base64": base64.StdEncoding.EncodeToString([]byte("hello-scp-payload")),
	})
	if upRes["isError"] == true {
		t.Fatalf("vault_scp_upload failed: %+v", upRes)
	}
	dlRes := mcpCall("vault_scp_download", map[string]any{
		"session":     "grokbot-ws-live",
		"host":        "node-1",
		"remote_path": "/tmp/demo.txt",
	})
	if dlRes["isError"] == true {
		t.Fatalf("vault_scp_download failed: %+v", dlRes)
	}
	dlBytes, _ := base64.StdEncoding.DecodeString(dlRes["structuredContent"].(map[string]any)["content_base64"].(string))
	if string(dlBytes) != "hello-scp-payload" {
		t.Fatalf("SCP round-trip mismatch: got %q", string(dlBytes))
	}

	// 2b. Test SSH Port Forwarding (`mode=forward`) over WebSocket!
	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")
	wsHeaders := http.Header{"Authorization": []string{"Bearer " + tokOut.AccessToken}}

	// Unapproved forward target MUST fail!
	if badFwd, badResp, err := websocket.DefaultDialer.Dial(wsBase+"/mcp/ssh/ws?session=grokbot-ws-live&host=node-1&mode=forward&target=127.0.0.1:9", wsHeaders); err == nil {
		badFwd.Close()
		t.Fatal("expected unapproved port-forward target to be rejected")
	} else if badResp == nil || badResp.StatusCode != 403 {
		t.Fatalf("expected HTTP 403 for unapproved forward target, got %v %v", err, badResp)
	}

	// Approved forward target succeeds bidirectionally!
	fwdConn, _, err := websocket.DefaultDialer.Dial(wsBase+"/mcp/ssh/ws?session=grokbot-ws-live&host=node-1&mode=forward&format=binary&target="+url.QueryEscape(echoAddr), wsHeaders)
	if err != nil {
		t.Fatalf("WebSocket port forward dial failed: %v", err)
	}
	if err := fwdConn.WriteMessage(websocket.BinaryMessage, []byte("ping-port-forward")); err != nil {
		t.Fatal(err)
	}
	_, echoReply, err := fwdConn.ReadMessage()
	fwdConn.Close()
	if err != nil || string(echoReply) != "ping-port-forward" {
		t.Fatalf("unexpected port-forward echo: err=%v data=%q", err, string(echoReply))
	}

	// 2c. Test native `mode=tcp` + `mode=agent` WebSocket SSH (exact mechanism used by `vault ws-ssh` / `vault ws-scp` / `ssh -L`!):
	// Private key NEVER leaves the decrypting node; client authenticates solely via WebSocket `mode=agent`.
	tcpWS, _, err := websocket.DefaultDialer.Dial(wsBase+"/mcp/ssh/ws?session=grokbot-ws-live&host=node-1&mode=tcp&format=binary", wsHeaders)
	if err != nil {
		t.Fatalf("mode=tcp dial failed: %v", err)
	}
	defer tcpWS.Close()
	agentWS, _, err := websocket.DefaultDialer.Dial(wsBase+"/mcp/ssh/ws?session=grokbot-ws-live&host=node-1&mode=agent&format=binary", wsHeaders)
	if err != nil {
		t.Fatalf("mode=agent dial failed: %v", err)
	}
	defer agentWS.Close()

	wsAgentClient := sshagent.NewClient(&wsNetConn{conn: agentWS})
	signers, err := wsAgentClient.Signers()
	if err != nil || len(signers) != 1 {
		t.Fatalf("expected 1 signer from WebSocket SSH agent, got %d err=%v", len(signers), err)
	}
	nativeSSHConn, nativeChans, nativeReqs, err := ssh.NewClientConn(&wsNetConn{conn: tcpWS}, targetAddr, &ssh.ClientConfig{
		User:            "tim",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signers...)},
		HostKeyCallback: ssh.FixedHostKey(targetHostKey),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatalf("native SSH over WebSocket tcp+agent failed: %v", err)
	}
	nativeClient := ssh.NewClient(nativeSSHConn, nativeChans, nativeReqs)
	nativeSess, err := nativeClient.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	nativeOut, err := nativeSess.Output("docker ps")
	_ = nativeSess.Close()
	_ = nativeClient.Close()
	if err != nil || string(nativeOut) != "CONTAINER_ID  grexie-vault\n" {
		t.Fatalf("native SSH over WS output mismatch: err=%v out=%q", err, string(nativeOut))
	}

	// 2d. Open WebSocket SSH proxy for bidirectional echo-stdin command!
	wsConn, _, err := websocket.DefaultDialer.Dial(wsBase+"/mcp/ssh/ws?session=grokbot-ws-live&host=node-1&mode=exec&command=echo-stdin", wsHeaders)
	if err != nil {
		t.Fatalf("WebSocket SSH proxy dial failed: %v", err)
	}
	var readyMsg map[string]any
	if err := wsConn.ReadJSON(&readyMsg); err != nil || readyMsg["type"] != "ready" {
		t.Fatalf("expected ready message, got %v %+v", err, readyMsg)
	}
	_ = wsConn.WriteJSON(map[string]any{"type": "stdin_text", "text": "hello-grokbot"})
	_ = wsConn.WriteJSON(map[string]any{"type": "eof"})

	var gotStdout string
	var gotExit bool
	for {
		var msg map[string]any
		if err := wsConn.ReadJSON(&msg); err != nil {
			break
		}
		if msg["type"] == "stdout" {
			b, _ := base64.StdEncoding.DecodeString(msg["data"].(string))
			gotStdout += string(b)
		}
		if msg["type"] == "exit" && int(msg["code"].(float64)) == 0 {
			gotExit = true
		}
	}
	wsConn.Close()
	if gotStdout != "ECHO:hello-grokbot" || !gotExit {
		t.Fatalf("unexpected WebSocket SSH echo output: stdout=%q exit=%v", gotStdout, gotExit)
	}

	// 2e. Verify E2E-encrypted MCP tool `vault_e2e_call` (central only sees ciphertext!).
	e2eReplyKey, _ := vaultwire.NewKey()
	e2eNonce := "e2e-nonce-0123456789abcdef"
	innerArgs, _ := json.Marshal(map[string]any{
		"session": "grokbot-ws-live",
		"host":    "node-1",
		"command": "echo-stdin",
		"stdin":   "super-secret-e2e-mcp",
	})
	innerReqBytes, _ := json.Marshal(vaultwire.MCPE2ERequest{
		Tool:        "vault_ssh_exec",
		Arguments:   innerArgs,
		ReplyPublic: e2eReplyKey.PublicKey().Bytes(),
		Nonce:       e2eNonce,
	})
	sealedReq, err := vaultwire.Seal(agentCfg.Device.BoxPublic, "mcp-e2e-req:"+tokOut.TokenID, innerReqBytes)
	if err != nil {
		t.Fatalf("seal E2E MCP request failed: %v", err)
	}
	e2eMCPRes := mcpCall("vault_e2e_call", map[string]any{"sealed_request": sealedReq})
	rawE2EJSON, _ := json.Marshal(e2eMCPRes)
	if strings.Contains(string(rawE2EJSON), "super-secret-e2e-mcp") || strings.Contains(string(rawE2EJSON), "ECHO:") {
		t.Fatalf("vault_e2e_call leaked plaintext in outer MCP response: %s", string(rawE2EJSON))
	}
	e2eSC := e2eMCPRes["structuredContent"].(map[string]any)
	sealedRespBytes, _ := json.Marshal(e2eSC["sealed_response"])
	var sealedResp vaultwire.Envelope
	if err := json.Unmarshal(sealedRespBytes, &sealedResp); err != nil {
		t.Fatalf("unmarshal sealed_response failed: %v", err)
	}
	openedSignedBytes, err := vaultwire.Open(e2eReplyKey.Bytes(), "mcp-e2e-res:"+e2eNonce, sealedResp)
	if err != nil {
		t.Fatalf("open sealed_response failed: %v", err)
	}
	var signedE2EResp vaultwire.Signed
	if err := json.Unmarshal(openedSignedBytes, &signedE2EResp); err != nil {
		t.Fatal(err)
	}
	attackerKey, _ := vaultwire.NewKey()
	var e2eRespPayload vaultwire.MCPE2EResponse
	if err := vaultwire.Verify(attackerKey.PublicKey().Bytes(), "mcp-e2e-res", signedE2EResp, &e2eRespPayload); err == nil {
		t.Fatal("expected E2E MCP response signature verification to fail with wrong key")
	}
	if err := vaultwire.Verify(agentCfg.Device.PublicKey, "mcp-e2e-res", signedE2EResp, &e2eRespPayload); err != nil {
		t.Fatalf("E2E MCP response signature verification failed: %v", err)
	}
	if e2eRespPayload.IsError || e2eRespPayload.Nonce != e2eNonce {
		t.Fatalf("unexpected E2E MCP response: %+v", e2eRespPayload)
	}
	var e2eExecOut struct {
		Stdout string `json:"stdout"`
	}
	_ = json.Unmarshal(e2eRespPayload.Result, &e2eExecOut)
	if e2eExecOut.Stdout != "ECHO:super-secret-e2e-mcp" {
		t.Fatalf("unexpected E2E MCP exec stdout: %q", e2eExecOut.Stdout)
	}

	// 2f. Verify E2E-encrypted WebSocket `mode=exec&e2e=1` (JSON mode) through central.
	e2eClientKey, _ := vaultwire.NewKey()
	e2ePubParam := base64.RawURLEncoding.EncodeToString(e2eClientKey.PublicKey().Bytes())
	e2eWS, _, err := websocket.DefaultDialer.Dial(wsBase+"/mcp/ssh/ws?session=grokbot-ws-live&host=node-1&mode=exec&command=echo-stdin&e2e=1&client_pub="+e2ePubParam, wsHeaders)
	if err != nil {
		t.Fatalf("E2E WebSocket exec dial failed: %v", err)
	}
	var e2eReady struct {
		Type        string            `json:"type"`
		E2E         bool              `json:"e2e"`
		Handshake   *vaultwire.Signed `json:"handshake"`
		AgentPublic []byte            `json:"agentPublic"`
	}
	if err := e2eWS.ReadJSON(&e2eReady); err != nil || e2eReady.Type != "ready" || !e2eReady.E2E || e2eReady.Handshake == nil {
		t.Fatalf("expected E2E ready handshake, got err=%v ready=%+v", err, e2eReady)
	}
	var hs vaultwire.E2EHandshake
	if err := vaultwire.Verify(attackerKey.PublicKey().Bytes(), "ssh-e2e", *e2eReady.Handshake, &hs); err == nil {
		t.Fatal("expected E2E handshake verification to fail with attacker key")
	}
	if err := vaultwire.Verify(agentCfg.Device.PublicKey, "ssh-e2e", *e2eReady.Handshake, &hs); err != nil {
		t.Fatalf("E2E handshake verification failed: %v", err)
	}
	if !bytes.Equal(hs.ClientPub, e2eClientKey.PublicKey().Bytes()) {
		t.Fatal("E2E handshake clientPub mismatch")
	}
	clientE2E, err := vaultwire.NewE2EStream(e2eClientKey.Bytes(), hs.NodePub, hs.Salt, hs.StreamID, false)
	if err != nil {
		t.Fatal(err)
	}
	sendE2EJSON := func(inner vaultwire.E2EInnerFrame) {
		t.Helper()
		plain, _ := json.Marshal(inner)
		ct, err := clientE2E.Encrypt(plain)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(ct, []byte("top-secret-ws-payload")) {
			t.Fatal("E2E ciphertext leaked plaintext")
		}
		if err := e2eWS.WriteJSON(map[string]any{"type": "e2e", "data": base64.StdEncoding.EncodeToString(ct)}); err != nil {
			t.Fatal(err)
		}
	}
	sendE2EJSON(vaultwire.E2EInnerFrame{Type: "data", Data: []byte("top-secret-ws-payload")})
	sendE2EJSON(vaultwire.E2EInnerFrame{Type: "eof"})

	var e2eStdout string
	var e2eGotExit bool
	for {
		_, rawMsg, err := e2eWS.ReadMessage()
		if err != nil {
			break
		}
		if bytes.Contains(rawMsg, []byte("top-secret-ws-payload")) || bytes.Contains(rawMsg, []byte("ECHO:")) {
			t.Fatalf("central relayed unencrypted stdout on E2E WebSocket: %s", string(rawMsg))
		}
		var env struct {
			Type string `json:"type"`
			Data string `json:"data"`
		}
		if err := json.Unmarshal(rawMsg, &env); err != nil || env.Type != "e2e" {
			t.Fatalf("expected opaque e2e frame, got %s", string(rawMsg))
		}
		ct, _ := base64.StdEncoding.DecodeString(env.Data)
		plain, err := clientE2E.Decrypt(ct)
		if err != nil {
			t.Fatalf("decrypt E2E WS frame failed: %v", err)
		}
		var inner vaultwire.E2EInnerFrame
		_ = json.Unmarshal(plain, &inner)
		if inner.Type == "data" {
			e2eStdout += string(inner.Data)
		}
		if inner.Type == "exit" && inner.Code != nil && *inner.Code == 0 {
			e2eGotExit = true
		}
	}
	e2eWS.Close()
	if e2eStdout != "ECHO:top-secret-ws-payload" || !e2eGotExit {
		t.Fatalf("unexpected E2E WebSocket exec output: stdout=%q exit=%v", e2eStdout, e2eGotExit)
	}

	// 2g. Verify E2E-encrypted binary WebSocket `mode=forward&format=binary&e2e=1` + tamper rejection!
	fwdKey, _ := vaultwire.NewKey()
	fwdPubParam := base64.RawURLEncoding.EncodeToString(fwdKey.PublicKey().Bytes())
	e2eFwdWS, _, err := websocket.DefaultDialer.Dial(wsBase+"/mcp/ssh/ws?session=grokbot-ws-live&host=node-1&mode=forward&format=binary&e2e=1&client_pub="+fwdPubParam+"&target="+url.QueryEscape(echoAddr), wsHeaders)
	if err != nil {
		t.Fatalf("E2E binary forward WS dial failed: %v", err)
	}
	var fwdReady struct {
		Type      string            `json:"type"`
		E2E       bool              `json:"e2e"`
		Handshake *vaultwire.Signed `json:"handshake"`
	}
	if err := e2eFwdWS.ReadJSON(&fwdReady); err != nil || fwdReady.Type != "ready" || !fwdReady.E2E || fwdReady.Handshake == nil {
		t.Fatalf("expected E2E ready JSON frame before binary frames: err=%v ready=%+v", err, fwdReady)
	}
	var fwdHS vaultwire.E2EHandshake
	if err := vaultwire.Verify(agentCfg.Device.PublicKey, "ssh-e2e", *fwdReady.Handshake, &fwdHS); err != nil {
		t.Fatalf("forward E2E handshake verify failed: %v", err)
	}
	fwdE2E, err := vaultwire.NewE2EStream(fwdKey.Bytes(), fwdHS.NodePub, fwdHS.Salt, fwdHS.StreamID, false)
	if err != nil {
		t.Fatal(err)
	}
	fwdReqPlain, _ := json.Marshal(vaultwire.E2EInnerFrame{Type: "data", Data: []byte("ping-e2e-forward")})
	fwdCT, _ := fwdE2E.Encrypt(fwdReqPlain)
	if err := e2eFwdWS.WriteMessage(websocket.BinaryMessage, fwdCT); err != nil {
		t.Fatal(err)
	}
	_ = e2eFwdWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	mt, fwdReplyCT, err := e2eFwdWS.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage {
		t.Fatalf("expected encrypted binary reply on E2E forward, got mt=%d err=%v", mt, err)
	}
	if bytes.Contains(fwdReplyCT, []byte("ping-e2e-forward")) {
		t.Fatal("E2E forward reply leaked plaintext")
	}
	fwdReplyPlain, err := fwdE2E.Decrypt(fwdReplyCT)
	if err != nil {
		t.Fatalf("decrypt E2E forward reply failed: %v", err)
	}
	var fwdInner vaultwire.E2EInnerFrame
	_ = json.Unmarshal(fwdReplyPlain, &fwdInner)
	if fwdInner.Type != "data" || string(fwdInner.Data) != "ping-e2e-forward" {
		t.Fatalf("unexpected E2E forward reply: %+v", fwdInner)
	}
	// Sending a tampered binary ciphertext frame must make the decrypting node close the stream
	// (after at most a terminal encrypted error frame, never echoing tampered data).
	badCT := append([]byte(nil), fwdCT...)
	badCT[len(badCT)-1] ^= 0x55
	_ = e2eFwdWS.WriteMessage(websocket.BinaryMessage, badCT)
	_ = e2eFwdWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	closedOnTamper := false
	for {
		_, wire, err := e2eFwdWS.ReadMessage()
		if err != nil {
			closedOnTamper = true
			break
		}
		plain, decErr := fwdE2E.Decrypt(wire)
		if decErr != nil {
			t.Fatalf("unexpected undecryptable frame after tamper: %v", decErr)
		}
		var inner vaultwire.E2EInnerFrame
		_ = json.Unmarshal(plain, &inner)
		if inner.Type == "data" {
			t.Fatalf("decrypting node echoed data after tampered frame: %+v", inner)
		}
	}
	if !closedOnTamper {
		t.Fatal("expected decrypting node to close stream on tampered E2E frame")
	}
	e2eFwdWS.Close()

	// 2h. Verify non-exiting vault_ssh_exec command (like interactive htop) times out cleanly
	// with a clear timeout message instead of falsely reporting "decrypting node is offline".
	timeoutRes := mcpCall("vault_ssh_exec", map[string]any{
		"session":         "grokbot-ws-live",
		"host":            "node-1",
		"command":         "hang-forever",
		"timeout_seconds": 1,
	})
	if isErr, _ := timeoutRes["isError"].(bool); !isErr {
		t.Fatalf("expected timeout error from hang-forever, got %+v", timeoutRes)
	}
	timeoutText := timeoutRes["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(timeoutText, "timed out after 1s") || strings.Contains(strings.ToLower(timeoutText), "offline") {
		t.Fatalf("expected clear timeout error (not offline), got: %q", timeoutText)
	}

	// 3. Open long-running WebSocket SSH connection and verify REVOKING THE SESSION KILLS THE CONNECTION!
	liveWS, _, err := websocket.DefaultDialer.Dial(wsBase+"/mcp/ssh/ws?session=grokbot-ws-live&host=node-1&mode=exec&command=sleep-forever", wsHeaders)
	if err != nil {
		t.Fatalf("WebSocket dial for sleep-forever failed: %v", err)
	}
	defer liveWS.Close()
	var liveReady map[string]any
	if err := liveWS.ReadJSON(&liveReady); err != nil || liveReady["type"] != "ready" {
		t.Fatalf("expected ready for sleep-forever: %v %+v", err, liveReady)
	}
	select {
	case <-sleepStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("target SSH sleep-forever never started")
	}

	// Simulate user tapping "Revoke access" on their phone!
	if w := browserCall("POST", "/api/v1/requests/"+wsLeaseID+"/revoke", map[string]any{}); w.Code != 200 {
		t.Fatalf("browser revoke failed: %d %s", w.Code, w.Body.String())
	}

	// Verify target SSH server's connection is killed IMMEDIATELY!
	select {
	case <-sleepKilled:
	case <-time.After(3 * time.Second):
		t.Fatal("REVOCATION DID NOT KILL THE ACTIVE SSH CONNECTION ON THE TARGET SERVER")
	}

	// Verify client WebSocket also terminates cleanly!
	_ = liveWS.SetReadDeadline(time.Now().Add(3 * time.Second))
	closedByRevoke := false
	for {
		var msg map[string]any
		if err := liveWS.ReadJSON(&msg); err != nil {
			closedByRevoke = true
			break
		}
		if msg["type"] == "error" {
			closedByRevoke = true
		}
	}
	if !closedByRevoke {
		t.Fatal("client WebSocket was not terminated after session revocation")
	}
}

// wsNetConn adapts a binary-mode Gorilla WebSocket to net.Conn for testing native SSH/agent over WS.
type wsNetConn struct {
	conn *websocket.Conn
	buf  []byte
}

func (w *wsNetConn) Read(p []byte) (int, error) {
	if len(w.buf) == 0 {
		_, data, err := w.conn.ReadMessage()
		if err != nil {
			return 0, err
		}
		w.buf = data
	}
	n := copy(p, w.buf)
	w.buf = w.buf[n:]
	return n, nil
}
func (w *wsNetConn) Write(p []byte) (int, error) {
	if err := w.conn.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}
func (w *wsNetConn) Close() error                       { return w.conn.Close() }
func (w *wsNetConn) LocalAddr() net.Addr                { return w.conn.LocalAddr() }
func (w *wsNetConn) RemoteAddr() net.Addr               { return w.conn.RemoteAddr() }
func (w *wsNetConn) SetDeadline(t time.Time) error      { return nil }
func (w *wsNetConn) SetReadDeadline(t time.Time) error  { return w.conn.SetReadDeadline(t) }
func (w *wsNetConn) SetWriteDeadline(t time.Time) error { return w.conn.SetWriteDeadline(t) }
