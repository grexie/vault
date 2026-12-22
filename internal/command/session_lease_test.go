//go:build unix

package command

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/grexie/vault/internal/ageio"
	"github.com/grexie/vault/internal/awssts"
	"github.com/grexie/vault/internal/cloudstore"
	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/deviceagent"
	"github.com/grexie/vault/internal/vaultwire"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type testSSHKey struct {
	name    string
	pub     ssh.PublicKey
	pubLine string
	pem     []byte
}

func genTestSSHKey(t *testing.T, name string) testSSHKey {
	t.Helper()
	pubRaw, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, name)
	if err != nil {
		t.Fatal(err)
	}
	return testSSHKey{
		name:    name,
		pub:     pub,
		pubLine: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		pem:     pem.EncodeToMemory(blk),
	}
}

type leaseTestHarness struct {
	t           *testing.T
	ownerKey    []byte
	ownerPub    []byte
	clientCfg   device.Config
	client      *device.Client
	configPath  string
	agentCfg    device.Config
	agentClient *device.Client
	agent       *deviceagent.Agent
	brokerSrv   *httptest.Server
	agentSrv    *httptest.Server
	stsSrv      *httptest.Server
	ctx         context.Context
	cancel      context.CancelFunc

	mu          sync.Mutex
	requests    map[string]vaultwire.RequestState
	secrets     map[string]leaseSecretSpec
	submitCount atomic.Int64
	revokeCount atomic.Int64
	autoApprove atomic.Bool
	forceStatus map[string]int // requestID -> HTTP status override
}

type leaseSecretSpec struct {
	secret  []byte
	pubKey  string
	items   []vaultwire.ApprovalItem
	expires time.Time
	decline bool
}

func newLeaseTestHarness(t *testing.T) *leaseTestHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ownerKey, err := vaultwire.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	h := &leaseTestHarness{
		t:           t,
		ownerKey:    ownerKey.Bytes(),
		ownerPub:    ownerKey.PublicKey().Bytes(),
		requests:    map[string]vaultwire.RequestState{},
		secrets:     map[string]leaseSecretSpec{},
		forceStatus: map[string]int{},
		ctx:         ctx,
		cancel:      cancel,
	}

	h.stsSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`
<GetSessionTokenResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetSessionTokenResult>
    <Credentials>
      <AccessKeyId>ASIATESTLEASE0000001</AccessKeyId>
      <SecretAccessKey>testStsSecretValue0123456789</SecretAccessKey>
      <SessionToken>testStsSessionTokenValue</SessionToken>
      <Expiration>2027-01-01T00:00:00Z</Expiration>
    </Credentials>
  </GetSessionTokenResult>
</GetSessionTokenResponse>`))
	}))

	h.brokerSrv = httptest.NewServer(http.HandlerFunc(h.handleBroker))

	clientCfg, err := device.NewConfig(h.brokerSrv.URL, "lease-test-client")
	if err != nil {
		t.Fatal(err)
	}
	clientCfg.OwnerID = "owner-1"
	clientCfg.OwnerPublic = h.ownerPub
	clientCfg.OwnerBoxPublic = h.ownerPub

	agentCfg, err := device.NewConfig(h.brokerSrv.URL, "lease-test-agent")
	if err != nil {
		t.Fatal(err)
	}
	agentCfg.Device.Role = "agent"
	agentCfg.OwnerID = "owner-1"
	agentCfg.OwnerPublic = h.ownerPub
	agentCfg.OwnerBoxPublic = h.ownerPub

	clientCfg.AgentID = agentCfg.Device.ID
	h.agentCfg = agentCfg
	h.agentClient = device.New(agentCfg)
	h.agent = deviceagent.New(h.agentClient)
	h.agent.SetSTSClient(&awssts.Client{
		HTTP: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				u, _ := url.Parse(h.stsSrv.URL)
				r2 := req.Clone(req.Context())
				r2.URL.Scheme = u.Scheme
				r2.URL.Host = u.Host
				return h.stsSrv.Client().Transport.RoundTrip(r2)
			}),
		},
	})
	h.agentSrv = httptest.NewServer(h.agent.Handler())
	clientCfg.AgentURL = h.agentSrv.URL

	cfgDir := t.TempDir()
	if err := os.Chmod(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	h.configPath = filepath.Join(cfgDir, "config.json")
	if err := device.Save(h.configPath, clientCfg); err != nil {
		t.Fatal(err)
	}
	h.clientCfg = clientCfg
	h.client = device.New(clientCfg)

	go h.agent.Run(ctx)
	t.Cleanup(func() {
		cancel()
		h.agentSrv.Close()
		h.brokerSrv.Close()
		h.stsSrv.Close()
	})
	return h
}

func (h *leaseTestHarness) handleBroker(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/api/v1/device/requests":
		h.submitCount.Add(1)
		var in struct {
			Signed   vaultwire.Signed  `json:"signed"`
			Receiver *vaultwire.Signed `json:"receiver,omitempty"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "bad json", 400)
			return
		}
		q, err := vaultwire.DecodeRequest(in.Signed.Payload)
		if err != nil {
			http.Error(w, "bad req", 400)
			return
		}
		h.mu.Lock()
		st := vaultwire.RequestState{
			ID:               q.ID,
			OwnerID:          "owner-1",
			DeviceID:         q.DeviceID,
			AgentID:          q.AgentID,
			Session:          q.Session,
			Reason:           q.Reason,
			Status:           "pending",
			Signed:           in.Signed,
			Receiver:         in.Receiver,
			ExpiresAt:        q.ExpiresAt,
			ApprovalDeadline: q.ExpiresAt,
		}
		h.requests[q.ID] = st
		auto := h.autoApprove.Load()
		h.mu.Unlock()
		if auto && in.Receiver != nil {
			go h.approveLocked(q.ID, leaseSecretSpec{
				secret:  []byte(`{"provider":"github","fields":{"token":"ghp_oneoff_fixture_token"}}`),
				expires: time.Now().UTC().Add(time.Duration(q.Duration) * time.Second),
			})
		} else if auto {
			h.waitReceiverAndApprove(q.ID)
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})

	case path == "/api/v1/device/inbox":
		h.mu.Lock()
		list := make([]vaultwire.RequestState, 0, len(h.requests))
		for _, st := range h.requests {
			if st.Status == "pending" || st.Status == "approved" {
				list = append(list, st)
			}
		}
		h.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"requests": list})

	case strings.HasPrefix(path, "/api/v1/device/requests/") && strings.HasSuffix(path, "/receiver"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/device/requests/"), "/receiver")
		var in struct {
			Receiver vaultwire.Signed `json:"receiver"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "bad receiver", 400)
			return
		}
		h.mu.Lock()
		st, ok := h.requests[id]
		if !ok {
			h.mu.Unlock()
			http.Error(w, "not found", 404)
			return
		}
		st.Receiver = &in.Receiver
		spec, hasSpec := h.secrets[id]
		h.requests[id] = st
		h.mu.Unlock()
		if hasSpec {
			h.approveLocked(id, spec)
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})

	case strings.HasPrefix(path, "/api/v1/device/requests/") && strings.HasSuffix(path, "/revoke"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/device/requests/"), "/revoke")
		h.revokeCount.Add(1)
		h.mu.Lock()
		st, ok := h.requests[id]
		if ok {
			st.Status = "revoked"
			h.requests[id] = st
		}
		h.mu.Unlock()
		h.agent.RevokeRequest(id)
		_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})

	case strings.HasPrefix(path, "/api/v1/device/requests/"):
		id := strings.TrimPrefix(path, "/api/v1/device/requests/")
		h.mu.Lock()
		if code, forced := h.forceStatus[id]; forced {
			h.mu.Unlock()
			http.Error(w, `{"error":"not found"}`, code)
			return
		}
		st, ok := h.requests[id]
		h.mu.Unlock()
		if !ok {
			http.Error(w, `{"error":"request not found"}`, 404)
			return
		}
		_ = json.NewEncoder(w).Encode(st)

	default:
		http.Error(w, "unknown path", 404)
	}
}

func (h *leaseTestHarness) waitReceiverAndApprove(id string) {
	// One-off requests created inside tests auto-approve with a fresh SSH or AWS fixture.
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			h.mu.Lock()
			st, ok := h.requests[id]
			h.mu.Unlock()
			if !ok {
				return
			}
			q, err := vaultwire.DecodeRequest(st.Signed.Payload)
			if err != nil {
				return
			}
			if st.Receiver != nil {
				var spec leaseSecretSpec
				spec.expires = time.Now().UTC().Add(time.Duration(q.Duration) * time.Second)
				switch q.Kind {
				case "ssh":
					k := genTestSSHKey(h.t, q.Identity)
					spec.secret = k.pem
					spec.pubKey = k.pubLine
				case "credentials":
					if q.IdentityType == "github" {
						spec.secret = []byte(`{"provider":"github","fields":{"token":"ghp_oneoff_fixture_token"}}`)
					} else if q.IdentityType == "aws" {
						spec.secret = []byte(`{"provider":"aws","fields":{"accessKeyId":"AKIAONEOFF0000000001","secretAccessKey":"oneOffSecretValue0123456789","region":"eu-west-2"}}`)
					}
				}
				h.approveLocked(id, spec)
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	}()
}

func (h *leaseTestHarness) approveLocked(id string, spec leaseSecretSpec) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st, ok := h.requests[id]
	if !ok || st.Receiver == nil {
		return
	}
	if spec.decline {
		st.Status = "declined"
		h.requests[id] = st
		return
	}
	q, err := vaultwire.DecodeRequest(st.Signed.Payload)
	if err != nil {
		return
	}
	var recv vaultwire.Receiver
	if q.Managed {
		if vaultwire.Verify(h.agentCfg.Device.PublicKey, "receiver", *st.Receiver, &recv) != nil {
			return
		}
	} else {
		if vaultwire.Verify(h.clientCfg.Device.PublicKey, "receiver", *st.Receiver, &recv) != nil {
			return
		}
	}
	expires := spec.expires
	if expires.IsZero() {
		expires = time.Now().UTC().Add(time.Duration(q.Duration) * time.Second)
	}
	approval := vaultwire.Approval{
		RequestID:       q.ID,
		RequestHash:     vaultwire.Digest(st.Signed.Payload),
		ReceiverHash:    vaultwire.Digest(st.Receiver.Payload),
		IdentityID:      "id-" + q.Kind,
		IdentityType:    q.IdentityType,
		PublicKey:       spec.pubKey,
		Secret:          spec.secret,
		Items:           spec.items,
		ExpiresAt:       expires,
		RequesterPublic: h.clientCfg.Device.PublicKey,
	}
	var authItems []vaultwire.AuthorizedItem
	for _, it := range spec.items {
		authItems = append(authItems, vaultwire.AuthorizedItem{
			Kind:         it.Kind,
			Identity:     it.Identity,
			IdentityID:   it.IdentityID,
			IdentityType: it.IdentityType,
			Network:      it.Network,
			PublicKey:    it.PublicKey,
			AWSMode:      it.AWSMode,
			RoleARN:      it.RoleARN,
		})
	}
	auth := vaultwire.Authorization{
		RequestID:    q.ID,
		RequestHash:  approval.RequestHash,
		ReceiverHash: approval.ReceiverHash,
		AgentPublic:  h.agentCfg.Device.PublicKey,
		PublicKey:    spec.pubKey,
		Items:        authItems,
		ExpiresAt:    expires,
	}
	signedApproval, err := vaultwire.Sign(h.ownerKey, "approval", approval)
	if err != nil {
		return
	}
	rawApp, _ := json.Marshal(signedApproval)
	box, err := vaultwire.Seal(recv.PublicKey, "approval:"+q.ID, rawApp)
	if err != nil {
		return
	}
	signedAuth, err := vaultwire.Sign(h.ownerKey, "authorization", auth)
	if err != nil {
		return
	}
	st.Status = "approved"
	st.Box = &box
	st.Authorization = &signedAuth
	st.ExpiresAt = expires
	h.requests[id] = st
}

func (h *leaseTestHarness) seedSession(t *testing.T, sessionName, kind, identity, identityType string, reqItems []vaultwire.RequestItem, spec leaseSecretSpec, duration time.Duration) (vaultOptions, savedSession, []byte) {
	t.Helper()
	o := vaultOptions{
		Config:   h.configPath,
		Session:  sessionName,
		Reason:   "Test lease preservation across tools",
		Agent:    h.agentCfg.Device.ID,
		AgentURL: h.agentSrv.URL,
		Duration: duration,
		Timeout:  15 * time.Second,
	}
	q := vaultwire.Request{
		ID:           device.RandomID(),
		DeviceID:     h.clientCfg.Device.ID,
		AgentID:      h.agentCfg.Device.ID,
		Session:      sessionName,
		Reason:       o.Reason,
		Kind:         kind,
		Identity:     identity,
		IdentityType: identityType,
		Items:        reqItems,
		Duration:     int64(duration / time.Second),
		CreatedAt:    time.Now().UTC(),
		ExpiresAt:    time.Now().UTC().Add(10 * time.Minute),
		Managed:      true,
	}
	signed, err := vaultwire.Sign(h.clientCfg.PrivateKey, "request", q)
	if err != nil {
		t.Fatal(err)
	}
	p := device.Pending{Request: q, Signed: signed}
	s := savedSession{Config: h.configPath, Endpoint: h.agentSrv.URL, Pending: p}
	file, err := managedFile(o)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(s)
	if err := device.SavePrivate(file, raw); err != nil {
		t.Fatal(err)
	}

	h.mu.Lock()
	h.secrets[q.ID] = spec
	h.requests[q.ID] = vaultwire.RequestState{
		ID:               q.ID,
		OwnerID:          "owner-1",
		DeviceID:         q.DeviceID,
		AgentID:          q.AgentID,
		Session:          q.Session,
		Reason:           q.Reason,
		Status:           "pending",
		Signed:           signed,
		ExpiresAt:        q.ExpiresAt,
		ApprovalDeadline: q.ExpiresAt,
	}
	h.mu.Unlock()

	if !spec.decline && spec.expires.After(time.Now()) {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			st, err := h.client.Status(context.Background(), q.ID)
			if err == nil && st.Status == "approved" {
				if _, err := h.client.RPC(context.Background(), h.agentSrv.URL, p, st, "ping", nil); err == nil {
					break
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
	} else if spec.decline || (!spec.expires.IsZero() && !spec.expires.After(time.Now())) {
		// Wait for receiver registration then apply declined/expired state directly.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			h.mu.Lock()
			st := h.requests[q.ID]
			h.mu.Unlock()
			if st.Receiver != nil {
				h.approveLocked(q.ID, spec)
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	h.submitCount.Store(0)
	h.revokeCount.Store(0)
	savedBytes, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return o, s, savedBytes
}

func (h *leaseTestHarness) installBridgeHook(t *testing.T) (*atomic.Int64, func()) {
	t.Helper()
	var starts atomic.Int64
	var mu sync.Mutex
	var cancels []context.CancelFunc
	orig := startManagedBridge
	origOneOff := startOneOffBridge
	startManagedBridge = func(active activeManagedSession, bridgeIdentity string) error {
		starts.Add(1)
		bCtx, bCancel := context.WithCancel(h.ctx)
		mu.Lock()
		cancels = append(cancels, bCancel)
		mu.Unlock()
		go func() {
			_ = serveManagedBridge(bCtx, active.Saved, bridgeIdentity)
		}()
		return nil
	}
	startOneOffBridge = func(configPath, tempSessionFile string) (func(), error) {
		starts.Add(1)
		b, err := cloudstore.ReadSecret(tempSessionFile, 1024*1024)
		if err != nil {
			return nil, err
		}
		var s savedSession
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, err
		}
		bCtx, bCancel := context.WithCancel(h.ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = serveManagedBridge(bCtx, s, "")
		}()
		return func() {
			bCancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
		}, nil
	}
	cleanup := func() {
		mu.Lock()
		for _, c := range cancels {
			c()
		}
		mu.Unlock()
		startManagedBridge = orig
		startOneOffBridge = origOneOff
	}
	t.Cleanup(cleanup)
	return &starts, cleanup
}

func installStubCLIs(t *testing.T) string {
	t.Helper()
	binDir := t.TempDir()
	stubs := map[string]string{
		"aws": `#!/bin/sh
test -n "$AWS_ACCESS_KEY_ID" && test -n "$AWS_SECRET_ACCESS_KEY" && test -n "$AWS_SESSION_TOKEN" || exit 42
exit 0
`,
		"gh": `#!/bin/sh
test "$GH_TOKEN" = "ghp_bundle_fixture_token" || test "$GH_TOKEN" = "ghp_oneoff_fixture_token" || exit 43
exit 0
`,
		"wrangler": `#!/bin/sh
test "$CLOUDFLARE_API_TOKEN" = "cf_bundle_fixture_token" || exit 44
exit 0
`,
	}
	for name, body := range stubs {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return binDir
}

func verifyAgentSocketSigns(t *testing.T, socket string, wantPub ssh.PublicKey) {
	t.Helper()
	conn, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		t.Fatalf("dial socket %s: %v", socket, err)
	}
	defer conn.Close()
	cl := agent.NewClient(conn)
	keys, err := cl.List()
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Blob, wantPub.Marshal()) {
		t.Fatalf("unexpected keys from bridge: %v, err=%v", keys, err)
	}
	msg := []byte("vault lease signing verification payload")
	sig, err := cl.Sign(wantPub, msg)
	if err != nil {
		t.Fatalf("sign via bridge failed: %v", err)
	}
	if err := wantPub.Verify(msg, sig); err != nil {
		t.Fatalf("signature verify failed: %v", err)
	}
}

func TestBundleSessionPreservedAcrossAllToolsAndPolls(t *testing.T) {
	h := newLeaseTestHarness(t)
	starts, _ := h.installBridgeHook(t)
	installStubCLIs(t)

	sshKey := genTestSSHKey(t, "work")
	reqItems := []vaultwire.RequestItem{
		{Kind: "ssh", Identity: "work", IdentityType: "ssh"},
		{Kind: "age", Identity: "work", IdentityType: "ssh"},
		{Kind: "aws-sts", Identity: "aws2026", IdentityType: "aws", AWSMode: "sts"},
		{Kind: "credentials", Identity: "gh-main", IdentityType: "github"},
		{Kind: "credentials", Identity: "cf-main", IdentityType: "cloudflare"},
	}
	appItems := []vaultwire.ApprovalItem{
		{Kind: "ssh", Identity: "work", IdentityID: "ssh-1", IdentityType: "ssh", PublicKey: sshKey.pubLine, Secret: sshKey.pem},
		{Kind: "age", Identity: "work", IdentityID: "age-1", IdentityType: "ssh", PublicKey: sshKey.pubLine, Secret: sshKey.pem},
		{Kind: "aws-sts", Identity: "aws2026", IdentityID: "aws-1", IdentityType: "aws", AWSMode: "sts", Secret: []byte(`{"provider":"aws","fields":{"accessKeyId":"AKIAEXAMPLE00000001","secretAccessKey":"long-lived-secret-never-leaves-node","region":"eu-west-2"}}`)},
		{Kind: "credentials", Identity: "gh-main", IdentityID: "gh-1", IdentityType: "github", Secret: []byte(`{"provider":"github","fields":{"token":"ghp_bundle_fixture_token"}}`)},
		{Kind: "credentials", Identity: "cf-main", IdentityID: "cf-1", IdentityType: "cloudflare", Secret: []byte(`{"provider":"cloudflare","fields":{"token":"cf_bundle_fixture_token"}}`)},
	}
	o, _, origBytes := h.seedSession(t, "bundle-all", "bundle", "", "bundle", reqItems, leaseSecretSpec{
		pubKey:  sshKey.pubLine,
		items:   appItems,
		expires: time.Now().UTC().Add(15 * time.Minute),
	}, 15*time.Minute)
	file, _ := managedFile(o)

	var tempDirs []string
	var mu sync.Mutex
	origExec := runManagedSSHExec
	runManagedSSHExec = func(ctx context.Context, cmd string, nativeArgs []string, socket string) error {
		if len(nativeArgs) >= 2 && nativeArgs[0] == "-F" {
			mu.Lock()
			tempDirs = append(tempDirs, filepath.Dir(nativeArgs[1]))
			mu.Unlock()
		}
		verifyAgentSocketSigns(t, socket, sshKey.pub)
		return nil
	}
	defer func() { runManagedSSHExec = origExec }()

	// SSH + SCP + AWS + GH + Cloudflare + AWS-STS + repeated polling loop.
	if err := managedSSH(context.Background(), o, "ssh", []string{"node-1", "uptime"}); err != nil {
		t.Fatalf("bundle ssh failed: %v", err)
	}
	if err := managedSSH(context.Background(), o, "scp", []string{"./a", "node-1:/tmp/a"}); err != nil {
		t.Fatalf("bundle scp failed: %v", err)
	}
	for i := 0; i < 10; i++ {
		if err := wrapVault(context.Background(), o, "aws", []string{"sts", "get-caller-identity"}); err != nil {
			t.Fatalf("aws poll %d failed: %v", i, err)
		}
		if err := wrapVault(context.Background(), o, "github", []string{"api", "/user"}); err != nil {
			t.Fatalf("gh poll %d failed: %v", i, err)
		}
		if err := wrapVault(context.Background(), o, "cloudflare", []string{"whoami"}); err != nil {
			t.Fatalf("cf poll %d failed: %v", i, err)
		}
		if err := managedSSH(context.Background(), o, "ssh", []string{"node-1", "echo", "ok"}); err != nil {
			t.Fatalf("ssh poll %d failed: %v", i, err)
		}
	}
	if err := awsSTSCommand(context.Background(), o, []string{"--identity", "aws2026", "--format", "json"}); err != nil {
		t.Fatalf("bundle aws-sts failed: %v", err)
	}

	// Age decrypt via bundle session.
	rec, err := ageio.ParseRecipient(sshKey.pubLine)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	encPath := filepath.Join(dir, "secret.age")
	decPath := filepath.Join(dir, "secret.txt")
	var encBuf bytes.Buffer
	if err := ageio.Encrypt(&encBuf, strings.NewReader("vault-age-payload"), []age.Recipient{rec}, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(encPath, encBuf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := managedCrypt(context.Background(), o, "decrypt", []string{"--session", o.Session, "-o", decPath, encPath}); err != nil {
		t.Fatalf("bundle age decrypt failed: %v", err)
	}
	gotPlain, err := os.ReadFile(decPath)
	if err != nil || string(gotPlain) != "vault-age-payload" {
		t.Fatalf("unexpected decrypted output: %q, %v", gotPlain, err)
	}

	// Verify session file intact, zero prompts, zero revokes, single bridge reused, temp dirs cleaned.
	afterBytes, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(origBytes, afterBytes) {
		t.Fatalf("session file changed or disappeared: err=%v", err)
	}
	if h.submitCount.Load() != 0 || h.revokeCount.Load() != 0 {
		t.Fatalf("unexpected prompts/revokes: submits=%d revokes=%d", h.submitCount.Load(), h.revokeCount.Load())
	}
	if starts.Load() != 1 {
		t.Fatalf("expected 1 shared bridge start, got %d", starts.Load())
	}
	for _, td := range tempDirs {
		if _, err := os.Stat(td); !os.IsNotExist(err) {
			t.Fatalf("temp SSH dir not cleaned up: %s", td)
		}
	}
}

func TestExplicitSessionFailsClosedWithZeroPrompts(t *testing.T) {
	h := newLeaseTestHarness(t)
	h.installBridgeHook(t)
	installStubCLIs(t)

	sshKey := genTestSSHKey(t, "work")
	origExec := runManagedSSHExec
	runManagedSSHExec = func(ctx context.Context, cmd string, nativeArgs []string, socket string) error {
		t.Error("SSH child should never execute for failing session")
		return errors.New("unexpected exec")
	}
	defer func() { runManagedSSHExec = origExec }()

	baseOpts := vaultOptions{
		Config:   h.configPath,
		Session:  "missing-session",
		Reason:   "Should fail closed without prompts",
		Duration: 15 * time.Minute,
		Timeout:  5 * time.Second,
	}

	assertZeroPrompts := func(t *testing.T, fn func() error, wantSubstr string) {
		t.Helper()
		h.submitCount.Store(0)
		h.revokeCount.Store(0)
		err := fn()
		if err == nil {
			t.Fatalf("expected error containing %q, got nil", wantSubstr)
		}
		if wantSubstr != "" && !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(wantSubstr)) {
			t.Fatalf("error = %q, want substring %q", err.Error(), wantSubstr)
		}
		if h.submitCount.Load() != 0 || h.revokeCount.Load() != 0 {
			t.Fatalf("fail-closed violation: submits=%d revokes=%d", h.submitCount.Load(), h.revokeCount.Load())
		}
	}

	t.Run("missing session across tools", func(t *testing.T) {
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), baseOpts, "ssh", []string{"node-1", "id"}) }, "not found")
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), baseOpts, "scp", []string{"a", "node-1:/tmp/a"}) }, "not found")
		assertZeroPrompts(t, func() error { return wrapVault(context.Background(), baseOpts, "aws", []string{"s3", "ls"}) }, "not found")
		assertZeroPrompts(t, func() error { return wrapVault(context.Background(), baseOpts, "github", []string{"pr", "list"}) }, "not found")
		assertZeroPrompts(t, func() error { return apiVault(context.Background(), baseOpts, []string{"github", "GET", "/user"}) }, "not found")
		assertZeroPrompts(t, func() error { return awsSTSCommand(context.Background(), baseOpts, []string{"--identity", "aws2026"}) }, "not found")
		decOut := filepath.Join(t.TempDir(), "should-not-exist.txt")
		assertZeroPrompts(t, func() error {
			return managedCrypt(context.Background(), baseOpts, "decrypt", []string{"--session", baseOpts.Session, "-o", decOut})
		}, "not found")
		if _, err := os.Stat(decOut); !os.IsNotExist(err) {
			t.Fatalf("decrypt created output file despite invalid session")
		}
	})

	t.Run("invalid session name", func(t *testing.T) {
		bad := baseOpts
		bad.Session = "../escape"
		assertZeroPrompts(t, func() error { return wrapVault(context.Background(), bad, "aws", []string{"s3", "ls"}) }, "session name")
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), bad, "ssh", []string{"node-1", "id"}) }, "session name")
	})

	t.Run("corrupt json, symlink, and unsafe mode", func(t *testing.T) {
		sessDir := filepath.Join(filepath.Dir(h.configPath), "sessions")
		_ = os.MkdirAll(sessDir, 0700)
		corrupt := filepath.Join(sessDir, "corrupt.json")
		_ = os.WriteFile(corrupt, []byte("{not-json"), 0600)
		o := baseOpts
		o.Session = "corrupt"
		assertZeroPrompts(t, func() error { return wrapVault(context.Background(), o, "aws", []string{"s3", "ls"}) }, "malformed")

		target := filepath.Join(t.TempDir(), "target.json")
		_ = os.WriteFile(target, []byte("{}"), 0600)
		sym := filepath.Join(sessDir, "sym.json")
		_ = os.Symlink(target, sym)
		o.Session = "sym"
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), o, "ssh", []string{"node-1", "id"}) }, "unsafe")

		openPerm := filepath.Join(sessDir, "open.json")
		_ = os.WriteFile(openPerm, []byte("{}"), 0644)
		o.Session = "open"
		assertZeroPrompts(t, func() error { return wrapVault(context.Background(), o, "github", []string{"api", "/user"}) }, "unsafe")
	})

	t.Run("mismatched config, device sig, agent, endpoint", func(t *testing.T) {
		o, s, _ := h.seedSession(t, "mismatch-sess", "ssh", "work", "ssh", nil, leaseSecretSpec{
			secret:  sshKey.pem,
			pubKey:  sshKey.pubLine,
			expires: time.Now().UTC().Add(15 * time.Minute),
		}, 15*time.Minute)
		badAgent := o
		badAgent.Agent = "wrong-agent"
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), badAgent, "ssh", []string{"node-1", "id"}) }, "different signing agent")
		badURL := o
		badURL.AgentURL = "https://other.invalid"
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), badURL, "ssh", []string{"node-1", "id"}) }, "different signing agent endpoint")

		// Tamper saved session config field.
		file, _ := managedFile(o)
		s2 := s
		s2.Config = s.Config + ".other"
		b, _ := json.Marshal(s2)
		_ = device.SavePrivate(file, b)
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), o, "ssh", []string{"node-1", "id"}) }, "configuration")

		// Tamper request signature.
		s3 := s
		s3.Pending.Request.Reason = "tampered reason"
		b, _ = json.Marshal(s3)
		_ = device.SavePrivate(file, b)
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), o, "ssh", []string{"node-1", "id"}) }, "signature")
	})

	t.Run("expired, revoked, declined, pending, 404", func(t *testing.T) {
		expO, expS, _ := h.seedSession(t, "expired-sess", "ssh", "work", "ssh", nil, leaseSecretSpec{
			secret:  sshKey.pem,
			pubKey:  sshKey.pubLine,
			expires: time.Now().UTC().Add(-time.Minute),
		}, 15*time.Minute)
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), expO, "ssh", []string{"node-1", "id"}) }, "expired")

		h.mu.Lock()
		h.forceStatus[expS.Pending.Request.ID] = 404
		h.mu.Unlock()
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), expO, "ssh", []string{"node-1", "id"}) }, "no longer active")
		// With an authentic saved expired owner Authorization, 404 reports expired.
		expFile, _ := managedFile(expO)
		var expAuth vaultwire.Authorization
		expAuth.RequestID = expS.Pending.Request.ID
		expAuth.RequestHash = vaultwire.Digest(expS.Pending.Signed.Payload)
		expAuth.AgentPublic = h.agentCfg.Device.PublicKey
		expAuth.ExpiresAt = time.Now().UTC().Add(-time.Minute)
		expAuthSigned, _ := vaultwire.Sign(h.ownerKey, "authorization", expAuth)
		expS.Authorization = &expAuthSigned
		expRaw, _ := json.Marshal(expS)
		_ = device.SavePrivate(expFile, expRaw)
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), expO, "ssh", []string{"node-1", "id"}) }, "expired")
		stO, stS, _ := h.seedSession(t, "revoked-sess", "ssh", "work", "ssh", nil, leaseSecretSpec{
			secret:  sshKey.pem,
			pubKey:  sshKey.pubLine,
			expires: time.Now().UTC().Add(15 * time.Minute),
		}, 15*time.Minute)
		h.mu.Lock()
		st := h.requests[stS.Pending.Request.ID]
		st.Status = "revoked"
		h.requests[stS.Pending.Request.ID] = st
		h.mu.Unlock()
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), stO, "ssh", []string{"node-1", "id"}) }, "revoked")

		h.mu.Lock()
		st.Status = "completed"
		h.requests[stS.Pending.Request.ID] = st
		h.mu.Unlock()
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), stO, "ssh", []string{"node-1", "id"}) }, "completed")

		h.mu.Lock()
		h.forceStatus[stS.Pending.Request.ID] = 404
		h.mu.Unlock()
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), stO, "ssh", []string{"node-1", "id"}) }, "no longer active")

		decO, _, _ := h.seedSession(t, "declined-sess", "ssh", "work", "ssh", nil, leaseSecretSpec{decline: true}, 15*time.Minute)
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), decO, "ssh", []string{"node-1", "id"}) }, "declined")

		// Pending session.
		pendO := baseOpts
		pendO.Session = "pending-sess"
		pendQ := vaultwire.Request{
			ID:           device.RandomID(),
			DeviceID:     h.clientCfg.Device.ID,
			AgentID:      h.agentCfg.Device.ID,
			Session:      pendO.Session,
			Reason:       "Still waiting for approval",
			Kind:         "ssh",
			Identity:     "work",
			IdentityType: "ssh",
			Duration:     900,
			CreatedAt:    time.Now().UTC(),
			ExpiresAt:    time.Now().UTC().Add(10 * time.Minute),
			Managed:      true,
		}
		pendSigned, _ := vaultwire.Sign(h.clientCfg.PrivateKey, "request", pendQ)
		pendSaved := savedSession{Config: h.configPath, Endpoint: h.agentSrv.URL, Pending: device.Pending{Request: pendQ, Signed: pendSigned}}
		pendFile, _ := managedFile(pendO)
		pendRaw, _ := json.Marshal(pendSaved)
		_ = device.SavePrivate(pendFile, pendRaw)
		h.mu.Lock()
		h.requests[pendQ.ID] = vaultwire.RequestState{ID: pendQ.ID, Session: pendQ.Session, Status: "pending", Signed: pendSigned, ExpiresAt: pendQ.ExpiresAt}
		h.mu.Unlock()
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), pendO, "ssh", []string{"node-1", "id"}) }, "pending")
	})

	t.Run("capability and scope mismatches", func(t *testing.T) {
		sshOnlyO, _, _ := h.seedSession(t, "ssh-only", "ssh", "work", "ssh", nil, leaseSecretSpec{
			secret:  sshKey.pem,
			pubKey:  sshKey.pubLine,
			expires: time.Now().UTC().Add(15 * time.Minute),
		}, 15*time.Minute)
		assertZeroPrompts(t, func() error { return wrapVault(context.Background(), sshOnlyO, "aws", []string{"s3", "ls"}) }, "not a bundle lease")
		assertZeroPrompts(t, func() error { return wrapVault(context.Background(), sshOnlyO, "github", []string{"api", "/user"}) }, "not a bundle lease")
		assertZeroPrompts(t, func() error { return apiVault(context.Background(), sshOnlyO, []string{"github", "GET", "/user"}) }, "not a bundle lease")
		wrongID := sshOnlyO
		wrongID.Identity = "other"
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), wrongID, "ssh", []string{"node-1", "id"}) }, "not \"other\"")

		awsOnlyO, _, _ := h.seedSession(t, "aws-only", "bundle", "", "bundle",
			[]vaultwire.RequestItem{{Kind: "aws-sts", Identity: "aws2026", IdentityType: "aws", AWSMode: "sts", RoleARN: "arn:aws:iam::123456789012:role/deploy"}},
			leaseSecretSpec{
				items: []vaultwire.ApprovalItem{{
					Kind: "aws-sts", Identity: "aws2026", IdentityID: "aws-1", IdentityType: "aws", AWSMode: "sts",
					RoleARN: "arn:aws:iam::123456789012:role/deploy",
					Secret:  []byte(`{"provider":"aws","fields":{"accessKeyId":"AKIAEXAMPLE00000001","secretAccessKey":"secret","region":"eu-west-2"}}`),
				}},
				expires: time.Now().UTC().Add(15 * time.Minute),
			}, 15*time.Minute)
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), awsOnlyO, "ssh", []string{"node-1", "id"}) }, "does not authorize ssh")
		assertZeroPrompts(t, func() error { return managedSSH(context.Background(), awsOnlyO, "scp", []string{"a", "node-1:/b"}) }, "does not authorize ssh")
		assertZeroPrompts(t, func() error { return managedCrypt(context.Background(), awsOnlyO, "decrypt", []string{"--session", awsOnlyO.Session}) }, "does not authorize age")
		badRole := awsOnlyO
		badRole.RoleARN = "arn:aws:iam::123456789012:role/other"
		assertZeroPrompts(t, func() error { return wrapVault(context.Background(), badRole, "aws", []string{"s3", "ls"}) }, "rolearn")
		directDowngrade := awsOnlyO
		directDowngrade.Identity = "aws2026"
		assertZeroPrompts(t, func() error {
			_, err := fetchBundleCredentials(context.Background(), directDowngrade, vaultwire.BundleCredentialQuery{
				Identity: "aws2026", IdentityType: "aws", AWSMode: "direct",
			})
			return err
		}, "temporary sts")
	})
}

func TestMultiSSHBundleWithExplicitIdentity(t *testing.T) {
	h := newLeaseTestHarness(t)
	starts, _ := h.installBridgeHook(t)
	k1 := genTestSSHKey(t, "alpha")
	k2 := genTestSSHKey(t, "beta")

	o, _, _ := h.seedSession(t, "multi-ssh", "bundle", "", "bundle",
		[]vaultwire.RequestItem{
			{Kind: "ssh", Identity: "alpha", IdentityType: "ssh"},
			{Kind: "ssh", Identity: "beta", IdentityType: "ssh"},
		},
		leaseSecretSpec{
			items: []vaultwire.ApprovalItem{
				{Kind: "ssh", Identity: "alpha", IdentityID: "s1", IdentityType: "ssh", PublicKey: k1.pubLine, Secret: k1.pem},
				{Kind: "ssh", Identity: "beta", IdentityID: "s2", IdentityType: "ssh", PublicKey: k2.pubLine, Secret: k2.pem},
			},
			expires: time.Now().UTC().Add(15 * time.Minute),
		}, 15*time.Minute)

	origExec := runManagedSSHExec
	var seenKey ssh.PublicKey
	runManagedSSHExec = func(ctx context.Context, cmd string, nativeArgs []string, socket string) error {
		verifyAgentSocketSigns(t, socket, seenKey)
		return nil
	}
	defer func() { runManagedSSHExec = origExec }()

	if err := managedSSH(context.Background(), o, "ssh", []string{"node-1", "id"}); err == nil || !strings.Contains(err.Error(), "multiple SSH identities") {
		t.Fatalf("expected ambiguous multi-SSH error, got %v", err)
	}
	o1 := o
	o1.Identity = "alpha"
	seenKey = k1.pub
	if err := managedSSH(context.Background(), o1, "ssh", []string{"node-1", "id"}); err != nil {
		t.Fatalf("alpha ssh failed: %v", err)
	}
	o2 := o
	o2.Identity = "beta"
	seenKey = k2.pub
	if err := managedSSH(context.Background(), o2, "ssh", []string{"node-1", "id"}); err != nil {
		t.Fatalf("beta ssh failed: %v", err)
	}
	if starts.Load() != 2 || h.submitCount.Load() != 0 || h.revokeCount.Load() != 0 {
		t.Fatalf("unexpected counts: starts=%d submits=%d revokes=%d", starts.Load(), h.submitCount.Load(), h.revokeCount.Load())
	}
}

func TestConcurrentBundleUseStartsSingleBridgeAndPreservesSession(t *testing.T) {
	h := newLeaseTestHarness(t)
	starts, _ := h.installBridgeHook(t)
	installStubCLIs(t)

	sshKey := genTestSSHKey(t, "work")
	o, _, origBytes := h.seedSession(t, "concurrent-bundle", "bundle", "", "bundle",
		[]vaultwire.RequestItem{
			{Kind: "ssh", Identity: "work", IdentityType: "ssh"},
			{Kind: "aws-sts", Identity: "aws2026", IdentityType: "aws", AWSMode: "sts"},
			{Kind: "credentials", Identity: "gh-main", IdentityType: "github"},
		},
		leaseSecretSpec{
			pubKey: sshKey.pubLine,
			items: []vaultwire.ApprovalItem{
				{Kind: "ssh", Identity: "work", IdentityID: "s1", IdentityType: "ssh", PublicKey: sshKey.pubLine, Secret: sshKey.pem},
				{Kind: "aws-sts", Identity: "aws2026", IdentityID: "a1", IdentityType: "aws", AWSMode: "sts", Secret: []byte(`{"provider":"aws","fields":{"accessKeyId":"AKIAEXAMPLE00000001","secretAccessKey":"secret","region":"eu-west-2"}}`)},
				{Kind: "credentials", Identity: "gh-main", IdentityID: "g1", IdentityType: "github", Secret: []byte(`{"provider":"github","fields":{"token":"ghp_bundle_fixture_token"}}`)},
			},
			expires: time.Now().UTC().Add(15 * time.Minute),
		}, 15*time.Minute)

	origExec := runManagedSSHExec
	runManagedSSHExec = func(ctx context.Context, cmd string, nativeArgs []string, socket string) error {
		verifyAgentSocketSigns(t, socket, sshKey.pub)
		return nil
	}
	defer func() { runManagedSSHExec = origExec }()

	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := 0; i < 4; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			errs <- managedSSH(context.Background(), o, "ssh", []string{"node-1", "uptime"})
		}()
		go func() {
			defer wg.Done()
			errs <- wrapVault(context.Background(), o, "aws", []string{"sts", "get-caller-identity"})
		}()
		go func() {
			defer wg.Done()
			errs <- wrapVault(context.Background(), o, "github", []string{"api", "/user"})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent call failed: %v", err)
		}
	}
	if starts.Load() != 1 {
		t.Fatalf("expected exactly 1 bridge start under lock, got %d", starts.Load())
	}
	if h.submitCount.Load() != 0 || h.revokeCount.Load() != 0 {
		t.Fatalf("unexpected submits/revokes: %d/%d", h.submitCount.Load(), h.revokeCount.Load())
	}
	file, _ := managedFile(o)
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(origBytes, after) {
		t.Fatalf("session file altered during concurrent use: err=%v", err)
	}
}

func TestBridgeCleanupOnRevokeExpiryAndStaleSocketRecovery(t *testing.T) {
	h := newLeaseTestHarness(t)
	starts, _ := h.installBridgeHook(t)
	sshKey := genTestSSHKey(t, "work")

	o, s, _ := h.seedSession(t, "cleanup-sess", "ssh", "work", "ssh", nil, leaseSecretSpec{
		secret:  sshKey.pem,
		pubKey:  sshKey.pubLine,
		expires: time.Now().UTC().Add(5 * time.Second),
	}, 15*time.Minute)
	socket, err := managedSocket(s)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate stale dead socket left behind on disk; ensureManagedBridge must recover it under lock.
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = os.Chmod(socket, 0600)
	_ = ln.Close()

	origExec := runManagedSSHExec
	runManagedSSHExec = func(ctx context.Context, cmd string, nativeArgs []string, sock string) error {
		verifyAgentSocketSigns(t, sock, sshKey.pub)
		return nil
	}
	defer func() { runManagedSSHExec = origExec }()

	if err := managedSSH(context.Background(), o, "ssh", []string{"node-1", "id"}); err != nil {
		t.Fatalf("stale socket recovery failed: %v", err)
	}
	if starts.Load() != 1 {
		t.Fatalf("expected 1 bridge start, got %d", starts.Load())
	}

	// Wait for lease expiry: bridge must exit and unlink its socket.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(socket); os.IsNotExist(err) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Fatalf("bridge socket still exists after expiry: %s", socket)
	}
	if err := managedSSH(context.Background(), o, "ssh", []string{"node-1", "id"}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "expired") {
		t.Fatalf("expected expired error after expiry, got %v", err)
	}
	if h.submitCount.Load() != 0 {
		t.Fatalf("expired session prompted again: submits=%d", h.submitCount.Load())
	}

	// Verify revocation also terminates the bridge, unlinks its socket, and fails closed with zero prompts.
	revO, revS, _ := h.seedSession(t, "revoke-cleanup-sess", "ssh", "work", "ssh", nil, leaseSecretSpec{
		secret:  sshKey.pem,
		pubKey:  sshKey.pubLine,
		expires: time.Now().UTC().Add(15 * time.Minute),
	}, 15*time.Minute)
	revSock, err := managedSocket(revS)
	if err != nil {
		t.Fatal(err)
	}
	if err := managedSSH(context.Background(), revO, "ssh", []string{"node-1", "id"}); err != nil {
		t.Fatalf("revoke test initial ssh failed: %v", err)
	}
	h.mu.Lock()
	rst := h.requests[revS.Pending.Request.ID]
	rst.Status = "revoked"
	h.requests[revS.Pending.Request.ID] = rst
	h.mu.Unlock()
	h.agent.RevokeRequest(revS.Pending.Request.ID)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(revSock); os.IsNotExist(err) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := os.Lstat(revSock); !os.IsNotExist(err) {
		t.Fatalf("bridge socket still exists after revocation: %s", revSock)
	}
	if err := managedSSH(context.Background(), revO, "ssh", []string{"node-1", "id"}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "revoked") {
		t.Fatalf("expected revoked error after revocation, got %v", err)
	}
	if h.submitCount.Load() != 0 {
		t.Fatalf("revoked session prompted again: submits=%d", h.submitCount.Load())
	}

	// Symlink at socket path pointing to a live Unix socket must be refused without dialing or touching target.
	liveSockDir, err := os.MkdirTemp("/tmp", "vt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(liveSockDir) })
	liveSockPath := filepath.Join(liveSockDir, "live.sock")
	liveLn, err := net.Listen("unix", liveSockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer liveLn.Close()
	_ = os.Chmod(liveSockPath, 0600)
	liveAccepted := make(chan struct{}, 1)
	go func() {
		if c, err := liveLn.Accept(); err == nil {
			liveAccepted <- struct{}{}
			_ = c.Close()
		}
	}()
	o2, s2, _ := h.seedSession(t, "sym-sock", "ssh", "work", "ssh", nil, leaseSecretSpec{
		secret:  sshKey.pem,
		pubKey:  sshKey.pubLine,
		expires: time.Now().UTC().Add(15 * time.Minute),
	}, 15*time.Minute)
	sock2, _ := managedSocket(s2)
	_ = os.Symlink(liveSockPath, sock2)
	defer os.Remove(sock2)
	if err := managedSSH(context.Background(), o2, "ssh", []string{"node-1", "id"}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "unsafe") {
		t.Fatalf("symlink to live Unix socket was accepted or gave wrong error: %v", err)
	}
	select {
	case <-liveAccepted:
		t.Fatal("ensureManagedBridge dialed through a symlink to a live socket")
	default:
	}
	if _, err := os.Lstat(liveSockPath); err != nil {
		t.Fatalf("symlink target socket was removed: %v", err)
	}
}

func TestOneOffOperationsPreservedWithoutTouchingCallerSession(t *testing.T) {
	h := newLeaseTestHarness(t)
	h.installBridgeHook(t)
	installStubCLIs(t)
	h.autoApprove.Store(true)

	sshKey := genTestSSHKey(t, "caller")
	callerO, _, callerBytes := h.seedSession(t, "caller-sess", "ssh", "caller", "ssh", nil, leaseSecretSpec{
		secret:  sshKey.pem,
		pubKey:  sshKey.pubLine,
		expires: time.Now().UTC().Add(15 * time.Minute),
	}, 15*time.Minute)
	callerFile, _ := managedFile(callerO)

	origExec := runManagedSSHExec
	runManagedSSHExec = func(ctx context.Context, cmd string, nativeArgs []string, socket string) error {
		conn, err := net.DialTimeout("unix", socket, 2*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		keys, err := agent.NewClient(conn).List()
		if err != nil || len(keys) != 1 {
			return fmt.Errorf("expected 1 key on one-off bridge, got %v err=%v", keys, err)
		}
		return nil
	}
	defer func() { runManagedSSHExec = origExec }()

	oneOff := vaultOptions{
		Config:   h.configPath,
		Identity: "work",
		Reason:   "One-off SSH diagnostic command",
		Agent:    h.agentCfg.Device.ID,
		AgentURL: h.agentSrv.URL,
		Duration: 5 * time.Minute,
		Timeout:  10 * time.Second,
	}
	if err := managedSSH(context.Background(), oneOff, "ssh", []string{"node-1", "date"}); err != nil {
		t.Fatalf("one-off ssh failed: %v", err)
	}
	if h.submitCount.Load() != 1 || h.revokeCount.Load() != 1 {
		t.Fatalf("one-off ssh expected 1 submit and 1 revoke, got %d/%d", h.submitCount.Load(), h.revokeCount.Load())
	}

	// Also verify deliberate one-off wrapVault prompts once, revokes on exit, and preserves caller session.
	h.submitCount.Store(0)
	h.revokeCount.Store(0)
	selfGH := vaultOptions{
		Config:   h.configPath,
		Identity: "gh-main",
		Reason:   "One-off GitHub API check",
		Duration: 5 * time.Minute,
		Timeout:  10 * time.Second,
	}
	if err := wrapVault(context.Background(), selfGH, "github", []string{"api", "/user"}); err != nil {
		t.Fatalf("one-off github wrapVault failed: %v", err)
	}
	if h.submitCount.Load() != 1 || h.revokeCount.Load() != 1 {
		t.Fatalf("one-off github wrapVault expected 1 submit and 1 revoke, got %d/%d", h.submitCount.Load(), h.revokeCount.Load())
	}
	after, err := os.ReadFile(callerFile)
	if err != nil || !bytes.Equal(callerBytes, after) {
		t.Fatalf("caller session file changed during one-off operations: err=%v", err)
	}
}

func TestNativeSSHInheritedBundleSocketAndStrictHostLease(t *testing.T) {
	h := newLeaseTestHarness(t)
	h.installBridgeHook(t)
	k1 := genTestSSHKey(t, "work")
	k2 := genTestSSHKey(t, "other")

	o, s, _ := h.seedSession(t, "bundle-inherit", "bundle", "", "bundle",
		[]vaultwire.RequestItem{
			{Kind: "ssh", Identity: "work", IdentityType: "ssh"},
			{Kind: "credentials", Identity: "gh-main", IdentityType: "github"},
		},
		leaseSecretSpec{
			pubKey: k1.pubLine,
			items: []vaultwire.ApprovalItem{
				{Kind: "ssh", Identity: "work", IdentityID: "s1", IdentityType: "ssh", PublicKey: k1.pubLine, Secret: k1.pem},
				{Kind: "credentials", Identity: "gh-main", IdentityID: "g1", IdentityType: "github", Secret: []byte(`{"provider":"github","fields":{"token":"ghp_bundle_fixture_token"}}`)},
			},
			expires: time.Now().UTC().Add(15 * time.Minute),
		}, 15*time.Minute)

	c := h.client
	active, err := loadActiveManagedSession(context.Background(), o, c)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := ensureManagedBridge(context.Background(), c, active, "")
	if err != nil {
		t.Fatal(err)
	}

	hostOpts := o
	hostOpts.Session = "ssh-node-1"
	hostOpts.Identity = "work"
	hostOpts.Reason = "Native host SSH rule"
	if err := validateInheritedNative(context.Background(), hostOpts, c, socket); err != nil {
		t.Fatalf("expected valid single-SSH bundle socket to be inherited: %v", err)
	}
	wrongID := hostOpts
	wrongID.Identity = "other"
	if err := validateInheritedNative(context.Background(), wrongID, c, socket); err == nil {
		t.Fatal("mismatched identity inherited bundle socket")
	}
	if err := validateNativeScope(hostOpts, c, s, false); err == nil {
		t.Fatal("non-inherited ensureNativeSSH must reject bundle lease")
	}

	// Multi-SSH bundle: identity-scoped socket inherits only for its matching identity.
	mo, ms, _ := h.seedSession(t, "multi-inherit", "bundle", "", "bundle",
		[]vaultwire.RequestItem{
			{Kind: "ssh", Identity: "work", IdentityType: "ssh"},
			{Kind: "ssh", Identity: "other", IdentityType: "ssh"},
		},
		leaseSecretSpec{
			items: []vaultwire.ApprovalItem{
				{Kind: "ssh", Identity: "work", IdentityID: "s1", IdentityType: "ssh", PublicKey: k1.pubLine, Secret: k1.pem},
				{Kind: "ssh", Identity: "other", IdentityID: "s2", IdentityType: "ssh", PublicKey: k2.pubLine, Secret: k2.pem},
			},
			expires: time.Now().UTC().Add(15 * time.Minute),
		}, 15*time.Minute)
	mActive, err := loadActiveManagedSession(context.Background(), mo, c)
	if err != nil {
		t.Fatal(err)
	}
	mSock, err := ensureManagedBridge(context.Background(), c, mActive, "work")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateInheritedNative(context.Background(), hostOpts, c, mSock); err != nil {
		t.Fatalf("multi-SSH bundle socket failed inheritance for matching identity: %v", err)
	}
	if err := validateInheritedNative(context.Background(), wrongID, c, mSock); err == nil {
		t.Fatal("multi-SSH bundle socket inherited for wrong identity")
	}
	// Revoked bundle must be rejected with zero prompts.
	h.mu.Lock()
	mst := h.requests[ms.Pending.Request.ID]
	mst.Status = "revoked"
	h.requests[ms.Pending.Request.ID] = mst
	h.mu.Unlock()
	if err := validateInheritedNative(context.Background(), hostOpts, c, mSock); err == nil {
		t.Fatal("revoked bundle socket was inherited")
	}
	if h.submitCount.Load() != 0 {
		t.Fatalf("inherited bundle validation submitted %d prompts", h.submitCount.Load())
	}
}

func TestRequestAndRenewDoNotOverwriteActiveOrUnverifiableSession(t *testing.T) {
	h := newLeaseTestHarness(t)
	sshKey := genTestSSHKey(t, "work")
	o, s, origBytes := h.seedSession(t, "protect-sess", "ssh", "work", "ssh", nil, leaseSecretSpec{
		secret:  sshKey.pem,
		pubKey:  sshKey.pubLine,
		expires: time.Now().UTC().Add(15 * time.Minute),
	}, 15*time.Minute)
	file, _ := managedFile(o)

	// Active session: request must refuse.
	reqArgs := []string{"--session", o.Session, "--identity", "work", "--reason", "Attempt overwrite active", "--duration", "15m", "--no-wait"}
	if err := managedCommand(context.Background(), o, "request", reqArgs); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected request to refuse active session, got %v", err)
	}
	// Transient 503 on status: request must refuse to overwrite.
	h.mu.Lock()
	h.forceStatus[s.Pending.Request.ID] = 503
	h.mu.Unlock()
	if err := managedCommand(context.Background(), o, "request", reqArgs); err == nil || !strings.Contains(err.Error(), "cannot be verified") {
		t.Fatalf("expected request to refuse unverifiable session, got %v", err)
	}
	// Zero ExpiresAt on approved state: request must still refuse to overwrite.
	h.mu.Lock()
	delete(h.forceStatus, s.Pending.Request.ID)
	st := h.requests[s.Pending.Request.ID]
	st.ExpiresAt = time.Time{}
	h.requests[s.Pending.Request.ID] = st
	h.mu.Unlock()
	if err := managedCommand(context.Background(), o, "request", reqArgs); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected request to refuse approved session with zero ExpiresAt, got %v", err)
	}
	// renew --no-wait must refuse to overwrite an active session.
	if err := managedCommand(context.Background(), o, "renew", []string{"--session", o.Session, "--duration", "15m", "--no-wait"}); err == nil || !strings.Contains(err.Error(), "cannot overwrite") {
		t.Fatalf("expected renew --no-wait to refuse active session, got %v", err)
	}
	if h.submitCount.Load() != 0 || h.revokeCount.Load() != 0 {
		t.Fatalf("unexpected submits/revokes: %d/%d", h.submitCount.Load(), h.revokeCount.Load())
	}
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(origBytes, after) {
		t.Fatalf("session file changed during refused request/renew: err=%v", err)
	}
}


