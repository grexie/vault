// Package deviceagent holds approved keys on a user-controlled device. It never
// creates an SSH socket: authenticated encrypted RPC carries each operation.
package deviceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"github.com/grexie/vault/internal/awssts"
	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/hyperliquid"
	"github.com/grexie/vault/internal/identity"
	"github.com/grexie/vault/internal/keyparse"
	"github.com/grexie/vault/internal/provider"
	"github.com/grexie/vault/internal/vaultwire"
	"github.com/grexie/vault/internal/walletsign"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type bundleEntry struct {
	item   vaultwire.ApprovalItem
	ring   agent.Agent
	signer ssh.Signer
	age    age.Identity
	creds  *provider.Credentials
}

type lease struct {
	pending     device.Pending
	approval    *vaultwire.Approval
	ring        agent.Agent
	age         age.Identity
	bundle      []*bundleEntry
	used        map[string]time.Time
	oneShotUsed bool
	mcpTokenID  string
	stsClient   *awssts.Client
	activeConns map[string]func()
}
type Agent struct {
	client          *device.Client
	stsClient       *awssts.Client
	sshConfigPath   string
	knownHostsFiles []string
	mu              sync.Mutex
	leases          map[string]*lease
	mcpSessions     map[string]string // tokenID+"\x00"+session -> active requestID
	revokedTokens   map[string]time.Time
	sshStreams      map[string]*activeSSHStream
	capacity        chan struct{}
}

func New(c *device.Client) *Agent {
	return &Agent{
		client:        c,
		stsClient:     awssts.NewClient(),
		leases:        map[string]*lease{},
		mcpSessions:   map[string]string{},
		revokedTokens: map[string]time.Time{},
		sshStreams:    map[string]*activeSSHStream{},
		capacity:      make(chan struct{}, 32),
	}
}

// SetSTSClient overrides the AWS STS HTTP client (primarily for isolated tests).
func (a *Agent) SetSTSClient(c *awssts.Client) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stsClient = c
}

// SetSSHProxyConfig overrides ~/.ssh/config and known_hosts paths (for isolated tests).
func (a *Agent) SetSSHProxyConfig(configPath string, knownHosts []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sshConfigPath = configPath
	a.knownHostsFiles = append([]string(nil), knownHosts...)
}

// RevokeRequest immediately drops an in-memory lease and kills all active SSH connections using it.
func (a *Agent) RevokeRequest(id string) {
	if id == "" {
		return
	}
	a.mu.Lock()
	a.drop(id)
	a.mu.Unlock()
}

func (a *Agent) drop(id string) {
	if l := a.leases[id]; l != nil {
		kills := make([]func(), 0, len(l.activeConns))
		for k, fn := range l.activeConns {
			kills = append(kills, fn)
			delete(l.activeConns, k)
		}
		clear(l.pending.Private)
		if l.approval != nil {
			clear(l.approval.Secret)
			for i := range l.approval.Items {
				clear(l.approval.Items[i].Secret)
			}
		}
		if l.ring != nil {
			l.ring.RemoveAll()
		}
		for _, entry := range l.bundle {
			clear(entry.item.Secret)
			entry.signer = nil
			if entry.ring != nil {
				entry.ring.RemoveAll()
			}
			if entry.creds != nil {
				for k := range entry.creds.Fields {
					entry.creds.Fields[k] = ""
				}
				entry.creds.Fields = nil
			}
		}
		if l.mcpTokenID != "" && l.pending.Request.Session != "" {
			key := l.mcpTokenID + "\x00" + l.pending.Request.Session
			if a.mcpSessions[key] == id {
				delete(a.mcpSessions, key)
			}
		}
		delete(a.leases, id)
		for _, fn := range kills {
			go fn()
		}
	}
}
func (a *Agent) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id := range a.leases {
		a.drop(id)
	}
}
func (a *Agent) Run(ctx context.Context) {
	defer a.Close()
	go a.RunTunnel(ctx)
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	for {
		a.poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
func (a *Agent) poll(ctx context.Context) {
	var inbox struct {
		Requests []vaultwire.RequestState `json:"requests"`
	}
	poll, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if a.client.Call(poll, "/api/v1/device/inbox", struct{}{}, &inbox) != nil {
		a.Close()
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	present := map[string]bool{}
	for _, state := range inbox.Requests {
		q, decodeErr := vaultwire.DecodeRequest(state.Signed.Payload)
		if decodeErr != nil || !q.Managed || q.AgentID != a.client.Config.Device.ID || state.ID != q.ID || !time.Now().Before(state.ExpiresAt) {
			continue
		}
		if q.Kind != "ssh" && q.Kind != "age" && q.Kind != "ethereum" && q.Kind != "bitcoin" && q.Kind != "hyperliquid" && q.Kind != "wallet-sign" && q.Kind != "fortitude-verify" && q.Kind != "bundle" {
			continue
		}
		present[q.ID] = true
		l := a.leases[q.ID]
		if l == nil {
			if state.Receiver != nil {
				continue
			} // Restart destroys the receiver secret; require fresh approval.
			if state.Status != "pending" || len(a.leases) >= 128 {
				continue
			}
			key, e := vaultwire.NewKey()
			if e != nil {
				continue
			}
			receiver, e := vaultwire.Sign(a.client.Config.PrivateKey, "receiver", vaultwire.Receiver{RequestID: q.ID, RequestHash: vaultwire.Digest(state.Signed.Payload), PublicKey: key.PublicKey().Bytes(), ExpiresAt: q.ExpiresAt.Add(time.Duration(q.Duration) * time.Second)})
			if e != nil {
				continue
			}
			if a.client.Call(poll, "/api/v1/device/requests/"+q.ID+"/receiver", map[string]any{"receiver": receiver}, nil) != nil {
				continue
			}
			l = &lease{pending: device.Pending{Request: q, Signed: state.Signed, Private: key.Bytes(), Receiver: &receiver}, used: map[string]time.Time{}, stsClient: a.stsClient}
			a.leases[q.ID] = l
		}
		if l.approval != nil {
			if !time.Now().Before(l.approval.ExpiresAt) {
				a.drop(q.ID)
			}
			continue
		}
		if state.Status != "approved" {
			continue
		}
		approval, e := a.client.Approval(l.pending, state)
		if e != nil || vaultwire.ID(approval.RequesterPublic) != q.DeviceID || vaultwire.Verify(approval.RequesterPublic, "request", state.Signed, &q) != nil {
			a.drop(q.ID)
			continue
		}
		l.approval = &approval
		l.stsClient = a.stsClient
		if q.Kind == "bundle" {
			entries, e := buildBundleEntries(approval)
			if e != nil {
				a.drop(q.ID)
				continue
			}
			l.bundle = entries
			for i := range l.approval.Items {
				clear(l.approval.Items[i].Secret)
			}
			// If this renewal succeeded, update MCP session pointer and retire superseded lease.
			if l.mcpTokenID != "" && q.Session != "" {
				a.mcpSessions[l.mcpTokenID+"\x00"+q.Session] = q.ID
				if q.RenewOf != "" && q.RenewOf != q.ID {
					a.drop(q.RenewOf)
				}
			}
			continue
		}
		if q.Kind == "ssh" || q.Kind == "age" {
			key, e := keyparse.ParseRaw(approval.Secret, nil)
			if e != nil {
				a.drop(q.ID)
				continue
			}
			signer, e := ssh.NewSignerFromKey(key)
			if e != nil || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) != strings.TrimSpace(approval.PublicKey) {
				a.drop(q.ID)
				continue
			}
			if q.Kind == "ssh" {
				l.ring = agent.NewKeyring()
				lifetime := uint32(max(1, int64(time.Until(approval.ExpiresAt).Seconds())))
				e = l.ring.Add(agent.AddedKey{PrivateKey: key, Comment: q.Identity, LifetimeSecs: lifetime})
			} else {
				switch k := key.(type) {
				case ed25519.PrivateKey:
					l.age, e = agessh.NewEd25519Identity(k)
				case *ed25519.PrivateKey:
					l.age, e = agessh.NewEd25519Identity(*k)
				case *rsa.PrivateKey:
					l.age, e = agessh.NewRSAIdentity(k)
				default:
					e = errors.New("age requires RSA or Ed25519")
				}
			}
			if e != nil {
				a.drop(q.ID)
				continue
			}
			clear(l.approval.Secret)
		}
	}
	for id := range a.leases {
		if !present[id] {
			a.drop(id)
		}
	}
}

// Handler accepts only encrypted, freshly signed requests by the approved
// requester. A web origin, a relay cookie or possession of a lease ID is insufficient.
func (a *Agent) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "POST" || r.URL.Path != "/v1/rpc" || r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" {
			http.Error(w, "not found", 404)
			return
		}
		select {
		case a.capacity <- struct{}{}:
			defer func() { <-a.capacity }()
		default:
			http.Error(w, "busy", 429)
			return
		}
		var in struct {
			RequestID string             `json:"requestId"`
			Box       vaultwire.Envelope `json:"box"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 7*1024*1024)).Decode(&in) != nil {
			http.Error(w, "invalid request", 400)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		l := a.leases[in.RequestID]
		if l == nil || l.approval == nil || !time.Now().Before(l.approval.ExpiresAt) {
			http.Error(w, "agent is locked or awaiting approval", 423)
			return
		}
		check, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		state, e := a.client.Status(check, in.RequestID)
		if e != nil || state.Status != "approved" || !time.Now().Before(state.ExpiresAt) {
			a.drop(in.RequestID)
			http.Error(w, "approval no longer active", 403)
			return
		}
		raw, e := vaultwire.Open(l.pending.Private, "rpc:"+in.RequestID, in.Box)
		if e != nil {
			http.Error(w, "invalid request", 403)
			return
		}
		defer clear(raw)
		var signed vaultwire.Signed
		var q vaultwire.RPC
		if json.Unmarshal(raw, &signed) != nil || vaultwire.Verify(l.approval.RequesterPublic, "rpc", signed, &q) != nil || q.RequestID != in.RequestID || len(q.Nonce) < 24 || len(q.Nonce) > 64 || !vaultwire.ValidPublic(q.ReplyPublic) || !time.Now().Before(q.ExpiresAt) || time.Until(q.ExpiresAt) > time.Minute {
			http.Error(w, "request proof rejected", 403)
			return
		}
		for nonce, end := range l.used {
			if !time.Now().Before(end) {
				delete(l.used, nonce)
			}
		}
		if _, ok := l.used[q.Nonce]; ok || len(l.used) >= 1000 {
			http.Error(w, "request already used or rate exceeded", 409)
			return
		}
		l.used[q.Nonce] = q.ExpiresAt
		result := vaultwire.RPCResult{Nonce: q.Nonce, RequestHash: vaultwire.Digest(signed.Payload)}
		result.Data, e = l.executeContext(r.Context(), q)
		if e != nil {
			result.Error = e.Error()
			result.Data = nil
		}
		response, e := vaultwire.Sign(a.client.Config.PrivateKey, "rpc-response", result)
		if e != nil {
			http.Error(w, "signing failed", 500)
			return
		}
		b, _ := json.Marshal(response)
		defer clear(b)
		box, e := vaultwire.Seal(q.ReplyPublic, "rpc-response:"+in.RequestID+":"+q.Nonce, b)
		if e != nil {
			http.Error(w, "encryption failed", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(box)
	})
}
func (l *lease) execute(q vaultwire.RPC) ([]byte, error) {
	return l.executeContext(context.Background(), q)
}

func (l *lease) executeContext(ctx context.Context, q vaultwire.RPC) ([]byte, error) {
	if q.Method == "ping" {
		return []byte("ready"), nil
	}
	spec := l.pending.Request
	switch q.Method {
	case "bundle-info":
		if spec.Kind != "bundle" || l.approval == nil {
			return nil, errors.New("not a bundle lease")
		}
		items := make([]vaultwire.AuthorizedItem, 0, len(l.bundle))
		for _, entry := range l.bundle {
			items = append(items, vaultwire.AuthorizedItem{
				Kind:         entry.item.Kind,
				Identity:     entry.item.Identity,
				IdentityID:   entry.item.IdentityID,
				IdentityType: entry.item.IdentityType,
				Network:      entry.item.Network,
				PublicKey:    entry.item.PublicKey,
				AWSMode:      entry.item.AWSMode,
				RoleARN:      entry.item.RoleARN,
				SSHHost:           entry.item.SSHHost,
				SSHPort:           entry.item.SSHPort,
				SSHUser:           entry.item.SSHUser,
				SSHCommand:        entry.item.SSHCommand,
				ProxyJump:         entry.item.ProxyJump,
				UseSSHConfig:      entry.item.UseSSHConfig,
				SSHAllowSCP:       entry.item.SSHAllowSCP,
				SSHForwardTargets: entry.item.SSHForwardTargets,
			})
		}
		return json.Marshal(map[string]any{
			"requestId": spec.ID,
			"session":   spec.Session,
			"expiresAt": l.approval.ExpiresAt,
			"items":     items,
		})
	case "bundle-credential":
		if spec.Kind != "bundle" {
			return nil, errors.New("credential operation is outside this approval")
		}
		var query vaultwire.BundleCredentialQuery
		if len(q.Data) > 0 && json.Unmarshal(q.Data, &query) != nil {
			return nil, errors.New("invalid credential query")
		}
		return l.resolveBundleCredential(ctx, query)
	case "bundle-ssh":
		if spec.Kind != "bundle" {
			return nil, errors.New("SSH operation is outside this approval")
		}
		var query vaultwire.BundleSSHQuery
		if json.Unmarshal(q.Data, &query) != nil {
			return nil, errors.New("invalid bundle SSH query")
		}
		ring, err := l.findBundleRing(query.Identity)
		if err != nil {
			return nil, err
		}
		return executeSSHMessage(ring, query.Message)
	case "bundle-age":
		if spec.Kind != "bundle" {
			return nil, errors.New("age operation is outside this approval")
		}
		var query vaultwire.BundleAgeQuery
		if json.Unmarshal(q.Data, &query) != nil {
			return nil, errors.New("invalid bundle age query")
		}
		ageID, err := l.findBundleAge(query.Identity)
		if err != nil {
			return nil, err
		}
		if len(query.Header) > 65536 {
			return nil, errors.New("age header too large")
		}
		return age.DecryptHeader(query.Header, ageID)
	case "ssh":
		if spec.Kind == "bundle" {
			ring, err := l.findBundleRing("")
			if err != nil {
				return nil, err
			}
			return executeSSHMessage(ring, q.Data)
		}
		if spec.Kind != "ssh" || l.ring == nil {
			return nil, errors.New("SSH operation is outside this approval")
		}
		return executeSSHMessage(l.ring, q.Data)
	case "age":
		if spec.Kind == "bundle" {
			ageID, err := l.findBundleAge("")
			if err != nil {
				return nil, err
			}
			if len(q.Data) > 65536 {
				return nil, errors.New("age operation is outside this approval")
			}
			return age.DecryptHeader(q.Data, ageID)
		}
		if spec.Kind != "age" || l.age == nil || len(q.Data) > 65536 {
			return nil, errors.New("age operation is outside this approval")
		}
		if len(spec.Payload) > 0 {
			if l.oneShotUsed || !bytes.Equal(q.Data, spec.Payload) {
				return nil, errors.New("one-shot approval does not cover this document")
			}
			l.oneShotUsed = true
		}
		return age.DecryptHeader(q.Data, l.age)
	case "wallet-sign":
		if spec.Kind != "wallet-sign" || vaultwire.ValidateRequest(spec) != nil || !bytes.Equal(q.Data, spec.Payload) || l.oneShotUsed {
			return nil, errors.New("wallet action differs from the approved one-shot request")
		}
		if e := walletsign.CheckBinding(q.Data, spec.Identity, l.approval.IdentityID, spec.Network, l.approval.PublicKey); e != nil {
			return nil, e
		}
		l.oneShotUsed = true
		k, e := identity.EthereumKey(l.approval.Secret)
		if e != nil {
			return nil, e
		}
		defer k.D.SetInt64(0)
		defer clear(l.approval.Secret)
		return walletsign.Sign(k, q.Data)
	case "hyperliquid":
		if spec.Kind != "hyperliquid" || vaultwire.ValidateRequest(spec) != nil || !bytes.Equal(q.Data, spec.Payload) || l.oneShotUsed {
			return nil, errors.New("Hyperliquid action differs from the approved one-shot request")
		}
		if e := hyperliquid.CheckBinding(q.Data, spec.Network, l.approval.PublicKey); e != nil {
			return nil, e
		}
		l.oneShotUsed = true
		k, e := identity.EthereumKey(l.approval.Secret)
		if e != nil {
			return nil, e
		}
		defer k.D.SetInt64(0)
		defer clear(l.approval.Secret)
		return hyperliquid.Sign(k, q.Data)
	case "ethereum":
		if spec.Kind != "ethereum" || !bytes.Equal(q.Data, spec.Payload) || l.oneShotUsed {
			return nil, errors.New("transaction differs from the approved request")
		}
		l.oneShotUsed = true
		k, e := identity.EthereumKey(l.approval.Secret)
		if e != nil {
			return nil, e
		}
		defer k.D.SetInt64(0)
		return identity.SignEthereum(k, q.Data)
	case "bitcoin":
		if spec.Kind != "bitcoin" || !bytes.Equal(q.Data, spec.Payload) || l.oneShotUsed {
			return nil, errors.New("transaction differs from the approved request")
		}
		l.oneShotUsed = true
		k, e := identity.BitcoinKey(string(l.approval.Secret), spec.Network)
		if e != nil {
			return nil, e
		}
		defer k.Zero()
		return identity.SignBitcoin(k, q.Data, spec.Network)
	case "fortitude-verify":
		if spec.Kind != "fortitude-verify" || vaultwire.ValidateRequest(spec) != nil || !bytes.Equal(q.Data, spec.Payload) || l.oneShotUsed {
			return nil, errors.New("fortitude verification differs from the approved one-shot request")
		}
		l.oneShotUsed = true
		defer clear(l.approval.Secret)
		var ch identity.FortitudeCustodyChallenge
		if json.Unmarshal(q.Data, &ch) != nil {
			return nil, errors.New("invalid fortitude verification challenge")
		}
		proof, e := identity.VerifyFortitudeCustody(l.approval.Secret, ch)
		if e != nil {
			return nil, e
		}
		if proof.ReceivingAddress != l.approval.PublicKey {
			return nil, errors.New("fortitude wallet does not match approved public identity")
		}
		return json.Marshal(proof)
	}
	return nil, errors.New("unsupported device operation")
}
