package deviceagent

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/sshproxy"
	"github.com/grexie/vault/internal/vaultwire"
	"golang.org/x/crypto/ssh/agent"
)

type activeSSHStream struct {
	id        string
	leaseID   string
	stream    *sshproxy.Stream
	forward   *sshproxy.ForwardStream
	agentRing agent.Agent
	agentBuf  []byte
	e2e       *vaultwire.E2EStream
	sendFrame func(vaultwire.TunnelFrame) error
	cancel    context.CancelFunc
	mu        sync.Mutex
	closed    bool
}

func makeE2ESender(streamID string, e2e *vaultwire.E2EStream, rawSend func(vaultwire.TunnelFrame) error) func(vaultwire.TunnelFrame) error {
	if e2e == nil {
		return rawSend
	}
	// Serialize encryption + tunnel transmission so monotonic sequence numbers
	// always arrive in exact order even when stdout and stderr pump concurrently.
	var mu sync.Mutex
	sendEncrypted := func(inner vaultwire.E2EInnerFrame) error {
		plain, err := json.Marshal(inner)
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		ct, err := e2e.Encrypt(plain)
		if err != nil {
			return err
		}
		return rawSend(vaultwire.TunnelFrame{ID: streamID, Type: "ssh_data", Payload: ct})
	}
	return func(frame vaultwire.TunnelFrame) error {
		switch frame.Type {
		case "ssh_data":
			return sendEncrypted(vaultwire.E2EInnerFrame{Type: "data", Data: frame.Payload})
		case "ssh_stderr":
			return sendEncrypted(vaultwire.E2EInnerFrame{Type: "stderr", Data: frame.Payload})
		case "ssh_exit":
			return sendEncrypted(vaultwire.E2EInnerFrame{Type: "exit", Code: frame.ExitCode})
		case "ssh_close":
			if frame.Error != "" {
				_ = sendEncrypted(vaultwire.E2EInnerFrame{Type: "error", Err: frame.Error})
			}
			mu.Lock()
			defer mu.Unlock()
			return rawSend(vaultwire.TunnelFrame{ID: streamID, Type: "ssh_close"})
		default:
			return rawSend(frame)
		}
	}
}

func (a *Agent) setupE2EStream(streamID, host, mode string, openReq vaultwire.SSHStreamOpen) (*vaultwire.E2EStream, *vaultwire.Signed, error) {
	if !openReq.E2E {
		return nil, nil, nil
	}
	if !vaultwire.ValidPublic(openReq.ClientPub) {
		return nil, nil, errors.New("valid clientPub is required for E2E encryption")
	}
	nodeKey, err := vaultwire.NewKey()
	if err != nil {
		return nil, nil, err
	}
	salt, err := vaultwire.RandomSalt()
	if err != nil {
		return nil, nil, err
	}
	e2e, err := vaultwire.NewE2EStream(nodeKey.Bytes(), openReq.ClientPub, salt, streamID, true)
	if err != nil {
		return nil, nil, err
	}
	hs := vaultwire.E2EHandshake{
		StreamID:  streamID,
		ClientPub: openReq.ClientPub,
		NodePub:   nodeKey.PublicKey().Bytes(),
		Salt:      salt,
		Host:      host,
		Mode:      mode,
	}
	signed, err := vaultwire.Sign(a.client.Config.PrivateKey, "ssh-e2e", hs)
	if err != nil {
		return nil, nil, err
	}
	return e2e, &signed, nil
}

func (s *activeSSHStream) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	if s.stream != nil {
		_ = s.stream.Close()
	}
	if s.forward != nil {
		_ = s.forward.Close()
	}
}

func (l *lease) findBundleSSHProxy(identityName, host, user, command string, isShell bool) (*bundleEntry, error) {
	var matched []*bundleEntry
	for _, entry := range l.bundle {
		if entry.item.Kind != "ssh-proxy" || entry.signer == nil {
			continue
		}
		if identityName != "" && entry.item.Identity != identityName {
			continue
		}
		if host != "" && entry.item.SSHHost != host {
			continue
		}
		matched = append(matched, entry)
	}
	if len(matched) == 0 {
		return nil, errors.New("requested SSH host is not authorized in this lease")
	}
	if len(matched) > 1 {
		return nil, errors.New("multiple ssh-proxy targets match; specify host and identity")
	}
	entry := matched[0]
	if entry.item.SSHUser != "" && user != "" && user != entry.item.SSHUser {
		return nil, errors.New("requested SSH login user does not match the approved user")
	}
	if entry.item.SSHCommand != "" {
		if isShell {
			return nil, errors.New("this SSH approval is restricted to an exact command; interactive shell/raw proxy is not permitted")
		}
		if command != entry.item.SSHCommand {
			return nil, errors.New("command does not match the approved sshCommand")
		}
	}
	return entry, nil
}

func (a *Agent) registerLeaseConn(leaseID, connID string, kill func()) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	l := a.leases[leaseID]
	if l == nil || l.approval == nil || !time.Now().Before(l.approval.ExpiresAt) {
		return errors.New("lease is no longer active")
	}
	if l.activeConns == nil {
		l.activeConns = map[string]func(){}
	}
	l.activeConns[connID] = kill
	return nil
}

func (a *Agent) unregisterLeaseConn(leaseID, connID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if l := a.leases[leaseID]; l != nil && l.activeConns != nil {
		delete(l.activeConns, connID)
	}
}

func (a *Agent) sshResolveOpts(entry *bundleEntry, userOverride string) sshproxy.ResolveOptions {
	user := entry.item.SSHUser
	if user == "" {
		user = userOverride
	}
	a.mu.Lock()
	cfgPath := a.sshConfigPath
	khFiles := append([]string(nil), a.knownHostsFiles...)
	a.mu.Unlock()
	return sshproxy.ResolveOptions{
		Host:            entry.item.SSHHost,
		Port:            entry.item.SSHPort,
		User:            user,
		ProxyJump:       entry.item.ProxyJump,
		UseSSHConfig:    entry.item.UseSSHConfig,
		SSHConfigPath:   cfgPath,
		KnownHostsFiles: khFiles,
	}
}

func (a *Agent) execSSHProxy(ctx context.Context, grant vaultwire.MCPGrant, session, requestID, identityName, host, user, command, stdin string, timeoutSec int64) (sshproxy.ExecResult, error) {
	if strings.TrimSpace(command) == "" {
		return sshproxy.ExecResult{}, errors.New("command is required")
	}
	l, err := a.requireActiveMCPLease(ctx, grant.TokenID, requestID, session)
	if err != nil {
		return sshproxy.ExecResult{}, err
	}
	a.mu.Lock()
	entry, err := l.findBundleSSHProxy(identityName, host, user, command, false)
	if err != nil {
		a.mu.Unlock()
		return sshproxy.ExecResult{}, err
	}
	leaseID := l.pending.Request.ID
	leaseExp := l.approval.ExpiresAt
	signer := entry.signer
	a.mu.Unlock()

	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	if timeoutSec > 300 {
		timeoutSec = 300
	}
	deadline := time.Now().Add(time.Duration(timeoutSec) * time.Second)
	leaseLimited := false
	if leaseExp.Before(deadline) {
		deadline = leaseExp
		leaseLimited = true
	}
	runCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	connID := "exec-" + device.RandomID()[:16]
	var clientMu sync.Mutex
	var client *sshproxy.Client
	kill := func() {
		cancel()
		clientMu.Lock()
		c := client
		clientMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	}
	if err := a.registerLeaseConn(leaseID, connID, kill); err != nil {
		return sshproxy.ExecResult{}, err
	}
	defer a.unregisterLeaseConn(leaseID, connID)

	opts := a.sshResolveOpts(entry, user)
	dialed, err := sshproxy.Dial(runCtx, signer, opts)
	if err != nil {
		return sshproxy.ExecResult{}, err
	}
	clientMu.Lock()
	client = dialed
	clientMu.Unlock()
	defer dialed.Close()

	watchDone := make(chan struct{})
	defer close(watchDone)
	go a.watchLeaseDuringSSH(runCtx, leaseID, kill, watchDone)

	res, err := dialed.Exec(runCtx, command, stdin, 2*1024*1024)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			if leaseLimited && !time.Now().Before(leaseExp) {
				return res, errors.New("SSH lease expired while command was running")
			}
			msg := fmt.Sprintf("SSH command timed out after %ds (vault_ssh_exec is non-interactive and waits for the command to exit; for interactive TUIs like htop, run a one-shot command such as 'top -bn1' or 'ps aux', or open a PTY stream on /mcp/ssh/ws?mode=shell)", timeoutSec)
			if s := strings.TrimSpace(res.Stderr); s != "" {
				if len(s) > 512 {
					s = s[:512] + "..."
				}
				msg += "; stderr: " + s
			} else if s := strings.TrimSpace(res.Stdout); s != "" {
				if len(s) > 512 {
					s = s[:512] + "..."
				}
				msg += "; partial stdout: " + s
			}
			return res, errors.New(msg)
		}
		return res, err
	}
	return res, nil
}

func (a *Agent) scpUploadSSHProxy(ctx context.Context, grant vaultwire.MCPGrant, session, requestID, identityName, host, user, remotePath, mode, contentBase64 string) (map[string]any, error) {
	data, err := base64.StdEncoding.DecodeString(contentBase64)
	if err != nil {
		return nil, errors.New("content_base64 must be valid base64")
	}
	if len(data) > 4*1024*1024 {
		return nil, errors.New("SCP upload exceeds 4 MiB limit (use WebSocket SCP/SFTP for larger files)")
	}
	l, err := a.requireActiveMCPLease(ctx, grant.TokenID, requestID, session)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	entry, err := l.findBundleSSHProxy(identityName, host, user, "", false)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	if !entry.item.SSHAllowSCP {
		a.mu.Unlock()
		return nil, errors.New("SCP/SFTP was not authorized on this SSH lease (request with sshAllowScp: true)")
	}
	leaseID := l.pending.Request.ID
	leaseExp := l.approval.ExpiresAt
	signer := entry.signer
	a.mu.Unlock()

	deadline := time.Now().Add(120 * time.Second)
	if leaseExp.Before(deadline) {
		deadline = leaseExp
	}
	runCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	connID := "scp-up-" + device.RandomID()[:16]
	var clientMu sync.Mutex
	var client *sshproxy.Client
	kill := func() {
		cancel()
		clientMu.Lock()
		c := client
		clientMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	}
	if err := a.registerLeaseConn(leaseID, connID, kill); err != nil {
		return nil, err
	}
	defer a.unregisterLeaseConn(leaseID, connID)

	opts := a.sshResolveOpts(entry, user)
	dialed, err := sshproxy.Dial(runCtx, signer, opts)
	if err != nil {
		return nil, err
	}
	clientMu.Lock()
	client = dialed
	clientMu.Unlock()
	defer dialed.Close()

	watchDone := make(chan struct{})
	defer close(watchDone)
	go a.watchLeaseDuringSSH(runCtx, leaseID, kill, watchDone)

	if err := dialed.SCPUpload(runCtx, remotePath, mode, data); err != nil {
		return nil, err
	}
	return map[string]any{
		"uploaded":     true,
		"host":         dialed.Target.Alias,
		"resolvedHost": dialed.Target.Address(),
		"user":         dialed.Target.User,
		"remotePath":   remotePath,
		"bytes":        len(data),
	}, nil
}

func (a *Agent) scpDownloadSSHProxy(ctx context.Context, grant vaultwire.MCPGrant, session, requestID, identityName, host, user, remotePath string) (map[string]any, error) {
	l, err := a.requireActiveMCPLease(ctx, grant.TokenID, requestID, session)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	entry, err := l.findBundleSSHProxy(identityName, host, user, "", false)
	if err != nil {
		a.mu.Unlock()
		return nil, err
	}
	if !entry.item.SSHAllowSCP {
		a.mu.Unlock()
		return nil, errors.New("SCP/SFTP was not authorized on this SSH lease (request with sshAllowScp: true)")
	}
	leaseID := l.pending.Request.ID
	leaseExp := l.approval.ExpiresAt
	signer := entry.signer
	a.mu.Unlock()

	deadline := time.Now().Add(120 * time.Second)
	if leaseExp.Before(deadline) {
		deadline = leaseExp
	}
	runCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	connID := "scp-dl-" + device.RandomID()[:16]
	var clientMu sync.Mutex
	var client *sshproxy.Client
	kill := func() {
		cancel()
		clientMu.Lock()
		c := client
		clientMu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	}
	if err := a.registerLeaseConn(leaseID, connID, kill); err != nil {
		return nil, err
	}
	defer a.unregisterLeaseConn(leaseID, connID)

	opts := a.sshResolveOpts(entry, user)
	dialed, err := sshproxy.Dial(runCtx, signer, opts)
	if err != nil {
		return nil, err
	}
	clientMu.Lock()
	client = dialed
	clientMu.Unlock()
	defer dialed.Close()

	watchDone := make(chan struct{})
	defer close(watchDone)
	go a.watchLeaseDuringSSH(runCtx, leaseID, kill, watchDone)

	file, err := dialed.SCPDownload(runCtx, remotePath, 4*1024*1024)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"host":           dialed.Target.Alias,
		"resolvedHost":   dialed.Target.Address(),
		"user":           dialed.Target.User,
		"remotePath":     remotePath,
		"name":           file.Name,
		"mode":           file.Mode,
		"size":           file.Size,
		"content_base64": base64.StdEncoding.EncodeToString(file.Data),
	}, nil
}

func (a *Agent) watchLeaseDuringSSH(ctx context.Context, leaseID string, kill func(), done <-chan struct{}) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			checkCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			state, err := a.client.Status(checkCtx, leaseID)
			cancel()
			if err != nil || state.Status != "approved" || !time.Now().Before(state.ExpiresAt) {
				a.RevokeRequest(leaseID)
				kill()
				return
			}
		}
	}
}

func (a *Agent) handleSSHStreamOpen(ctx context.Context, sendFrame func(vaultwire.TunnelFrame) error, frame vaultwire.TunnelFrame) {
	failOpen := func(msg string) {
		_ = sendFrame(vaultwire.TunnelFrame{
			ID:    frame.ID,
			Type:  "ssh_close",
			Error: msg,
		})
	}
	grant, err := a.verifyMCPGrant(frame.Grant)
	if err != nil {
		failOpen(err.Error())
		return
	}
	if !hasScope(grant, "vault:request") {
		failOpen("missing vault:request scope")
		return
	}
	var openReq vaultwire.SSHStreamOpen
	if err := json.Unmarshal(frame.Payload, &openReq); err != nil {
		failOpen("invalid SSH stream open parameters")
		return
	}
	mode := openReq.Mode
	if mode == "" {
		if openReq.ForwardTarget != "" {
			mode = "forward"
		} else if openReq.Subsystem != "" {
			mode = "subsystem"
		} else if openReq.Command != "" {
			mode = "exec"
		} else {
			mode = "shell"
		}
	}
	switch mode {
	case "exec", "shell", "subsystem", "forward", "tcp", "agent":
	default:
		failOpen("SSH stream mode must be exec, shell, subsystem, forward, tcp, or agent")
		return
	}
	if mode == "exec" && strings.TrimSpace(openReq.Command) == "" {
		failOpen("command is required for exec mode")
		return
	}
	if mode == "subsystem" && strings.TrimSpace(openReq.Subsystem) == "" {
		failOpen("subsystem is required for subsystem mode")
		return
	}
	if mode == "forward" && strings.TrimSpace(openReq.ForwardTarget) == "" {
		failOpen("target is required for forward mode")
		return
	}

	l, err := a.requireActiveMCPLease(ctx, grant.TokenID, openReq.RequestID, openReq.Session)
	if err != nil {
		failOpen(err.Error())
		return
	}
	a.mu.Lock()
	requiresUnpinned := mode == "shell" || mode == "tcp" || mode == "agent"
	entry, err := l.findBundleSSHProxy(openReq.Identity, openReq.Host, openReq.User, openReq.Command, requiresUnpinned)
	if err != nil {
		a.mu.Unlock()
		failOpen(err.Error())
		return
	}
	if mode == "subsystem" {
		if openReq.Subsystem != "sftp" || !entry.item.SSHAllowSCP {
			a.mu.Unlock()
			failOpen("SFTP subsystem requires an ssh-proxy approval with sshAllowScp: true")
			return
		}
	}
	if mode == "forward" {
		if !slices.Contains(entry.item.SSHForwardTargets, openReq.ForwardTarget) {
			a.mu.Unlock()
			failOpen("requested port-forward target is not in the approved sshForwardTargets allowlist")
			return
		}
	}
	leaseID := l.pending.Request.ID
	leaseExp := l.approval.ExpiresAt
	signer := entry.signer
	ring := entry.ring
	pubKey := entry.item.PublicKey
	hostName := entry.item.SSHHost
	a.mu.Unlock()

	e2eStream, e2eHandshake, err := a.setupE2EStream(frame.ID, hostName, mode, openReq)
	if err != nil {
		failOpen(err.Error())
		return
	}
	emit := makeE2ESender(frame.ID, e2eStream, sendFrame)
	attachE2EMeta := func(m map[string]any) {
		if e2eHandshake != nil {
			m["e2e"] = true
			m["handshake"] = e2eHandshake
			m["agentPublic"] = a.client.Config.Device.PublicKey
		}
	}

	streamCtx, cancel := context.WithDeadline(ctx, leaseExp)

	// Mode "agent": SSH-agent signing channel over WebSocket (for native ssh/scp IdentityAgent).
	// Private key stays 100% in memory on the decrypting node; only list(11)/sign(13) allowed.
	if mode == "agent" {
		if ring == nil {
			cancel()
			failOpen("SSH signing ring unavailable for this lease")
			return
		}
		active := &activeSSHStream{
			id:        frame.ID,
			leaseID:   leaseID,
			agentRing: ring,
			e2e:       e2eStream,
			sendFrame: emit,
			cancel:    cancel,
		}
		kill := func() {
			active.close()
			a.mu.Lock()
			delete(a.sshStreams, frame.ID)
			a.mu.Unlock()
			_ = emit(vaultwire.TunnelFrame{
				ID:    frame.ID,
				Type:  "ssh_close",
				Error: "SSH session revoked or expired",
			})
		}
		if err := a.registerLeaseConn(leaseID, frame.ID, kill); err != nil {
			active.close()
			failOpen(err.Error())
			return
		}
		a.mu.Lock()
		a.sshStreams[frame.ID] = active
		a.mu.Unlock()

		opts := a.sshResolveOpts(entry, openReq.User)
		plan, _ := sshproxy.ResolvePlan(opts)
		resolvedUser := opts.User
		if len(plan) > 0 {
			resolvedUser = plan[len(plan)-1].User
		}
		metaMap := map[string]any{
			"host":      entry.item.SSHHost,
			"user":      resolvedUser,
			"publicKey": pubKey,
			"mode":      "agent",
			"expiresAt": leaseExp,
		}
		attachE2EMeta(metaMap)
		meta, _ := json.Marshal(metaMap)
		if err := sendFrame(vaultwire.TunnelFrame{ID: frame.ID, Type: "ssh_opened", Payload: meta}); err != nil {
			a.unregisterLeaseConn(leaseID, frame.ID)
			a.mu.Lock()
			delete(a.sshStreams, frame.ID)
			a.mu.Unlock()
			active.close()
			return
		}
		watchDone := make(chan struct{})
		go func() {
			<-streamCtx.Done()
			close(watchDone)
			kill()
		}()
		go a.watchLeaseDuringSSH(streamCtx, leaseID, kill, watchDone)
		return
	}

	opts := a.sshResolveOpts(entry, openReq.User)

	// Modes "forward" (SSH direct-tcpip -L) and "tcp" (raw TCP to target port 22 via ProxyJump for native ssh/scp ProxyCommand).
	if mode == "forward" || mode == "tcp" {
		var fs *sshproxy.ForwardStream
		if mode == "tcp" {
			fs, err = sshproxy.DialTCP(streamCtx, signer, opts)
		} else {
			dialed, dialErr := sshproxy.Dial(streamCtx, signer, opts)
			if dialErr != nil {
				cancel()
				failOpen(dialErr.Error())
				return
			}
			fs, err = dialed.OpenForward(streamCtx, openReq.ForwardTarget)
			if err != nil {
				_ = dialed.Close()
			}
		}
		if err != nil {
			cancel()
			failOpen(err.Error())
			return
		}

		active := &activeSSHStream{
			id:        frame.ID,
			leaseID:   leaseID,
			forward:   fs,
			e2e:       e2eStream,
			sendFrame: emit,
			cancel:    cancel,
		}
		kill := func() {
			active.close()
			a.mu.Lock()
			delete(a.sshStreams, frame.ID)
			a.mu.Unlock()
			_ = emit(vaultwire.TunnelFrame{
				ID:    frame.ID,
				Type:  "ssh_close",
				Error: "SSH session revoked or expired",
			})
		}
		if err := a.registerLeaseConn(leaseID, frame.ID, kill); err != nil {
			active.close()
			failOpen(err.Error())
			return
		}
		a.mu.Lock()
		a.sshStreams[frame.ID] = active
		a.mu.Unlock()

		hops := make([]string, 0, len(fs.Hops))
		for _, h := range fs.Hops {
			hops = append(hops, h.Alias)
		}
		metaMap := map[string]any{
			"host":          fs.Target.Alias,
			"resolvedHost":  fs.Target.Address(),
			"user":          fs.Target.User,
			"hops":          hops,
			"mode":          mode,
			"forwardTarget": openReq.ForwardTarget,
			"expiresAt":     leaseExp,
		}
		attachE2EMeta(metaMap)
		meta, _ := json.Marshal(metaMap)
		if err := sendFrame(vaultwire.TunnelFrame{ID: frame.ID, Type: "ssh_opened", Payload: meta}); err != nil {
			a.unregisterLeaseConn(leaseID, frame.ID)
			a.mu.Lock()
			delete(a.sshStreams, frame.ID)
			a.mu.Unlock()
			active.close()
			return
		}

		watchDone := make(chan struct{})
		go a.watchLeaseDuringSSH(streamCtx, leaseID, kill, watchDone)

		go func() {
			defer func() {
				close(watchDone)
				a.unregisterLeaseConn(leaseID, frame.ID)
				a.mu.Lock()
				delete(a.sshStreams, frame.ID)
				a.mu.Unlock()
				active.close()
				errMsg := ""
				if streamCtx.Err() != nil {
					errMsg = "SSH session terminated"
				}
				_ = emit(vaultwire.TunnelFrame{ID: frame.ID, Type: "ssh_close", Error: errMsg})
			}()
			buf := make([]byte, 32*1024)
			for {
				n, readErr := fs.Conn.Read(buf)
				if n > 0 {
					chunk := make([]byte, n)
					copy(chunk, buf[:n])
					if sendErr := emit(vaultwire.TunnelFrame{ID: frame.ID, Type: "ssh_data", Payload: chunk}); sendErr != nil {
						return
					}
				}
				if readErr != nil {
					return
				}
			}
		}()
		return
	}

	// Modes "exec", "shell", "subsystem" (sftp).
	dialed, err := sshproxy.Dial(streamCtx, signer, opts)
	if err != nil {
		cancel()
		failOpen(err.Error())
		return
	}
	st, err := dialed.OpenStream(streamCtx, sshproxy.StreamOptions{
		Mode:      mode,
		Command:   openReq.Command,
		Subsystem: openReq.Subsystem,
		Term:      openReq.Term,
		Cols:      openReq.Cols,
		Rows:      openReq.Rows,
	})
	if err != nil {
		_ = dialed.Close()
		cancel()
		failOpen(err.Error())
		return
	}

	active := &activeSSHStream{
		id:        frame.ID,
		leaseID:   leaseID,
		stream:    st,
		e2e:       e2eStream,
		sendFrame: emit,
		cancel:    cancel,
	}

	kill := func() {
		active.close()
		a.mu.Lock()
		delete(a.sshStreams, frame.ID)
		a.mu.Unlock()
		_ = emit(vaultwire.TunnelFrame{
			ID:    frame.ID,
			Type:  "ssh_close",
			Error: "SSH session revoked or expired",
		})
	}
	if err := a.registerLeaseConn(leaseID, frame.ID, kill); err != nil {
		active.close()
		failOpen(err.Error())
		return
	}

	a.mu.Lock()
	a.sshStreams[frame.ID] = active
	a.mu.Unlock()

	hops := make([]string, 0, len(dialed.Hops))
	for _, h := range dialed.Hops {
		hops = append(hops, h.Alias)
	}
	metaMap := map[string]any{
		"host":         dialed.Target.Alias,
		"resolvedHost": dialed.Target.Address(),
		"user":         dialed.Target.User,
		"hops":         hops,
		"mode":         mode,
		"expiresAt":    leaseExp,
	}
	attachE2EMeta(metaMap)
	meta, _ := json.Marshal(metaMap)
	if err := sendFrame(vaultwire.TunnelFrame{
		ID:      frame.ID,
		Type:    "ssh_opened",
		Payload: meta,
	}); err != nil {
		a.unregisterLeaseConn(leaseID, frame.ID)
		a.mu.Lock()
		delete(a.sshStreams, frame.ID)
		a.mu.Unlock()
		active.close()
		return
	}

	watchDone := make(chan struct{})
	go a.watchLeaseDuringSSH(streamCtx, leaseID, kill, watchDone)

	var pumpWG sync.WaitGroup
	pump := func(r io.Reader, frameType string) {
		defer pumpWG.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				if sendErr := emit(vaultwire.TunnelFrame{
					ID:      frame.ID,
					Type:    frameType,
					Payload: chunk,
				}); sendErr != nil {
					active.close()
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	pumpWG.Add(2)
	go pump(st.Stdout, "ssh_data")
	go pump(st.Stderr, "ssh_stderr")

	go func() {
		pumpWG.Wait()
		code, waitErr := st.Wait()
		close(watchDone)
		a.unregisterLeaseConn(leaseID, frame.ID)
		a.mu.Lock()
		delete(a.sshStreams, frame.ID)
		a.mu.Unlock()
		active.close()

		if waitErr == nil || code >= 0 {
			exitCode := code
			_ = emit(vaultwire.TunnelFrame{
				ID:       frame.ID,
				Type:     "ssh_exit",
				ExitCode: &exitCode,
			})
		}
		errMsg := ""
		if waitErr != nil && streamCtx.Err() != nil {
			errMsg = "SSH session terminated"
		}
		_ = emit(vaultwire.TunnelFrame{
			ID:    frame.ID,
			Type:  "ssh_close",
			Error: errMsg,
		})
	}()
}

func (a *Agent) handleSSHStreamData(frame vaultwire.TunnelFrame) {
	a.mu.Lock()
	active := a.sshStreams[frame.ID]
	a.mu.Unlock()
	if active == nil {
		return
	}
	payload := frame.Payload
	if active.e2e != nil {
		plain, err := active.e2e.Decrypt(frame.Payload)
		if err != nil {
			a.handleSSHStreamClose(frame)
			if active.sendFrame != nil {
				_ = active.sendFrame(vaultwire.TunnelFrame{ID: frame.ID, Type: "ssh_close"})
			}
			return
		}
		var inner vaultwire.E2EInnerFrame
		if json.Unmarshal(plain, &inner) != nil {
			a.handleSSHStreamClose(frame)
			if active.sendFrame != nil {
				_ = active.sendFrame(vaultwire.TunnelFrame{ID: frame.ID, Type: "ssh_close"})
			}
			return
		}
		switch inner.Type {
		case "data":
			payload = inner.Data
		case "resize":
			a.applySSHStreamResize(active, inner.Cols, inner.Rows)
			return
		case "eof":
			a.applySSHStreamEOF(active)
			return
		case "close":
			a.handleSSHStreamClose(frame)
			return
		default:
			return
		}
	}
	if active.agentRing != nil {
		active.mu.Lock()
		if active.closed {
			active.mu.Unlock()
			return
		}
		active.agentBuf = append(active.agentBuf, payload...)
		for len(active.agentBuf) >= 4 {
			n := int(binary.BigEndian.Uint32(active.agentBuf[:4]))
			if n < 1 || n > 262140 {
				active.mu.Unlock()
				active.close()
				return
			}
			if len(active.agentBuf) < 4+n {
				break
			}
			msg := make([]byte, 4+n)
			copy(msg, active.agentBuf[:4+n])
			active.agentBuf = active.agentBuf[4+n:]
			ring := active.agentRing
			send := active.sendFrame
			active.mu.Unlock()

			// Only allow SSH-agent list(11) and sign(13) with RSA SHA-256/512; return SSH_AGENT_FAILURE otherwise.
			reply := []byte{0, 0, 0, 1, 5}
			if msg[4] == 11 || msg[4] == 13 {
				if out, err := executeSSHMessage(ring, msg); err == nil {
					reply = out
				}
			}
			if send != nil {
				_ = send(vaultwire.TunnelFrame{ID: frame.ID, Type: "ssh_data", Payload: reply})
			}
			active.mu.Lock()
		}
		active.mu.Unlock()
		return
	}
	if active.forward != nil && active.forward.Conn != nil {
		if _, err := active.forward.Conn.Write(payload); err != nil {
			active.close()
		}
		return
	}
	if active.stream == nil || active.stream.Stdin == nil {
		return
	}
	if _, err := active.stream.Stdin.Write(payload); err != nil {
		active.close()
	}
}

func (a *Agent) applySSHStreamResize(active *activeSSHStream, cols, rows int) {
	if active == nil || active.stream == nil {
		return
	}
	_ = active.stream.Resize(cols, rows)
}

func (a *Agent) handleSSHStreamResize(frame vaultwire.TunnelFrame) {
	a.mu.Lock()
	active := a.sshStreams[frame.ID]
	a.mu.Unlock()
	if active == nil || active.e2e != nil {
		return
	}
	a.applySSHStreamResize(active, frame.Cols, frame.Rows)
}

func (a *Agent) applySSHStreamEOF(active *activeSSHStream) {
	if active == nil {
		return
	}
	if active.forward != nil && active.forward.Conn != nil {
		if cw, ok := active.forward.Conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		return
	}
	if active.stream != nil && active.stream.Stdin != nil {
		_ = active.stream.Stdin.Close()
	}
}

func (a *Agent) handleSSHStreamEOF(frame vaultwire.TunnelFrame) {
	a.mu.Lock()
	active := a.sshStreams[frame.ID]
	a.mu.Unlock()
	if active == nil || active.e2e != nil {
		return
	}
	a.applySSHStreamEOF(active)
}

func (a *Agent) handleSSHStreamClose(frame vaultwire.TunnelFrame) {
	a.mu.Lock()
	active := a.sshStreams[frame.ID]
	delete(a.sshStreams, frame.ID)
	a.mu.Unlock()
	if active != nil {
		a.unregisterLeaseConn(active.leaseID, frame.ID)
		active.close()
	}
}
