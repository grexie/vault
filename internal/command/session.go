//go:build unix

package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/provider"
	"github.com/grexie/vault/internal/vaultwire"
	"golang.org/x/sys/unix"
)

type activeManagedSession struct {
	File  string
	Saved savedSession
	State vaultwire.RequestState
	Auth  vaultwire.Authorization
}

var (
	startManagedBridge = defaultStartManagedBridge
	startOneOffBridge  = defaultStartOneOffBridge
	runManagedSSHExec  = defaultRunManagedSSHExec
)

func readPrivateNoFollow(path string, max int) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("unsafe session file")
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max+1)))
	if err != nil || len(b) > max {
		clear(b)
		return nil, errors.New("invalid session file")
	}
	return b, nil
}

func verifyPrivateDir(dir string) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) || !st.IsDir() || st.Mode().Perm() != 0700 {
		return errors.New("unsafe session directory")
	}
	return nil
}

func safeManagedSocketCheck(socket string) (bool, error) {
	st, err := os.Lstat(socket)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0600 {
		return false, errors.New("unsafe file exists at managed SSH bridge socket path")
	}
	return true, nil
}

func readManagedStrict(o vaultOptions) (savedSession, string, error) {
	var s savedSession
	if !managedSession.MatchString(o.Session) {
		return s, "", errors.New("a session name using letters, digits, dots, hyphens or underscores is required")
	}
	file, err := managedFile(o)
	if err != nil {
		return s, "", err
	}
	dir := filepath.Dir(file)
	if err := verifyPrivateDir(dir); err != nil {
		if os.IsNotExist(err) {
			return s, "", fmt.Errorf("session %q not found", o.Session)
		}
		return s, "", fmt.Errorf("session %q is invalid: %w", o.Session, err)
	}
	b, err := readPrivateNoFollow(file, 1024*1024)
	if err != nil {
		if os.IsNotExist(err) {
			return s, "", fmt.Errorf("session %q not found", o.Session)
		}
		if errors.Is(err, syscall.ELOOP) {
			return s, "", fmt.Errorf("session %q is invalid: unsafe session file", o.Session)
		}
		return s, "", fmt.Errorf("session %q is invalid: %w", o.Session, err)
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, "", fmt.Errorf("session %q is invalid: malformed saved session", o.Session)
	}
	if s.Config != o.Config {
		return s, "", fmt.Errorf("session %q does not match this Vault configuration", o.Session)
	}
	if s.Pending.Request.Session != o.Session {
		return s, "", fmt.Errorf("session %q does not match its saved session name", o.Session)
	}
	if !s.Pending.Request.Managed {
		return s, "", fmt.Errorf("session %q is not a managed lease", o.Session)
	}
	if device.ValidateServer(s.Endpoint) != nil {
		return s, "", fmt.Errorf("session %q has an invalid signing agent endpoint", o.Session)
	}
	return s, file, nil
}

func loadActiveManagedSession(ctx context.Context, o vaultOptions, c *device.Client) (activeManagedSession, error) {
	var out activeManagedSession
	s, file, err := readManagedStrict(o)
	if err != nil {
		return out, err
	}
	var signed vaultwire.Request
	if vaultwire.Verify(c.Config.Device.PublicKey, "request", s.Pending.Signed, &signed) != nil ||
		!reflect.DeepEqual(s.Pending.Request, signed) ||
		s.Pending.Request.DeviceID != c.Config.Device.ID {
		return out, fmt.Errorf("session %q is invalid: saved request signature does not match this device", o.Session)
	}
	if o.Agent != "" && o.Agent != s.Pending.Request.AgentID {
		return out, fmt.Errorf("session %q is bound to a different signing agent", o.Session)
	}
	if o.AgentURL != "" && o.AgentURL != s.Endpoint {
		return out, fmt.Errorf("session %q is bound to a different signing agent endpoint", o.Session)
	}
	state, err := c.Status(ctx, s.Pending.Request.ID)
	if err != nil {
		var apiError *device.APIError
		if errors.As(err, &apiError) && apiError.Status == 404 {
			if nativeExpired(c, s, time.Now()) {
				return out, fmt.Errorf("session %q has expired", o.Session)
			}
			return out, fmt.Errorf("session %q is no longer active (not found, expired, or revoked)", o.Session)
		}
		return out, fmt.Errorf("cannot verify session %q: %w", o.Session, err)
	}
	now := time.Now()
	switch state.Status {
	case "revoked":
		return out, fmt.Errorf("session %q has been revoked", o.Session)
	case "declined":
		return out, fmt.Errorf("session %q was declined", o.Session)
	case "pending":
		if !now.Before(s.Pending.Request.ExpiresAt) {
			return out, fmt.Errorf("session %q has expired", o.Session)
		}
		return out, fmt.Errorf("session %q is pending approval", o.Session)
	case "completed":
		return out, fmt.Errorf("session %q is already completed", o.Session)
	case "expired":
		return out, fmt.Errorf("session %q has expired", o.Session)
	case "approved":
		if state.Authorization != nil {
			var a vaultwire.Authorization
			if vaultwire.Verify(c.Config.OwnerPublic, "authorization", *state.Authorization, &a) == nil &&
				a.RequestID == s.Pending.Request.ID &&
				a.RequestHash == vaultwire.Digest(s.Pending.Signed.Payload) &&
				vaultwire.ID(a.AgentPublic) == s.Pending.Request.AgentID &&
				!now.Before(a.ExpiresAt) {
				return out, fmt.Errorf("session %q has expired", o.Session)
			}
		}
		if !state.ExpiresAt.IsZero() && !now.Before(state.ExpiresAt) {
			return out, fmt.Errorf("session %q has expired", o.Session)
		}
		auth, _, err := c.Authorization(s.Pending, state)
		if err != nil {
			return out, fmt.Errorf("session %q authorization is invalid: %w", o.Session, err)
		}
		out = activeManagedSession{
			File:  file,
			Saved: s,
			State: state,
			Auth:  auth,
		}
		return out, nil
	default:
		return out, fmt.Errorf("session %q has unexpected status %q", o.Session, state.Status)
	}
}

func managedSocketForIdentity(s savedSession, identity string) (string, error) {
	if identity == "" {
		return managedSocket(s)
	}
	dir, err := managedRuntimeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "ssh-"+vaultwire.Digest([]byte(s.Config+":"+s.Pending.Request.ID+":"+identity))[:24]+".sock"), nil
}

func authorizedBundleSSHItems(active activeManagedSession) []vaultwire.AuthorizedItem {
	if len(active.Auth.Items) > 0 {
		var out []vaultwire.AuthorizedItem
		for _, it := range active.Auth.Items {
			if it.Kind == "ssh" {
				out = append(out, it)
			}
		}
		return out
	}
	var out []vaultwire.AuthorizedItem
	for _, it := range active.Saved.Pending.Request.Items {
		if it.Kind == "ssh" {
			out = append(out, vaultwire.AuthorizedItem{
				Kind:         it.Kind,
				Identity:     it.Identity,
				IdentityType: it.IdentityType,
				Network:      it.Network,
			})
		}
	}
	return out
}

func resolveSessionSSH(active activeManagedSession, wantIdentity string) (publicKey string, bridgeIdentity string, err error) {
	q := active.Saved.Pending.Request
	switch q.Kind {
	case "ssh":
		if wantIdentity != "" && q.Identity != wantIdentity {
			return "", "", fmt.Errorf("session %q is authorized for SSH identity %q, not %q", q.Session, q.Identity, wantIdentity)
		}
		if active.Auth.PublicKey == "" {
			return "", "", fmt.Errorf("session %q is missing its approved SSH public key", q.Session)
		}
		return active.Auth.PublicKey, "", nil
	case "bundle":
		allSSH := authorizedBundleSSHItems(active)
		if len(allSSH) == 0 {
			return "", "", fmt.Errorf("session %q does not authorize SSH access", q.Session)
		}
		var matched []vaultwire.AuthorizedItem
		for _, it := range allSSH {
			if wantIdentity == "" || it.Identity == wantIdentity {
				matched = append(matched, it)
			}
		}
		if len(matched) == 0 {
			return "", "", fmt.Errorf("session %q does not authorize SSH identity %q", q.Session, wantIdentity)
		}
		if len(matched) > 1 {
			return "", "", fmt.Errorf("session %q authorizes multiple SSH identities; specify --identity", q.Session)
		}
		pubKey := matched[0].PublicKey
		if pubKey == "" && len(allSSH) == 1 {
			pubKey = active.Auth.PublicKey
		}
		if pubKey == "" {
			return "", "", fmt.Errorf("session %q is missing the approved SSH public key for %q", q.Session, matched[0].Identity)
		}
		if len(allSSH) > 1 {
			bridgeIdentity = matched[0].Identity
		}
		return pubKey, bridgeIdentity, nil
	default:
		return "", "", fmt.Errorf("session %q does not authorize SSH access", q.Session)
	}
}

func resolveSessionAge(active activeManagedSession, wantIdentity string) (useBundleRPC bool, identityName string, err error) {
	q := active.Saved.Pending.Request
	switch q.Kind {
	case "age":
		if wantIdentity != "" && q.Identity != wantIdentity {
			return false, "", fmt.Errorf("session %q is authorized for age identity %q, not %q", q.Session, q.Identity, wantIdentity)
		}
		return false, "", nil
	case "bundle":
		var allAge []vaultwire.AuthorizedItem
		if len(active.Auth.Items) > 0 {
			for _, it := range active.Auth.Items {
				if it.Kind == "age" {
					allAge = append(allAge, it)
				}
			}
		} else {
			for _, it := range q.Items {
				if it.Kind == "age" {
					allAge = append(allAge, vaultwire.AuthorizedItem{
						Kind:         it.Kind,
						Identity:     it.Identity,
						IdentityType: it.IdentityType,
					})
				}
			}
		}
		if len(allAge) == 0 {
			return false, "", fmt.Errorf("session %q does not authorize age decryption", q.Session)
		}
		var matched []vaultwire.AuthorizedItem
		for _, it := range allAge {
			if wantIdentity == "" || it.Identity == wantIdentity {
				matched = append(matched, it)
			}
		}
		if len(matched) == 0 {
			return false, "", fmt.Errorf("session %q does not authorize age identity %q", q.Session, wantIdentity)
		}
		if len(matched) > 1 {
			return false, "", fmt.Errorf("session %q authorizes multiple age identities; specify --identity", q.Session)
		}
		return true, matched[0].Identity, nil
	default:
		return false, "", fmt.Errorf("session %q does not authorize age decryption", q.Session)
	}
}

func validateBundleCredentialMatch(active activeManagedSession, query vaultwire.BundleCredentialQuery) error {
	q := active.Saved.Pending.Request
	if q.Kind != "bundle" {
		return fmt.Errorf("session %q is not a bundle lease and does not authorize %s credentials", q.Session, query.IdentityType)
	}
	var items []vaultwire.AuthorizedItem
	if len(active.Auth.Items) > 0 {
		items = active.Auth.Items
	} else {
		for _, it := range q.Items {
			items = append(items, vaultwire.AuthorizedItem{
				Kind:         it.Kind,
				Identity:     it.Identity,
				IdentityType: it.IdentityType,
				Network:      it.Network,
				AWSMode:      it.AWSMode,
				RoleARN:      it.RoleARN,
			})
		}
	}
	var matched []vaultwire.AuthorizedItem
	for _, it := range items {
		if it.Kind != "credentials" && it.Kind != "aws-sts" {
			continue
		}
		if query.Identity != "" && it.Identity != query.Identity {
			continue
		}
		if query.IdentityType != "" && it.IdentityType != query.IdentityType {
			continue
		}
		if query.IdentityType == "credentials" && query.Network != "" && it.Network != query.Network {
			continue
		}
		matched = append(matched, it)
	}
	if len(matched) == 0 {
		label := query.IdentityType
		if query.IdentityType == "credentials" && query.Network != "" {
			label = query.Network
		}
		if query.Identity != "" {
			return fmt.Errorf("session %q does not authorize %s identity %q", q.Session, label, query.Identity)
		}
		return fmt.Errorf("session %q does not authorize %s credentials", q.Session, label)
	}
	if len(matched) > 1 {
		return fmt.Errorf("session %q matches multiple credentials; specify --identity", q.Session)
	}
	entry := matched[0]
	if (entry.Kind == "aws-sts" || entry.AWSMode == "sts") && query.AWSMode == "direct" {
		return fmt.Errorf("session %q only authorizes temporary STS credentials for AWS identity %q", q.Session, entry.Identity)
	}
	if entry.RoleARN != "" && query.RoleARN != "" && entry.RoleARN != query.RoleARN {
		return fmt.Errorf("session %q does not authorize roleArn %q for AWS identity %q", q.Session, query.RoleARN, entry.Identity)
	}
	return nil
}

func defaultStartManagedBridge(active activeManagedSession, bridgeIdentity string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"--config", active.Saved.Config, "_device-bridge"}
	if bridgeIdentity != "" {
		args = append(args, "--identity", bridgeIdentity)
	}
	args = append(args, active.File)
	command := exec.Command(exe, args...)
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		return err
	}
	return command.Process.Release()
}

func defaultStartOneOffBridge(configPath, tempSessionFile string) (func(), error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	bridge := exec.Command(exe, "--config", configPath, "_device-bridge", tempSessionFile)
	if err := bridge.Start(); err != nil {
		return nil, err
	}
	return func() {
		_ = bridge.Process.Signal(syscall.SIGTERM)
		_ = bridge.Wait()
	}, nil
}

func ensureManagedBridge(ctx context.Context, c *device.Client, active activeManagedSession, bridgeIdentity string) (string, error) {
	if _, err := managedRPC(ctx, c, active.Saved.Endpoint, active.Saved.Pending, active.State, "ping", nil); err != nil {
		if errors.Is(err, device.ErrPending) {
			return "", fmt.Errorf("signing device does not hold an active lease for session %q", active.Saved.Pending.Request.Session)
		}
		return "", err
	}
	socket, err := managedSocketForIdentity(active.Saved, bridgeIdentity)
	if err != nil {
		return "", err
	}
	exists, err := safeManagedSocketCheck(socket)
	if err != nil {
		return "", err
	}
	if exists {
		if conn, err := net.DialTimeout("unix", socket, time.Second); err == nil {
			conn.Close()
			return socket, nil
		}
	}
	if err := verifyPrivateDir(filepath.Dir(active.File)); err != nil {
		return "", err
	}
	lock, err := nativeSessionLock(ctx, active.File+".lock")
	if err != nil {
		return "", err
	}
	defer lock.Close()

	// Re-check under the lock so concurrent callers reuse a bridge started by another caller.
	exists, err = safeManagedSocketCheck(socket)
	if err != nil {
		return "", err
	}
	if exists {
		if conn, err := net.DialTimeout("unix", socket, time.Second); err == nil {
			conn.Close()
			return socket, nil
		}
		if err := os.Remove(socket); err != nil && !os.IsNotExist(err) {
			return "", err
		}
	}
	if err := startManagedBridge(active, bridgeIdentity); err != nil {
		return "", err
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		exists, err := safeManagedSocketCheck(socket)
		if err != nil {
			return "", err
		}
		if exists {
			if conn, err := net.DialTimeout("unix", socket, 100*time.Millisecond); err == nil {
				conn.Close()
				return socket, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return "", errors.New("client-local SSH bridge did not start")
}

func defaultRunManagedSSHExec(ctx context.Context, cmd string, nativeArgs []string, socket string) error {
	child := exec.CommandContext(ctx, cmd, nativeArgs...)
	env := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "SSH_AUTH_SOCK=") && !strings.HasPrefix(entry, "SSH_AGENT_PID=") {
			env = append(env, entry)
		}
	}
	child.Env = append(env, "SSH_AUTH_SOCK="+socket)
	child.Stdin = os.Stdin
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	return child.Run()
}

func runManagedSSHChild(ctx context.Context, cmd string, args []string, socket, publicKey, tempDir string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	config, err := prepareManagedSSH(tempDir, home, "/etc/ssh/ssh_config", socket, publicKey, args, cmd)
	if err != nil {
		return err
	}
	native := []string{"-F", config}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	native = append(native, args...)
	return runManagedSSHExec(ctx, cmd, native, socket)
}

func clearCredentials(c *provider.Credentials) {
	if c == nil || c.Fields == nil {
		return
	}
	for k := range c.Fields {
		c.Fields[k] = ""
	}
	c.Fields = nil
}
