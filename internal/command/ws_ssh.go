//go:build unix

package command

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/vaultwire"
)

func wsBaseURL(server string) (string, error) {
	if err := device.ValidateServer(server); err != nil {
		return "", err
	}
	if strings.HasPrefix(server, "https://") {
		return "wss://" + strings.TrimPrefix(server, "https://"), nil
	}
	if strings.HasPrefix(server, "http://") {
		return "ws://" + strings.TrimPrefix(server, "http://"), nil
	}
	return "", errors.New("invalid Vault server origin")
}

func readMCPToken(tokenFile string) (string, error) {
	if tokenFile != "" {
		b, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", err
		}
		tok := strings.TrimSpace(string(b))
		if tok == "" {
			return "", errors.New("token file is empty")
		}
		return tok, nil
	}
	if tok := strings.TrimSpace(os.Getenv("VAULT_MCP_TOKEN")); tok != "" {
		return tok, nil
	}
	return "", errors.New("set VAULT_MCP_TOKEN or supply --token-file")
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
	return nil, errors.New("invalid base64 public key")
}

// dialVaultSSHWS opens an end-to-end encrypted WebSocket stream through central
// to the paired decrypting node. Every stream uses ephemeral P-256 ECDH +
// AES-256-GCM authenticated by the decrypting node's signed "ssh-e2e" handshake
// so central only relays opaque ciphertext.
func dialVaultSSHWS(ctx context.Context, server, token, session, requestID, host, user, identity, mode, target, pinnedAgentPub string) (*websocket.Conn, *vaultwire.E2EStream, []byte, error) {
	base, err := wsBaseURL(server)
	if err != nil {
		return nil, nil, nil, err
	}
	var expectedPub []byte
	if strings.TrimSpace(pinnedAgentPub) != "" {
		expectedPub, err = decodeBase64Flex(pinnedAgentPub)
		if err != nil || !vaultwire.ValidPublic(expectedPub) {
			return nil, nil, nil, errors.New("invalid --agent-public / VAULT_AGENT_PUBLIC key")
		}
	}

	clientKey, err := vaultwire.NewKey()
	if err != nil {
		return nil, nil, nil, err
	}
	clientPub := clientKey.PublicKey().Bytes()

	q := url.Values{}
	q.Set("mode", mode)
	q.Set("format", "binary")
	q.Set("e2e", "1")
	q.Set("client_pub", base64.RawURLEncoding.EncodeToString(clientPub))
	if session != "" {
		q.Set("session", session)
	}
	if requestID != "" {
		q.Set("request_id", requestID)
	}
	if host != "" {
		q.Set("host", host)
	}
	if user != "" {
		q.Set("user", user)
	}
	if identity != "" {
		q.Set("identity", identity)
	}
	if target != "" {
		q.Set("target", target)
	}
	endpoint := strings.TrimRight(base, "/") + "/mcp/ssh/ws?" + q.Encode()
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+token)
	dialer := websocket.Dialer{HandshakeTimeout: 15 * time.Second}
	conn, resp, err := dialer.DialContext(ctx, endpoint, headers)
	if err != nil {
		if resp != nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if len(raw) > 0 {
				return nil, nil, nil, fmt.Errorf("vault WebSocket SSH proxy refused (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
			}
			return nil, nil, nil, fmt.Errorf("vault WebSocket SSH proxy refused (HTTP %d)", resp.StatusCode)
		}
		return nil, nil, nil, err
	}

	// Read the initial ready JSON frame carrying the decrypting node's signed E2E handshake.
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var ready struct {
		Type        string            `json:"type"`
		E2E         bool              `json:"e2e"`
		Handshake   *vaultwire.Signed `json:"handshake"`
		AgentPublic []byte            `json:"agentPublic"`
		Error       string            `json:"error"`
	}
	if err := conn.ReadJSON(&ready); err != nil {
		_ = conn.Close()
		return nil, nil, nil, fmt.Errorf("failed reading E2E handshake from decrypting node: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	if ready.Type != "ready" || !ready.E2E || ready.Handshake == nil {
		_ = conn.Close()
		if ready.Error != "" {
			return nil, nil, nil, errors.New(ready.Error)
		}
		return nil, nil, nil, errors.New("decrypting node did not establish an E2E encrypted stream")
	}

	verifyPub := ready.AgentPublic
	if len(expectedPub) > 0 {
		if len(ready.AgentPublic) > 0 && !bytes.Equal(expectedPub, ready.AgentPublic) {
			_ = conn.Close()
			return nil, nil, nil, errors.New("decrypting node public key does not match pinned agentPublic")
		}
		verifyPub = expectedPub
	}
	if !vaultwire.ValidPublic(verifyPub) {
		_ = conn.Close()
		return nil, nil, nil, errors.New("missing or invalid decrypting node public key in E2E handshake")
	}

	var hs vaultwire.E2EHandshake
	if err := vaultwire.Verify(verifyPub, "ssh-e2e", *ready.Handshake, &hs); err != nil {
		_ = conn.Close()
		return nil, nil, nil, fmt.Errorf("E2E handshake signature verification failed: %w", err)
	}
	if !bytes.Equal(hs.ClientPub, clientPub) || hs.StreamID == "" {
		_ = conn.Close()
		return nil, nil, nil, errors.New("E2E handshake binding mismatch")
	}
	if hs.Mode != "" && mode != "" && hs.Mode != mode {
		_ = conn.Close()
		return nil, nil, nil, errors.New("E2E handshake mode mismatch")
	}

	e2e, err := vaultwire.NewE2EStream(clientKey.Bytes(), hs.NodePub, hs.Salt, hs.StreamID, false)
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	return conn, e2e, verifyPub, nil
}

// wsTCPCommand implements the OpenSSH ProxyCommand helper (`vault _ws-tcp`)
// that bridges stdin/stdout over an E2E-encrypted WebSocket (`mode=tcp&e2e=1&format=binary`).
func wsTCPCommand(ctx context.Context, o vaultOptions, args []string) error {
	f := flags("_ws-tcp")
	server := f.String("server", envDefault("VAULT_SERVER", "https://vault.grexie.com"), "Vault HTTPS origin")
	tokenFile := f.String("token-file", "", "file containing MCP Bearer token (or use VAULT_MCP_TOKEN)")
	session := f.String("session", o.Session, "approved ssh-proxy session")
	requestID := f.String("request-id", "", "approved ssh-proxy request ID")
	host := f.String("host", "", "target SSH host matching approved sshHost")
	user := f.String("user", "", "optional SSH user")
	identity := f.String("identity", o.Identity, "optional SSH identity")
	agentPublic := f.String("agent-public", envDefault("VAULT_AGENT_PUBLIC", ""), "pinned decrypting node P-256 public key (base64/base64url)")
	if err := f.Parse(args); err != nil {
		return err
	}
	tok, err := readMCPToken(*tokenFile)
	if err != nil {
		return err
	}
	conn, e2e, _, err := dialVaultSSHWS(ctx, *server, tok, *session, *requestID, *host, *user, *identity, "tcp", "", *agentPublic)
	if err != nil {
		return err
	}
	defer conn.Close()

	return bridgeWSStdio(ctx, conn, e2e, os.Stdin, os.Stdout)
}

func bridgeWSStdio(ctx context.Context, conn *websocket.Conn, e2e *vaultwire.E2EStream, in io.Reader, out io.Writer) error {
	errCh := make(chan error, 2)
	var writeMu sync.Mutex

	sendInner := func(inner vaultwire.E2EInnerFrame) error {
		plain, err := json.Marshal(inner)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		ct, err := e2e.Encrypt(plain)
		if err != nil {
			return err
		}
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return conn.WriteMessage(websocket.BinaryMessage, ct)
	}

	// WS -> stdout
	go func() {
		for {
			msgType, data, err := conn.ReadMessage()
			if err != nil {
				errCh <- err
				return
			}
			if msgType != websocket.BinaryMessage || len(data) == 0 {
				continue
			}
			if e2e != nil {
				plain, decErr := e2e.Decrypt(data)
				if decErr != nil {
					errCh <- decErr
					return
				}
				var inner vaultwire.E2EInnerFrame
				if json.Unmarshal(plain, &inner) != nil {
					errCh <- errors.New("malformed E2E frame from decrypting node")
					return
				}
				switch inner.Type {
				case "data":
					if len(inner.Data) > 0 {
						if _, werr := out.Write(inner.Data); werr != nil {
							errCh <- werr
							return
						}
					}
				case "error":
					if inner.Err != "" {
						errCh <- errors.New(inner.Err)
						return
					}
				}
				continue
			}
			if _, werr := out.Write(data); werr != nil {
				errCh <- werr
				return
			}
		}
	}()

	// stdin -> WS
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := in.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				var werr error
				if e2e != nil {
					werr = sendInner(vaultwire.E2EInnerFrame{Type: "data", Data: chunk})
				} else {
					writeMu.Lock()
					_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
					werr = conn.WriteMessage(websocket.BinaryMessage, chunk)
					writeMu.Unlock()
				}
				if werr != nil {
					errCh <- werr
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					if e2e != nil {
						_ = sendInner(vaultwire.E2EInnerFrame{Type: "eof"})
					} else {
						writeMu.Lock()
						_ = conn.WriteJSON(map[string]any{"type": "eof"})
						writeMu.Unlock()
					}
					return
				}
				errCh <- err
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		_ = conn.Close()
		return ctx.Err()
	case err := <-errCh:
		_ = conn.Close()
		if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) || errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
}

// wsForwardCommand listens on a local TCP address and forwards each connection
// over E2E-encrypted WebSocket `mode=forward&e2e=1&format=binary` through the decrypting node's SSH direct-tcpip channel.
func wsForwardCommand(ctx context.Context, o vaultOptions, args []string) error {
	f := flags("ws-forward")
	server := f.String("server", envDefault("VAULT_SERVER", "https://vault.grexie.com"), "Vault HTTPS origin")
	tokenFile := f.String("token-file", "", "file containing MCP Bearer token (or use VAULT_MCP_TOKEN)")
	session := f.String("session", o.Session, "approved ssh-proxy session")
	requestID := f.String("request-id", "", "approved ssh-proxy request ID")
	host := f.String("host", "", "target SSH host matching approved sshHost")
	user := f.String("user", "", "optional SSH user")
	identity := f.String("identity", o.Identity, "optional SSH identity")
	agentPublic := f.String("agent-public", envDefault("VAULT_AGENT_PUBLIC", ""), "pinned decrypting node P-256 public key (base64/base64url)")
	listenAddr := f.String("listen", "127.0.0.1:0", "local loopback listen address")
	target := f.String("target", "", "remote host:port target in approved sshForwardTargets")
	if err := f.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*target) == "" {
		return errors.New("--target host:port is required")
	}
	lhost, _, err := net.SplitHostPort(*listenAddr)
	if err != nil || net.ParseIP(lhost) == nil || !net.ParseIP(lhost).IsLoopback() {
		return errors.New("--listen must be a literal loopback address")
	}
	tok, err := readMCPToken(*tokenFile)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() { <-ctx.Done(); _ = ln.Close() }()
	fmt.Fprintf(os.Stderr, "Forwarding %s -> %s via %s (E2E WebSocket SSH)\n", ln.Addr().String(), *target, *host)
	fmt.Fprintln(os.Stdout, ln.Addr().String())

	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func(nc net.Conn) {
			defer nc.Close()
			ws, e2e, _, err := dialVaultSSHWS(ctx, *server, tok, *session, *requestID, *host, *user, *identity, "forward", *target, *agentPublic)
			if err != nil {
				fmt.Fprintln(os.Stderr, "forward connection failed:", err)
				return
			}
			defer ws.Close()
			_ = bridgeWSStdio(ctx, ws, e2e, nc, nc)
		}(c)
	}
}

// serveWSAgentSocket exposes a temporary 0600 local Unix SSH_AUTH_SOCK backed
// by E2E-encrypted wss://<server>/mcp/ssh/ws?mode=agent&e2e=1&format=binary so
// native ssh/scp can authenticate without ever possessing the private key or having outbound port 22.
func serveWSAgentSocket(ctx context.Context, socketPath, server, token, session, requestID, host, user, identity, pinnedAgentPub string) (func(), []byte, error) {
	wsConn, e2e, verifiedPub, err := dialVaultSSHWS(ctx, server, token, session, requestID, host, user, identity, "agent", "", pinnedAgentPub)
	if err != nil {
		return nil, nil, err
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		_ = wsConn.Close()
		return nil, nil, err
	}
	if err := os.Chmod(socketPath, 0600); err != nil {
		_ = ln.Close()
		_ = wsConn.Close()
		return nil, nil, err
	}

	var rpcMu sync.Mutex
	exchange := func(msg []byte) ([]byte, error) {
		rpcMu.Lock()
		defer rpcMu.Unlock()
		reqPlain, err := json.Marshal(vaultwire.E2EInnerFrame{Type: "data", Data: msg})
		if err != nil {
			return nil, err
		}
		ct, err := e2e.Encrypt(reqPlain)
		if err != nil {
			return nil, err
		}
		_ = wsConn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if err := wsConn.WriteMessage(websocket.BinaryMessage, ct); err != nil {
			return nil, err
		}
		_ = wsConn.SetReadDeadline(time.Now().Add(15 * time.Second))
		msgType, replyWire, err := wsConn.ReadMessage()
		if err != nil {
			return nil, err
		}
		if msgType != websocket.BinaryMessage {
			return nil, errors.New("unexpected non-binary E2E reply from decrypting node")
		}
		replyPlain, err := e2e.Decrypt(replyWire)
		if err != nil {
			return nil, err
		}
		var inner vaultwire.E2EInnerFrame
		if err := json.Unmarshal(replyPlain, &inner); err != nil {
			return nil, err
		}
		if inner.Type == "error" {
			return nil, errors.New(inner.Err)
		}
		if inner.Type != "data" {
			return nil, errors.New("unexpected E2E inner frame type on agent channel")
		}
		return inner.Data, nil
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = wsConn.Close()
	}()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
					hdr := make([]byte, 4)
					if _, err := io.ReadFull(c, hdr); err != nil {
						return
					}
					n := binary.BigEndian.Uint32(hdr)
					if n < 1 || n > 262140 {
						return
					}
					msg := make([]byte, 4+int(n))
					copy(msg, hdr)
					if _, err := io.ReadFull(c, msg[4:]); err != nil {
						return
					}
					reply := []byte{0, 0, 0, 1, 5}
					if msg[4] == 11 || msg[4] == 13 {
						var err error
						reply, err = exchange(msg)
						if err != nil {
							return
						}
					}
					_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
					if _, err := c.Write(reply); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	stop := func() {
		_ = ln.Close()
		_ = wsConn.Close()
		_ = os.Remove(socketPath)
	}
	return stop, verifiedPub, nil
}

// wsSSHCommand runs native `ssh` or `scp` (including `-L` port forwarding!)
// entirely over E2E-encrypted HTTPS/WebSocket via vault.grexie.com -> decrypting node.
func wsSSHCommand(ctx context.Context, o vaultOptions, tool string, args []string) error {
	f := flags("ws-" + tool)
	server := f.String("server", envDefault("VAULT_SERVER", "https://vault.grexie.com"), "Vault HTTPS origin")
	tokenFile := f.String("token-file", "", "file containing MCP Bearer token (or use VAULT_MCP_TOKEN)")
	session := f.String("session", o.Session, "approved ssh-proxy session")
	requestID := f.String("request-id", "", "approved ssh-proxy request ID")
	host := f.String("host", "", "target SSH host matching approved sshHost (defaults to SSH host arg)")
	user := f.String("user", "", "optional SSH login user")
	identity := f.String("identity", o.Identity, "optional SSH identity name")
	agentPublic := f.String("agent-public", envDefault("VAULT_AGENT_PUBLIC", ""), "pinned decrypting node P-256 public key (base64/base64url)")
	if err := f.Parse(args); err != nil {
		return err
	}
	nativeArgs := f.Args()
	if len(nativeArgs) == 0 {
		return fmt.Errorf("usage: vault ws-%s --session NAME [--host HOST] [--] <%s args...>", tool, tool)
	}
	if len(nativeArgs) > 0 && nativeArgs[0] == "--" {
		nativeArgs = nativeArgs[1:]
	}
	tok, err := readMCPToken(*tokenFile)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp("", "grexie-vault-wsssh-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	if err := os.Chmod(tmpDir, 0700); err != nil {
		return err
	}
	sockPath := filepath.Join(tmpDir, "agent.sock")
	stopAgent, verifiedPub, err := serveWSAgentSocket(ctx, sockPath, *server, tok, *session, *requestID, *host, *user, *identity, *agentPublic)
	if err != nil {
		return err
	}
	defer stopAgent()

	pinnedPub := strings.TrimSpace(*agentPublic)
	if pinnedPub == "" && len(verifiedPub) > 0 {
		pinnedPub = base64.RawURLEncoding.EncodeToString(verifiedPub)
	}

	proxyArgs := []string{shellQuoteArg(exe), "_ws-tcp", "--server", shellQuoteArg(*server)}
	if *session != "" {
		proxyArgs = append(proxyArgs, "--session", shellQuoteArg(*session))
	}
	if *requestID != "" {
		proxyArgs = append(proxyArgs, "--request-id", shellQuoteArg(*requestID))
	}
	if *host != "" {
		proxyArgs = append(proxyArgs, "--host", shellQuoteArg(*host))
	} else {
		proxyArgs = append(proxyArgs, "--host", "%h")
	}
	if *user != "" {
		proxyArgs = append(proxyArgs, "--user", shellQuoteArg(*user))
	}
	if *identity != "" {
		proxyArgs = append(proxyArgs, "--identity", shellQuoteArg(*identity))
	}
	if pinnedPub != "" {
		proxyArgs = append(proxyArgs, "--agent-public", shellQuoteArg(pinnedPub))
	}

	var cfgBuf strings.Builder
	cfgBuf.WriteString("Host *\n")
	cfgBuf.WriteString("  IdentityFile none\n")
	cfgBuf.WriteString("  IdentitiesOnly no\n")
	cfgBuf.WriteString("  AddKeysToAgent no\n")
	cfgBuf.WriteString("  PreferredAuthentications publickey\n")
	cfgBuf.WriteString("  PasswordAuthentication no\n")
	cfgBuf.WriteString("  KbdInteractiveAuthentication no\n")
	cfgBuf.WriteString("  ForwardAgent no\n")
	cfgBuf.WriteString("  ControlMaster no\n")
	cfgBuf.WriteString("  ControlPath none\n")
	cfgBuf.WriteString("  IdentityAgent " + sockPath + "\n")
	if *user != "" {
		cfgBuf.WriteString("  User " + *user + "\n")
	}
	cfgBuf.WriteString("  ProxyCommand " + strings.Join(proxyArgs, " ") + "\n")

	cfgPath := filepath.Join(tmpDir, "ssh_config")
	if err := os.WriteFile(cfgPath, []byte(cfgBuf.String()), 0600); err != nil {
		return err
	}

	cmdArgs := append([]string{"-F", cfgPath}, nativeArgs...)
	child := exec.CommandContext(ctx, tool, cmdArgs...)
	env := make([]string, 0, len(os.Environ())+3)
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "SSH_AUTH_SOCK=") || strings.HasPrefix(e, "VAULT_MCP_TOKEN=") || strings.HasPrefix(e, "VAULT_AGENT_PUBLIC=") {
			continue
		}
		env = append(env, e)
	}
	env = append(env, "SSH_AUTH_SOCK="+sockPath, "VAULT_MCP_TOKEN="+tok)
	if pinnedPub != "" {
		env = append(env, "VAULT_AGENT_PUBLIC="+pinnedPub)
	}
	child.Env = env
	child.Stdin = os.Stdin
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	return child.Run()
}

func shellQuoteArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
