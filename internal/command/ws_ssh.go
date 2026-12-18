//go:build unix

package command

import (
	"context"
	"encoding/binary"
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

func dialVaultSSHWS(ctx context.Context, server, token, session, requestID, host, user, identity, mode, target string) (*websocket.Conn, error) {
	base, err := wsBaseURL(server)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("mode", mode)
	q.Set("format", "binary")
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
				return nil, fmt.Errorf("vault WebSocket SSH proxy refused (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
			}
			return nil, fmt.Errorf("vault WebSocket SSH proxy refused (HTTP %d)", resp.StatusCode)
		}
		return nil, err
	}
	return conn, nil
}

// wsTCPCommand implements the OpenSSH ProxyCommand helper (`vault _ws-tcp`)
// that bridges stdin/stdout directly to wss://<server>/mcp/ssh/ws?mode=tcp&format=binary.
func wsTCPCommand(ctx context.Context, o vaultOptions, args []string) error {
	f := flags("_ws-tcp")
	server := f.String("server", envDefault("VAULT_SERVER", "https://vault.grexie.com"), "Vault HTTPS origin")
	tokenFile := f.String("token-file", "", "file containing MCP Bearer token (or use VAULT_MCP_TOKEN)")
	session := f.String("session", o.Session, "approved ssh-proxy session")
	requestID := f.String("request-id", "", "approved ssh-proxy request ID")
	host := f.String("host", "", "target SSH host matching approved sshHost")
	user := f.String("user", "", "optional SSH user")
	identity := f.String("identity", o.Identity, "optional SSH identity")
	if err := f.Parse(args); err != nil {
		return err
	}
	tok, err := readMCPToken(*tokenFile)
	if err != nil {
		return err
	}
	conn, err := dialVaultSSHWS(ctx, *server, tok, *session, *requestID, *host, *user, *identity, "tcp", "")
	if err != nil {
		return err
	}
	defer conn.Close()

	return bridgeWSStdio(ctx, conn, os.Stdin, os.Stdout)
}

func bridgeWSStdio(ctx context.Context, conn *websocket.Conn, in io.Reader, out io.Writer) error {
	errCh := make(chan error, 2)
	var writeMu sync.Mutex

	// WS -> stdout
	go func() {
		for {
			msgType, data, err := conn.ReadMessage()
			if err != nil {
				errCh <- err
				return
			}
			if msgType == websocket.BinaryMessage && len(data) > 0 {
				if _, werr := out.Write(data); werr != nil {
					errCh <- werr
					return
				}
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
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
				werr := conn.WriteMessage(websocket.BinaryMessage, chunk)
				writeMu.Unlock()
				if werr != nil {
					errCh <- werr
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					writeMu.Lock()
					_ = conn.WriteJSON(map[string]any{"type": "eof"})
					writeMu.Unlock()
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
// over WebSocket `mode=forward&format=binary` through the decrypting node's SSH direct-tcpip channel.
func wsForwardCommand(ctx context.Context, o vaultOptions, args []string) error {
	f := flags("ws-forward")
	server := f.String("server", envDefault("VAULT_SERVER", "https://vault.grexie.com"), "Vault HTTPS origin")
	tokenFile := f.String("token-file", "", "file containing MCP Bearer token (or use VAULT_MCP_TOKEN)")
	session := f.String("session", o.Session, "approved ssh-proxy session")
	requestID := f.String("request-id", "", "approved ssh-proxy request ID")
	host := f.String("host", "", "target SSH host matching approved sshHost")
	user := f.String("user", "", "optional SSH user")
	identity := f.String("identity", o.Identity, "optional SSH identity")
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
	fmt.Fprintf(os.Stderr, "Forwarding %s -> %s via %s (WebSocket SSH)\n", ln.Addr().String(), *target, *host)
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
			ws, err := dialVaultSSHWS(ctx, *server, tok, *session, *requestID, *host, *user, *identity, "forward", *target)
			if err != nil {
				fmt.Fprintln(os.Stderr, "forward connection failed:", err)
				return
			}
			defer ws.Close()
			_ = bridgeWSStdio(ctx, ws, nc, nc)
		}(c)
	}
}

// serveWSAgentSocket exposes a temporary 0600 local Unix SSH_AUTH_SOCK backed
// by wss://<server>/mcp/ssh/ws?mode=agent&format=binary so native ssh/scp can
// authenticate without ever possessing the private key or having outbound port 22.
func serveWSAgentSocket(ctx context.Context, socketPath, server, token, session, requestID, host, user, identity string) (func(), error) {
	wsConn, err := dialVaultSSHWS(ctx, server, token, session, requestID, host, user, identity, "agent", "")
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		_ = wsConn.Close()
		return nil, err
	}
	if err := os.Chmod(socketPath, 0600); err != nil {
		_ = ln.Close()
		_ = wsConn.Close()
		return nil, err
	}

	var rpcMu sync.Mutex
	exchange := func(msg []byte) ([]byte, error) {
		rpcMu.Lock()
		defer rpcMu.Unlock()
		_ = wsConn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if err := wsConn.WriteMessage(websocket.BinaryMessage, msg); err != nil {
			return nil, err
		}
		_ = wsConn.SetReadDeadline(time.Now().Add(15 * time.Second))
		_, reply, err := wsConn.ReadMessage()
		if err != nil {
			return nil, err
		}
		return reply, nil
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
	return stop, nil
}

// wsSSHCommand runs native `ssh` or `scp` (including `-L` port forwarding!)
// entirely over HTTPS/WebSocket via vault.grexie.com -> decrypting node.
func wsSSHCommand(ctx context.Context, o vaultOptions, tool string, args []string) error {
	f := flags("ws-" + tool)
	server := f.String("server", envDefault("VAULT_SERVER", "https://vault.grexie.com"), "Vault HTTPS origin")
	tokenFile := f.String("token-file", "", "file containing MCP Bearer token (or use VAULT_MCP_TOKEN)")
	session := f.String("session", o.Session, "approved ssh-proxy session")
	requestID := f.String("request-id", "", "approved ssh-proxy request ID")
	host := f.String("host", "", "target SSH host matching approved sshHost (defaults to SSH host arg)")
	user := f.String("user", "", "optional SSH login user")
	identity := f.String("identity", o.Identity, "optional SSH identity name")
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
	stopAgent, err := serveWSAgentSocket(ctx, sockPath, *server, tok, *session, *requestID, *host, *user, *identity)
	if err != nil {
		return err
	}
	defer stopAgent()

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
	env := make([]string, 0, len(os.Environ())+2)
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "SSH_AUTH_SOCK=") || strings.HasPrefix(e, "VAULT_MCP_TOKEN=") {
			continue
		}
		env = append(env, e)
	}
	env = append(env, "SSH_AUTH_SOCK="+sockPath, "VAULT_MCP_TOKEN="+tok)
	child.Env = env
	child.Stdin = os.Stdin
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	return child.Run()
}

func shellQuoteArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
