package sshproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Client wraps a connected SSH target client and any intermediate ProxyJump
// clients so Close tears down every underlying TCP connection immediately.
type Client struct {
	Target   ResolvedHop
	Hops     []ResolvedHop
	client   *ssh.Client
	allConns []*ssh.Client
	mu       sync.Mutex
	closed   bool
}

// ExecResult contains the output and exit status of a remote SSH command.
type ExecResult struct {
	Host         string   `json:"host"`
	ResolvedHost string   `json:"resolvedHost"`
	User         string   `json:"user"`
	Hops         []string `json:"hops,omitempty"`
	ExitCode     int      `json:"exitCode"`
	Stdout       string   `json:"stdout"`
	Stderr       string   `json:"stderr"`
	Truncated    bool     `json:"truncated,omitempty"`
}

// StreamOptions configures a streaming exec, interactive PTY, or subsystem SSH session.
type StreamOptions struct {
	Mode      string // "exec", "shell", or "subsystem"
	Command   string
	Subsystem string
	Term      string
	Cols      int
	Rows      int
}

// ForwardStream wraps a direct-tcpip forwarded connection (or raw TCP hop connection)
// together with any intermediate SSH/ProxyJump clients so Close tears down everything immediately.
type ForwardStream struct {
	Target  ResolvedHop
	Hops    []ResolvedHop
	Conn    net.Conn
	closers []io.Closer
	mu      sync.Mutex
	closed  bool
}

func (f *ForwardStream) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	closers := f.closers
	f.closers = nil
	f.mu.Unlock()
	var firstErr error
	if f.Conn != nil {
		if err := f.Conn.Close(); err != nil {
			firstErr = err
		}
	}
	for i := len(closers) - 1; i >= 0; i-- {
		if err := closers[i].Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Stream represents an active bidirectional SSH session over the decrypting node.
type Stream struct {
	Client  *Client
	Session *ssh.Session
	Stdin   io.WriteCloser
	Stdout  io.Reader
	Stderr  io.Reader
	mu      sync.Mutex
	closed  bool
}

func (s *Stream) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 || cols > 500 || rows > 200 {
		return errors.New("invalid terminal dimensions")
	}
	return s.Session.WindowChange(rows, cols)
}

func (s *Stream) Wait() (int, error) {
	err := s.Session.Wait()
	if err == nil {
		return 0, nil
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitStatus(), nil
	}
	return -1, err
}

func (s *Stream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	if s.Stdin != nil {
		_ = s.Stdin.Close()
	}
	if s.Session != nil {
		_ = s.Session.Close()
	}
	if s.Client != nil {
		return s.Client.Close()
	}
	return nil
}

// StrongSigner restricts RSA signers to SHA-256/SHA-512 (blocking legacy ssh-rsa SHA-1).
func StrongSigner(signer ssh.Signer) (ssh.Signer, error) {
	if signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		algSigner, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, errors.New("RSA signer does not support SHA-2 algorithms")
		}
		return ssh.NewSignerWithAlgorithms(algSigner, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256})
	}
	return signer, nil
}

func hostKeyCallbackForHop(hop ResolvedHop) (ssh.HostKeyCallback, error) {
	existing := []string{}
	for _, p := range hop.KnownHosts {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			existing = append(existing, p)
		}
	}
	if len(existing) == 0 {
		return nil, fmt.Errorf("strict host key verification failed for %s: no known_hosts file found", hop.Alias)
	}
	baseCB, err := knownhosts.New(existing...)
	if err != nil {
		return nil, fmt.Errorf("failed to load known_hosts for %s: %w", hop.Alias, err)
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		// Honor HostKeyAlias first when configured in ~/.ssh/config (matches OpenSSH).
		candidates := []string{}
		if hop.HostKeyAlias != "" {
			candidates = append(candidates, net.JoinHostPort(hop.HostKeyAlias, strconv.Itoa(hop.Port)))
		} else {
			candidates = append(candidates, hostname)
			if hop.Alias != "" && hop.Alias != hop.HostName {
				candidates = append(candidates, net.JoinHostPort(hop.Alias, strconv.Itoa(hop.Port)))
			}
		}
		var firstErr error
		for _, cand := range candidates {
			err := baseCB(cand, remote, key)
			if err == nil {
				return nil
			}
			// Never mask a host key mismatch (MITM / key changed) with a fallback alias!
			var keyErr *knownhosts.KeyError
			if errors.As(err, &keyErr) && len(keyErr.Want) > 0 {
				return fmt.Errorf("SSH host key mismatch for %s (%s): remote key does not match known_hosts", hop.Alias, cand)
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		return fmt.Errorf("SSH host key not trusted in known_hosts for %s (%s): %v", hop.Alias, candidates[0], firstErr)
	}, nil
}

// Dial connects through any ProxyJump hops to the target host using only the
// supplied in-memory signer and strict known_hosts host-key verification.
func Dial(ctx context.Context, signer ssh.Signer, opts ResolveOptions) (*Client, error) {
	strong, err := StrongSigner(signer)
	if err != nil {
		return nil, err
	}
	plan, err := ResolvePlan(opts)
	if err != nil {
		return nil, err
	}

	var clients []*ssh.Client
	cleanup := func() {
		for i := len(clients) - 1; i >= 0; i-- {
			_ = clients[i].Close()
		}
	}

	var prev *ssh.Client
	for _, hop := range plan {
		hkcb, err := hostKeyCallbackForHop(hop)
		if err != nil {
			cleanup()
			return nil, err
		}
		addr := hop.Address()
		var rawConn net.Conn
		if prev == nil {
			dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 20 * time.Second}
			rawConn, err = dialer.DialContext(ctx, "tcp", addr)
		} else {
			rawConn, err = prev.DialContext(ctx, "tcp", addr)
		}
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("SSH dial to %s (%s) failed: %w", hop.Alias, addr, err)
		}

		cfg := &ssh.ClientConfig{
			User:            hop.User,
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(strong)},
			HostKeyCallback: hkcb,
			Timeout:         15 * time.Second,
		}

		// Ensure handshake aborts immediately if ctx cancels.
		done := make(chan struct{})
		go func(c net.Conn) {
			select {
			case <-ctx.Done():
				_ = c.Close()
			case <-done:
			}
		}(rawConn)

		sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
		close(done)
		if err != nil {
			_ = rawConn.Close()
			cleanup()
			return nil, fmt.Errorf("SSH handshake with %s (%s) failed: %w", hop.Alias, addr, err)
		}
		c := ssh.NewClient(sshConn, chans, reqs)
		clients = append(clients, c)
		prev = c
	}

	return &Client{
		Target:   plan[len(plan)-1],
		Hops:     plan[:len(plan)-1],
		client:   prev,
		allConns: clients,
	}, nil
}

// Close terminates the target SSH connection and all intermediate ProxyJump hops immediately.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	conns := c.allConns
	c.allConns = nil
	c.mu.Unlock()

	var firstErr error
	for i := len(conns) - 1; i >= 0; i-- {
		if err := conns[i].Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if l.buf.Len() < l.limit {
		rem := l.limit - l.buf.Len()
		if len(p) > rem {
			l.buf.Write(p[:rem])
			l.truncated = true
		} else {
			l.buf.Write(p)
		}
	} else if len(p) > 0 {
		l.truncated = true
	}
	return n, nil
}

// Exec runs a single non-interactive SSH command and kills the connection immediately if ctx cancels.
func (c *Client) Exec(ctx context.Context, command, stdin string, maxOutputBytes int) (ExecResult, error) {
	if maxOutputBytes <= 0 {
		maxOutputBytes = 2 * 1024 * 1024
	}
	sess, err := c.client.NewSession()
	if err != nil {
		return ExecResult{}, err
	}
	defer sess.Close()

	stdout := &limitedBuffer{limit: maxOutputBytes}
	stderr := &limitedBuffer{limit: maxOutputBytes}
	sess.Stdout = stdout
	sess.Stderr = stderr
	if stdin != "" {
		sess.Stdin = bytes.NewBufferString(stdin)
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = sess.Close()
			_ = c.Close()
		case <-done:
		}
	}()

	err = sess.Run(command)
	close(done)

	hops := make([]string, 0, len(c.Hops))
	for _, h := range c.Hops {
		hops = append(hops, h.Alias)
	}
	res := ExecResult{
		Host:         c.Target.Alias,
		ResolvedHost: c.Target.Address(),
		User:         c.Target.User,
		Hops:         hops,
		Stdout:       stdout.buf.String(),
		Stderr:       stderr.buf.String(),
		Truncated:    stdout.truncated || stderr.truncated,
	}
	if err == nil {
		return res, nil
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitStatus()
		return res, nil
	}
	return res, err
}

// OpenStream opens a streaming exec or interactive PTY shell session.
// Closing the returned Stream tears down both the session and underlying SSH connections.
func (c *Client) OpenStream(ctx context.Context, opts StreamOptions) (*Stream, error) {
	sess, err := c.client.NewSession()
	if err != nil {
		return nil, err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}

	mode := opts.Mode
	if mode == "" {
		if opts.Command != "" {
			mode = "exec"
		} else {
			mode = "shell"
		}
	}

	if mode == "shell" {
		term := opts.Term
		if term == "" {
			term = "xterm-256color"
		}
		cols, rows := opts.Cols, opts.Rows
		if cols <= 0 {
			cols = 80
		}
		if rows <= 0 {
			rows = 24
		}
		modes := ssh.TerminalModes{
			ssh.ECHO:          1,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		}
		if err := sess.RequestPty(term, rows, cols, modes); err != nil {
			_ = sess.Close()
			return nil, fmt.Errorf("PTY request failed: %w", err)
		}
		if err := sess.Shell(); err != nil {
			_ = sess.Close()
			return nil, fmt.Errorf("SSH shell start failed: %w", err)
		}
	} else if mode == "exec" {
		if opts.Command == "" {
			_ = sess.Close()
			return nil, errors.New("command is required for exec mode")
		}
		if err := sess.Start(opts.Command); err != nil {
			_ = sess.Close()
			return nil, fmt.Errorf("SSH command start failed: %w", err)
		}
	} else if mode == "subsystem" {
		if opts.Subsystem == "" {
			_ = sess.Close()
			return nil, errors.New("subsystem is required for subsystem mode")
		}
		if err := sess.RequestSubsystem(opts.Subsystem); err != nil {
			_ = sess.Close()
			return nil, fmt.Errorf("SSH subsystem %q failed: %w", opts.Subsystem, err)
		}
	} else {
		_ = sess.Close()
		return nil, fmt.Errorf("unsupported SSH stream mode %q", mode)
	}

	st := &Stream{
		Client:  c,
		Session: sess,
		Stdin:   stdin,
		Stdout:  stdout,
		Stderr:  stderr,
	}
	go func() {
		<-ctx.Done()
		_ = st.Close()
	}()
	return st, nil
}

// OpenForward opens an SSH direct-tcpip port forward channel to targetAddr
// through this SSH client. Closing the returned ForwardStream tears down the
// forwarded TCP connection AND the underlying SSH/ProxyJump clients immediately.
func (c *Client) OpenForward(ctx context.Context, targetAddr string) (*ForwardStream, error) {
	conn, err := c.client.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, fmt.Errorf("SSH port forward to %s failed: %w", targetAddr, err)
	}
	fs := &ForwardStream{
		Target:  c.Target,
		Hops:    c.Hops,
		Conn:    conn,
		closers: []io.Closer{c},
	}
	go func() {
		<-ctx.Done()
		_ = fs.Close()
	}()
	return fs, nil
}

// DialTCP dials any ProxyJump hops (with strict known_hosts verification using
// the in-memory signer) and returns a raw TCP connection to the final target's
// SSH port so native OpenSSH/SCP ProxyCommand can run over WebSocket while the
// private key remains on the decrypting node.
func DialTCP(ctx context.Context, signer ssh.Signer, opts ResolveOptions) (*ForwardStream, error) {
	plan, err := ResolvePlan(opts)
	if err != nil {
		return nil, err
	}
	target := plan[len(plan)-1]
	jumpHops := plan[:len(plan)-1]

	var closers []io.Closer
	cleanup := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			_ = closers[i].Close()
		}
	}

	var prev *ssh.Client
	if len(jumpHops) > 0 {
		strong, err := StrongSigner(signer)
		if err != nil {
			return nil, err
		}
		for _, hop := range jumpHops {
			hkcb, err := hostKeyCallbackForHop(hop)
			if err != nil {
				cleanup()
				return nil, err
			}
			addr := hop.Address()
			var rawConn net.Conn
			if prev == nil {
				dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 20 * time.Second}
				rawConn, err = dialer.DialContext(ctx, "tcp", addr)
			} else {
				rawConn, err = prev.DialContext(ctx, "tcp", addr)
			}
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("SSH jump dial to %s (%s) failed: %w", hop.Alias, addr, err)
			}
			cfg := &ssh.ClientConfig{
				User:            hop.User,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(strong)},
				HostKeyCallback: hkcb,
				Timeout:         15 * time.Second,
			}
			done := make(chan struct{})
			go func(c net.Conn) {
				select {
				case <-ctx.Done():
					_ = c.Close()
				case <-done:
				}
			}(rawConn)
			sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
			close(done)
			if err != nil {
				_ = rawConn.Close()
				cleanup()
				return nil, fmt.Errorf("SSH jump handshake with %s (%s) failed: %w", hop.Alias, addr, err)
			}
			c := ssh.NewClient(sshConn, chans, reqs)
			closers = append(closers, c)
			prev = c
		}
	}

	addr := target.Address()
	var conn net.Conn
	if prev == nil {
		dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 20 * time.Second}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = prev.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("TCP dial to %s (%s) failed: %w", target.Alias, addr, err)
	}
	fs := &ForwardStream{
		Target:  target,
		Hops:    jumpHops,
		Conn:    conn,
		closers: closers,
	}
	go func() {
		<-ctx.Done()
		_ = fs.Close()
	}()
	return fs, nil
}
