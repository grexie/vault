package sshproxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type testSSHServer struct {
	addr    string
	hostKey ssh.PublicKey
	closeFn func()
}

func startTestSSHServer(t *testing.T, allowedClientPub ssh.PublicKey, allowDirectTCPIP bool, execHandler func(cmd string, ch ssh.Channel)) *testSSHServer {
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
			if bytes.Equal(pub.Marshal(), allowedClientPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized key")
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
						if !allowDirectTCPIP {
							_ = newCh.Reject(ssh.Prohibited, "forwarding disabled")
							continue
						}
						var d struct {
							DestAddr   string
							DestPort   uint32
							OriginAddr string
							OriginPort uint32
						}
						if err := ssh.Unmarshal(newCh.ExtraData(), &d); err != nil {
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
									var payload struct{ Cmd string }
									_ = ssh.Unmarshal(req.Payload, &payload)
									_ = req.Reply(true, nil)
									if execHandler != nil {
										execHandler(payload.Cmd, ch)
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

	return &testSSHServer{
		addr:    ln.Addr().String(),
		hostKey: hostSigner.PublicKey(),
		closeFn: func() { _ = ln.Close() },
	}
}

func sendExitStatus(ch ssh.Channel, code uint32) {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, code)
	_, _ = ch.SendRequest("exit-status", false, b)
}

func TestSSHProxyConfigProxyJumpHostKeyAndCancelKill(t *testing.T) {
	_, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	clientSigner, _ := ssh.NewSignerFromKey(clientPriv)

	jumpSrv := startTestSSHServer(t, clientSigner.PublicKey(), true, nil)
	defer jumpSrv.closeFn()

	targetStarted := make(chan struct{}, 2)
	targetClosed := make(chan struct{}, 2)
	targetSrv := startTestSSHServer(t, clientSigner.PublicKey(), false, func(cmd string, ch ssh.Channel) {
		switch cmd {
		case "echo hello":
			_, _ = ch.Write([]byte("hello-from-target\n"))
			_, _ = ch.Stderr().Write([]byte("warn-stderr\n"))
			sendExitStatus(ch, 0)
		case "sleep-forever":
			targetStarted <- struct{}{}
			// Wait until channel closes (revocation kill!).
			buf := make([]byte, 16)
			for {
				if _, err := ch.Read(buf); err != nil {
					targetClosed <- struct{}{}
					return
				}
			}
		default:
			sendExitStatus(ch, 42)
		}
	})
	defer targetSrv.closeFn()

	_, jumpPortStr, _ := net.SplitHostPort(jumpSrv.addr)
	_, targetPortStr, _ := net.SplitHostPort(targetSrv.addr)

	dir := t.TempDir()
	khPath := filepath.Join(dir, "known_hosts")
	khContent := strings.Join([]string{
		knownhosts.Line([]string{knownhosts.Normalize(jumpSrv.addr)}, jumpSrv.hostKey),
		knownhosts.Line([]string{knownhosts.Normalize("target-alias:" + targetPortStr)}, targetSrv.hostKey),
	}, "\n") + "\n"
	if err := os.WriteFile(khPath, []byte(khContent), 0600); err != nil {
		t.Fatal(err)
	}

	sshCfgPath := filepath.Join(dir, "config")
	sshCfg := fmt.Sprintf(`
Host jump-box
  HostName 127.0.0.1
  Port %s
  User jumpuser

Host prod-node
  HostName 127.0.0.1
  Port %s
  User tim
  ProxyJump jump-box
  HostKeyAlias target-alias
`, jumpPortStr, targetPortStr)
	if err := os.WriteFile(sshCfgPath, []byte(sshCfg), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Connect through ProxyJump + HostKeyAlias from ~/.ssh/config and run command.
	ctx := context.Background()
	c, err := Dial(ctx, clientSigner, ResolveOptions{
		Host:            "prod-node",
		UseSSHConfig:    true,
		SSHConfigPath:   sshCfgPath,
		KnownHostsFiles: []string{khPath},
	})
	if err != nil {
		t.Fatalf("Dial via ProxyJump failed: %v", err)
	}
	res, err := c.Exec(ctx, "echo hello", "", 65536)
	_ = c.Close()
	if err != nil {
		t.Fatalf("Exec failed: %v", err)
	}
	if res.ExitCode != 0 || res.Stdout != "hello-from-target\n" || res.Stderr != "warn-stderr\n" || res.User != "tim" || len(res.Hops) != 1 || res.Hops[0] != "jump-box" {
		t.Fatalf("unexpected ExecResult: %+v", res)
	}

	// 2. Reject unknown host key (strict known_hosts enforcement!).
	emptyKH := filepath.Join(dir, "empty_known_hosts")
	_ = os.WriteFile(emptyKH, []byte(""), 0600)
	if _, err := Dial(ctx, clientSigner, ResolveOptions{
		Host:            "prod-node",
		UseSSHConfig:    true,
		SSHConfigPath:   sshCfgPath,
		KnownHostsFiles: []string{emptyKH},
	}); err == nil {
		t.Fatal("expected error for unknown host key")
	}

	// 3. Verify cancelling context / closing client IMMEDIATELY kills an active SSH connection!
	killCtx, killCancel := context.WithCancel(context.Background())
	c2, err := Dial(killCtx, clientSigner, ResolveOptions{
		Host:            "prod-node",
		UseSSHConfig:    true,
		SSHConfigPath:   sshCfgPath,
		KnownHostsFiles: []string{khPath},
	})
	if err != nil {
		t.Fatalf("Dial for kill test failed: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		_, err := c2.Exec(killCtx, "sleep-forever", "", 65536)
		errCh <- err
	}()
	select {
	case <-targetStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("target command never started")
	}
	// Simulate immediate revocation!
	killCancel()
	select {
	case <-targetClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("target SSH connection was NOT killed upon cancellation/revocation")
	}
	if err := <-errCh; err == nil {
		t.Fatal("expected error when active SSH command is killed")
	}
}
