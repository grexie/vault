package deviceagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/vaultwire"
)

// RunTunnel maintains an outbound, device-proof-authenticated WebSocket tunnel
// from this decrypting node to central so public MCP clients can reach this node
// without exposing any inbound port on the node.
func (a *Agent) RunTunnel(ctx context.Context) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		connected := a.runTunnelOnce(ctx)
		if connected {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff *= 2
			if backoff > 15*time.Second {
				backoff = 15 * time.Second
			}
		}
	}
}

func (a *Agent) tunnelURL() string {
	base := a.client.Config.Server
	if strings.HasPrefix(base, "https://") {
		base = "wss://" + strings.TrimPrefix(base, "https://")
	} else if strings.HasPrefix(base, "http://") {
		base = "ws://" + strings.TrimPrefix(base, "http://")
	}
	return strings.TrimRight(base, "/") + "/api/v1/device/agent-tunnel"
}

func (a *Agent) runTunnelOnce(ctx context.Context) bool {
	path := "/api/v1/device/agent-tunnel"
	proof, err := vaultwire.Sign(a.client.Config.PrivateKey, "http", vaultwire.HTTPProof{
		DeviceID: a.client.Config.Device.ID,
		Method:   "GET",
		Path:     path,
		BodyHash: vaultwire.Digest(nil),
		Nonce:    device.RandomID(),
		At:       time.Now().UTC(),
	})
	if err != nil {
		return false
	}
	pb, _ := json.Marshal(proof)
	headers := http.Header{}
	headers.Set("X-Vault-Proof", base64.RawURLEncoding.EncodeToString(pb))

	dialer := websocket.Dialer{
		HandshakeTimeout: 15 * time.Second,
	}
	conn, _, err := dialer.DialContext(ctx, a.tunnelURL(), headers)
	if err != nil {
		if ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "agent tunnel dial failed: %v\n", err)
		}
		return false
	}
	defer conn.Close()

	var writeMu sync.Mutex
	conn.SetReadLimit(8 * 1024 * 1024)
	_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
	conn.SetPingHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return conn.WriteMessage(websocket.PongMessage, []byte(appData))
	})
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
		return nil
	})

	sendFrame := func(frame vaultwire.TunnelFrame) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return conn.WriteJSON(frame)
	}

	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				err := conn.WriteMessage(websocket.PingMessage, nil)
				writeMu.Unlock()
				if err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()

	for {
		var frame vaultwire.TunnelFrame
		if err := conn.ReadJSON(&frame); err != nil {
			if ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "agent tunnel disconnected: %v\n", err)
			}
			return true
		}
		_ = conn.SetReadDeadline(time.Now().Add(70 * time.Second))
		switch frame.Type {
		case "ping":
			_ = sendFrame(vaultwire.TunnelFrame{ID: frame.ID, Type: "pong"})
		case "revoke_token":
			a.RevokeMCPToken(frame.TokenID)
		case "revoke_request":
			a.RevokeRequest(frame.ID)
		case "ssh_open":
			f := frame
			go a.handleSSHStreamOpen(ctx, sendFrame, f)
		case "ssh_data":
			a.handleSSHStreamData(frame)
		case "ssh_resize":
			a.handleSSHStreamResize(frame)
		case "ssh_eof":
			a.handleSSHStreamEOF(frame)
		case "ssh_close":
			a.handleSSHStreamClose(frame)
		case "mcp_call":
			f := frame
			go func() {
				callCtx, cancel := context.WithTimeout(ctx, 310*time.Second)
				defer cancel()
				body, status := a.HandleMCP(callCtx, f.Grant, f.Payload)
				_ = sendFrame(vaultwire.TunnelFrame{
					ID:         f.ID,
					Type:       "mcp_reply",
					Payload:    body,
					StatusCode: status,
				})
			}()
		}
	}
}
