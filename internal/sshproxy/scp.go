package sshproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func validateRemotePath(p string) error {
	if p == "" || len(p) > 2048 || strings.ContainsAny(p, "\x00\r\n") {
		return errors.New("invalid remote path")
	}
	return nil
}

func validateFileMode(mode string) (string, error) {
	if mode == "" {
		return "0644", nil
	}
	if len(mode) != 4 {
		return "", errors.New("file mode must be 4 octal digits (e.g. 0644)")
	}
	for _, ch := range mode {
		if ch < '0' || ch > '7' {
			return "", errors.New("file mode must be octal digits")
		}
	}
	return mode, nil
}

func readSCPAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	switch b {
	case 0:
		return nil
	case 1, 2:
		msg, _ := r.ReadString('\n')
		msg = strings.TrimSpace(msg)
		if msg == "" {
			msg = "remote scp error"
		}
		return errors.New(msg)
	default:
		return fmt.Errorf("unexpected scp ack byte 0x%02x", b)
	}
}

// SCPUpload uploads data to remotePath using the standard remote `scp -t` protocol.
// Cancelling ctx immediately terminates the session and underlying SSH connection.
func (c *Client) SCPUpload(ctx context.Context, remotePath, mode string, data []byte) error {
	if err := validateRemotePath(remotePath); err != nil {
		return err
	}
	fileMode, err := validateFileMode(mode)
	if err != nil {
		return err
	}
	base := path.Base(remotePath)
	if base == "" || base == "." || base == "/" || strings.ContainsAny(base, "\x00\r\n/") {
		return errors.New("invalid remote file name")
	}

	sess, err := c.client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	stdin, err := sess.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = sess.Close()
			_ = c.Close()
		case <-done:
		}
	}()
	defer close(done)

	if err := sess.Start("scp -t -- " + shellQuote(remotePath)); err != nil {
		return fmt.Errorf("failed to start remote scp sink: %w", err)
	}

	br := bufio.NewReader(stdout)
	if err := readSCPAck(br); err != nil {
		_ = stdin.Close()
		return err
	}
	header := fmt.Sprintf("C%s %d %s\n", fileMode, len(data), base)
	if _, err := io.WriteString(stdin, header); err != nil {
		return err
	}
	if err := readSCPAck(br); err != nil {
		_ = stdin.Close()
		return err
	}
	if len(data) > 0 {
		if _, err := stdin.Write(data); err != nil {
			return err
		}
	}
	if _, err := stdin.Write([]byte{0}); err != nil {
		return err
	}
	if err := readSCPAck(br); err != nil {
		_ = stdin.Close()
		return err
	}
	_ = stdin.Close()
	if err := sess.Wait(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if s := strings.TrimSpace(stderr.String()); s != "" {
			return errors.New(s)
		}
		return err
	}
	return nil
}

// SCPFile holds a file downloaded via `scp -f`.
type SCPFile struct {
	Name string `json:"name"`
	Mode string `json:"mode"`
	Size int    `json:"size"`
	Data []byte `json:"-"`
}

// SCPDownload downloads a single file from remotePath using the standard remote `scp -f` protocol.
func (c *Client) SCPDownload(ctx context.Context, remotePath string, maxBytes int) (SCPFile, error) {
	if err := validateRemotePath(remotePath); err != nil {
		return SCPFile{}, err
	}
	if maxBytes <= 0 {
		maxBytes = 8 * 1024 * 1024
	}

	sess, err := c.client.NewSession()
	if err != nil {
		return SCPFile{}, err
	}
	defer sess.Close()

	stdin, err := sess.StdinPipe()
	if err != nil {
		return SCPFile{}, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return SCPFile{}, err
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = sess.Close()
			_ = c.Close()
		case <-done:
		}
	}()
	defer close(done)

	if err := sess.Start("scp -f -- " + shellQuote(remotePath)); err != nil {
		return SCPFile{}, fmt.Errorf("failed to start remote scp source: %w", err)
	}

	// Send initial ready byte.
	if _, err := stdin.Write([]byte{0}); err != nil {
		return SCPFile{}, err
	}
	br := bufio.NewReader(stdout)
	for {
		b, err := br.ReadByte()
		if err != nil {
			return SCPFile{}, err
		}
		switch b {
		case 1, 2:
			msg, _ := br.ReadString('\n')
			return SCPFile{}, errors.New(strings.TrimSpace(msg))
		case 'T':
			// Optional mtime/atime line; discard and ack.
			if _, err := br.ReadString('\n'); err != nil {
				return SCPFile{}, err
			}
			if _, err := stdin.Write([]byte{0}); err != nil {
				return SCPFile{}, err
			}
		case 'C':
			line, err := br.ReadString('\n')
			if err != nil {
				return SCPFile{}, err
			}
			parts := strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 3)
			if len(parts) != 3 {
				return SCPFile{}, errors.New("malformed scp file header")
			}
			size, err := strconv.Atoi(parts[1])
			if err != nil || size < 0 || size > maxBytes {
				return SCPFile{}, fmt.Errorf("remote file size %q exceeds limit (%d bytes)", parts[1], maxBytes)
			}
			if _, err := stdin.Write([]byte{0}); err != nil {
				return SCPFile{}, err
			}
			buf := make([]byte, size)
			if _, err := io.ReadFull(br, buf); err != nil {
				return SCPFile{}, err
			}
			if err := readSCPAck(br); err != nil {
				return SCPFile{}, err
			}
			if _, err := stdin.Write([]byte{0}); err != nil {
				return SCPFile{}, err
			}
			_ = stdin.Close()
			_ = sess.Wait()
			return SCPFile{
				Name: parts[2],
				Mode: parts[0],
				Size: size,
				Data: buf,
			}, nil
		default:
			return SCPFile{}, fmt.Errorf("unexpected scp record type %q", b)
		}
	}
}
