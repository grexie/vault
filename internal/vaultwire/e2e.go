package vaultwire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"sync"

	"golang.org/x/crypto/hkdf"
)

// E2EHandshake is signed by the paired decrypting node's P-256 identity key
// ("ssh-e2e") during WebSocket SSH proxy setup so central cannot MITM the
// ephemeral ECDH key exchange.
type E2EHandshake struct {
	StreamID  string `json:"streamId"`
	ClientPub []byte `json:"clientPub"`
	NodePub   []byte `json:"nodePub"`
	Salt      []byte `json:"salt"`
	Host      string `json:"host,omitempty"`
	Mode      string `json:"mode,omitempty"`
}

// E2EStream implements authenticated, forward-secret, directional AES-256-GCM
// frame encryption with strictly monotonic 64-bit sequence nonces (preventing
// replay, reordering, truncation, and central inspection).
type E2EStream struct {
	streamID string
	sendDir  string
	recvDir  string
	sendAEAD cipher.AEAD
	recvAEAD cipher.AEAD
	sendMu   sync.Mutex
	recvMu   sync.Mutex
	sendSeq  uint64
	recvSeq  uint64
}

// NewE2EStream derives directional AES-256-GCM keys from a P-256 ECDH exchange.
// isNode=true means this side is the decrypting node (sends "n2c", receives "c2n");
// isNode=false means this side is the client (sends "c2n", receives "n2c").
func NewE2EStream(privateKey, peerPublic, salt []byte, streamID string, isNode bool) (*E2EStream, error) {
	if len(salt) != 32 || streamID == "" {
		return nil, errors.New("invalid E2E stream parameters")
	}
	priv, err := ecdh.P256().NewPrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	pub, err := ecdh.P256().NewPublicKey(peerPublic)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, err
	}
	defer clear(shared)

	derive := func(dir string) (cipher.AEAD, error) {
		key := make([]byte, 32)
		defer clear(key)
		info := []byte("grexie-vault/ssh-e2e/" + dir + "/v1\x00" + streamID)
		if _, err := io.ReadFull(hkdf.New(sha256.New, shared, salt, info), key); err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}

	c2n, err := derive("c2n")
	if err != nil {
		return nil, err
	}
	n2c, err := derive("n2c")
	if err != nil {
		return nil, err
	}

	st := &E2EStream{streamID: streamID}
	if isNode {
		st.sendDir, st.recvDir = "n2c", "c2n"
		st.sendAEAD, st.recvAEAD = n2c, c2n
	} else {
		st.sendDir, st.recvDir = "c2n", "n2c"
		st.sendAEAD, st.recvAEAD = c2n, n2c
	}
	return st, nil
}

// RandomSalt returns 32 cryptographically random bytes for an E2E handshake.
func RandomSalt() ([]byte, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return b, err
}

func makeStreamNonce(seq uint64) []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func makeStreamAAD(streamID, dir string, seq uint64) []byte {
	return []byte(streamID + ":" + dir + ":" + strconv.FormatUint(seq, 10))
}

// Encrypt seals one plaintext frame with the next monotonic sequence number.
// Wire format: [8-byte big-endian seq || AES-256-GCM ciphertext+tag].
func (s *E2EStream) Encrypt(plaintext []byte) ([]byte, error) {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	seq := s.sendSeq
	if seq == ^uint64(0) {
		return nil, errors.New("E2E stream sequence exhausted")
	}
	s.sendSeq++
	nonce := makeStreamNonce(seq)
	aad := makeStreamAAD(s.streamID, s.sendDir, seq)
	out := make([]byte, 8, 8+len(plaintext)+s.sendAEAD.Overhead())
	binary.BigEndian.PutUint64(out[:8], seq)
	out = s.sendAEAD.Seal(out, nonce, plaintext, aad)
	return out, nil
}

// Decrypt verifies the exact next monotonic sequence number and opens the frame.
func (s *E2EStream) Decrypt(wire []byte) ([]byte, error) {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	if len(wire) < 8+s.recvAEAD.Overhead() {
		return nil, errors.New("truncated E2E frame")
	}
	seq := binary.BigEndian.Uint64(wire[:8])
	if seq != s.recvSeq {
		return nil, errors.New("E2E frame sequence mismatch or replay")
	}
	nonce := makeStreamNonce(seq)
	aad := makeStreamAAD(s.streamID, s.recvDir, seq)
	plain, err := s.recvAEAD.Open(nil, nonce, wire[8:], aad)
	if err != nil {
		return nil, errors.New("E2E frame authentication failed")
	}
	s.recvSeq++
	return plain, nil
}
