package vaultwire

import (
	"bytes"
	"testing"
)

func TestE2EStreamDirectionalAndIntegrity(t *testing.T) {
	clientKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	nodeKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	salt, err := RandomSalt()
	if err != nil {
		t.Fatal(err)
	}

	clientStream, err := NewE2EStream(clientKey.Bytes(), nodeKey.PublicKey().Bytes(), salt, "ssh_test_1", false)
	if err != nil {
		t.Fatal(err)
	}
	nodeStream, err := NewE2EStream(nodeKey.Bytes(), clientKey.PublicKey().Bytes(), salt, "ssh_test_1", true)
	if err != nil {
		t.Fatal(err)
	}

	// Bidirectional round-trip across multiple frames.
	c2n0, err := clientStream.Encrypt([]byte("hello-node-0"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(c2n0, []byte("hello-node-0")) {
		t.Fatal("ciphertext leaked plaintext")
	}
	c2n1, err := clientStream.Encrypt([]byte("hello-node-1"))
	if err != nil {
		t.Fatal(err)
	}

	// Reordering (frame 1 before frame 0) must fail without advancing recvSeq.
	if _, err := nodeStream.Decrypt(c2n1); err == nil {
		t.Fatal("expected out-of-order frame to be rejected")
	}
	// Reflecting a c2n frame back to the client (wrong direction) must fail.
	if _, err := clientStream.Decrypt(c2n0); err == nil {
		t.Fatal("expected reflected frame to be rejected")
	}
	// Exact sequence 0 then 1 must succeed.
	plain0, err := nodeStream.Decrypt(c2n0)
	if err != nil || string(plain0) != "hello-node-0" {
		t.Fatalf("decrypt c2n0 failed: err=%v plain=%q", err, string(plain0))
	}
	// Replay of frame 0 must fail.
	if _, err := nodeStream.Decrypt(c2n0); err == nil {
		t.Fatal("expected replayed frame to be rejected")
	}
	// Tampering with ciphertext must fail.
	tampered := append([]byte(nil), c2n1...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := nodeStream.Decrypt(tampered); err == nil {
		t.Fatal("expected tampered frame to be rejected")
	}
	// Untampered frame 1 still succeeds.
	plain1, err := nodeStream.Decrypt(c2n1)
	if err != nil || string(plain1) != "hello-node-1" {
		t.Fatalf("decrypt c2n1 failed: err=%v plain=%q", err, string(plain1))
	}

	// Node -> client direction.
	n2c0, err := nodeStream.Encrypt([]byte("hello-client-0"))
	if err != nil {
		t.Fatal(err)
	}
	out0, err := clientStream.Decrypt(n2c0)
	if err != nil || string(out0) != "hello-client-0" {
		t.Fatalf("decrypt n2c0 failed: err=%v plain=%q", err, string(out0))
	}

	// Different stream ID cannot decrypt.
	otherNode, err := NewE2EStream(nodeKey.Bytes(), clientKey.PublicKey().Bytes(), salt, "ssh_test_other", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherNode.Decrypt(c2n0); err == nil {
		t.Fatal("expected mismatched streamID to be rejected")
	}
}
