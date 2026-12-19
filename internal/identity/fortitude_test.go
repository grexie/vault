package identity

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestFortitudeGenerateImportValidateAndSign(t *testing.T) {
	rec, err := Generate("fortitude-genesis", "fortitude", "testnet-v0.1.2")
	if err != nil {
		t.Fatalf("Generate fortitude failed: %v", err)
	}
	if rec.Type != "fortitude" {
		t.Fatalf("expected type fortitude, got %q", rec.Type)
	}
	if !strings.HasPrefix(rec.Address, "fort1") {
		t.Fatalf("expected fort1... Bech32m address, got %q", rec.Address)
	}
	if err := Validate(rec); err != nil {
		t.Fatalf("Validate fortitude record failed: %v", err)
	}

	msg := []byte("fortitude-v0.1.2-testnet-tx-hash")
	sig, err := SignFortitudeMessage(rec.Secret, msg)
	if err != nil {
		t.Fatalf("SignFortitudeMessage failed: %v", err)
	}
	pkBytes, err := hex.DecodeString(rec.PublicKey)
	if err != nil {
		t.Fatalf("decode pubkey: %v", err)
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pkBytes); err != nil {
		t.Fatalf("unmarshal ML-DSA-65 pubkey: %v", err)
	}
	if !mldsa65.Verify(&pk, msg, []byte(fortSigContext), sig) {
		t.Fatalf("ML-DSA-65 signature verification failed")
	}

	// Verify raw 32-byte hex seed import also works cleanly
	rawSeed := strings.Repeat("42", 32)
	rec2, err := Import("fort-seed", "fortitude", "testnet-v0.1.2", []byte(rawSeed), nil)
	if err != nil {
		t.Fatalf("Import raw seed failed: %v", err)
	}
	if !strings.HasPrefix(rec2.Address, "fort1") {
		t.Fatalf("expected fort1... address, got %q", rec2.Address)
	}
}
