package deviceagent

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/identity"
	"github.com/grexie/vault/internal/vaultwire"
)

func TestFortitudeVerifyOneShotCustodyAndRedaction(t *testing.T) {
	rec, err := identity.Generate("fort-custody-test", "fortitude", "mainnet")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := identity.ParseFortitudeReceivingAddress(rec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := mlkem.NewEncapsulationKey768(parsed.ViewingEK)
	if err != nil {
		t.Fatal(err)
	}
	ss, ct := ek.Encapsulate()
	defer clear(ss)
	var chal [32]byte
	rand.Read(chal[:])

	payload, _ := json.Marshal(identity.FortitudeCustodyChallenge{
		ChallengeHex:      hex.EncodeToString(chal[:]),
		CiphertextB64:     base64.StdEncoding.EncodeToString(ct),
		ExpectedAddress:   parsed.ReceivingAddress,
		ExpectedDisplayID: parsed.DisplayID,
	})
	var sec identity.FortitudeWalletSecret
	_ = json.Unmarshal(rec.Secret, &sec)

	secretCopy := append([]byte(nil), rec.Secret...)
	l := &lease{
		pending: device.Pending{
			Request: vaultwire.Request{
				Kind:         "fortitude-verify",
				Identity:     rec.Name,
				IdentityType: "fortitude",
				Network:      "mainnet",
				Payload:      append([]byte(nil), payload...),
				Managed:      true,
				Duration:     60,
			},
		},
		approval: &vaultwire.Approval{
			IdentityID:   rec.ID,
			IdentityType: "fortitude",
			PublicKey:    rec.PublicKey,
			Secret:       secretCopy,
		},
	}

	// Wire validation must accept valid request and reject non-managed or wrong duration.
	if err := vaultwire.ValidateRequest(l.pending.Request); err != nil {
		t.Fatalf("ValidateRequest failed: %v", err)
	}
	badReq := l.pending.Request
	badReq.Duration = 120
	if err := vaultwire.ValidateRequest(badReq); err == nil {
		t.Fatalf("expected error for non-60s fortitude-verify")
	}
	badReq = l.pending.Request
	badReq.Managed = false
	if err := vaultwire.ValidateRequest(badReq); err == nil {
		t.Fatalf("expected error for unmanaged fortitude-verify")
	}

	// Mismatched payload must be rejected without consuming lease.
	if _, err := l.execute(vaultwire.RPC{Method: "fortitude-verify", Data: []byte("{}")}); err == nil {
		t.Fatalf("expected error for substituted payload")
	}

	// Valid execution returns ONLY public proof and zeroizes approval.Secret.
	out, err := l.execute(vaultwire.RPC{Method: "fortitude-verify", Data: payload})
	if err != nil {
		t.Fatalf("fortitude-verify failed: %v", err)
	}
	for _, s := range []string{sec.SpendKey, sec.ViewingSeed, sec.Seed} {
		if s != "" && strings.Contains(string(out), s) {
			t.Fatalf("secret leaked in fortitude-verify output!")
		}
	}
	if !bytes.Equal(l.approval.Secret, make([]byte, len(l.approval.Secret))) {
		t.Fatalf("approval.Secret was not zeroized after fortitude-verify")
	}

	var proof identity.FortitudeCustodyProof
	if err := json.Unmarshal(out, &proof); err != nil {
		t.Fatalf("unmarshal proof: %v", err)
	}
	if err := identity.VerifyFortitudeCustodyResponse(proof, parsed, chal[:], ss); err != nil {
		t.Fatalf("VerifyFortitudeCustodyResponse failed: %v", err)
	}

	// Replay must fail (one-shot).
	if _, err := l.execute(vaultwire.RPC{Method: "fortitude-verify", Data: payload}); err == nil {
		t.Fatalf("expected replay rejection on second fortitude-verify")
	}
}
