//go:build unix

package command

import (
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	"github.com/grexie/vault/internal/identity"
)

func fortitudeVault(ctx context.Context, o vaultOptions, args []string) error {
	if len(args) == 0 || args[0] != "verify" {
		return errors.New("usage: vault --identity NAME --reason TEXT fortitude verify")
	}
	f := flags("fortitude verify")
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return errors.New("unexpected arguments for fortitude verify")
	}
	if o.Identity == "" {
		return errors.New("--identity is required for fortitude verify")
	}
	c, e := loadVault(o)
	if e != nil {
		return e
	}
	managedSettings(&o, c)
	records, e := c.Catalog(ctx)
	if e != nil {
		return e
	}
	var matches []identity.Record
	for _, r := range records {
		if r.Type == "fortitude" && r.Name == o.Identity {
			matches = append(matches, r)
		}
	}
	if len(matches) != 1 {
		return errors.New("expected exactly one fortitude identity matching --identity")
	}
	rec := matches[0]
	parsed, e := identity.ParseFortitudeReceivingAddress(rec.PublicKey)
	if e != nil {
		return e
	}
	if rec.Address != parsed.DisplayID {
		return errors.New("catalog fort1 display ID does not match forts1: receiving address")
	}
	if rec.AddressHash != "" && rec.AddressHash != parsed.AddressHash {
		return errors.New("catalog address hash does not match forts1: receiving address")
	}

	ek, e := mlkem.NewEncapsulationKey768(parsed.ViewingEK)
	if e != nil {
		return errors.New("invalid ML-KEM-768 encapsulation key in catalog")
	}
	sharedSecret, ct := ek.Encapsulate()
	defer clear(sharedSecret)

	var challenge [32]byte
	if _, e := rand.Read(challenge[:]); e != nil {
		return errors.New("failed to generate custody challenge")
	}
	ch := identity.FortitudeCustodyChallenge{
		ChallengeHex:      hex.EncodeToString(challenge[:]),
		CiphertextB64:     base64.StdEncoding.EncodeToString(ct),
		ExpectedAddress:   parsed.ReceivingAddress,
		ExpectedDisplayID: parsed.DisplayID,
	}
	payload, e := json.Marshal(ch)
	if e != nil {
		return errors.New("failed to encode custody challenge")
	}

	if o.Reason == "" {
		o.Reason = "Verify Fortitude wallet custody for " + o.Identity + " (no secret leaves Vault)"
	}
	q := requestSpec(o, "fortitude-verify", o.Identity, "fortitude", payload)
	q.Network = rec.Network
	q.Duration = 60
	q.AgentID = o.Agent
	q.Managed = true
	p, state, e := waitVault(ctx, c, o, q)
	if e != nil {
		return e
	}
	defer c.CloseRequest(p.Request.ID)
	rawProof, e := managedRPC(ctx, c, o.AgentURL, p, state, "fortitude-verify", payload)
	if e != nil {
		return e
	}
	var proof identity.FortitudeCustodyProof
	if json.Unmarshal(rawProof, &proof) != nil {
		return errors.New("invalid fortitude custody proof response")
	}
	if e := identity.VerifyFortitudeCustodyResponse(proof, parsed, challenge[:], sharedSecret); e != nil {
		return e
	}

	summary := struct {
		Verified          bool   `json:"verified"`
		Identity          string `json:"identity"`
		Network           string `json:"network,omitempty"`
		DisplayID         string `json:"displayId"`
		ReceivingAddress  string `json:"receivingAddress"`
		AddressHash       string `json:"addressHash"`
		SpendPK           string `json:"spendPk"`
		KemProof          string `json:"kemProof"`
		IdentityVerified  bool   `json:"identitySignatureVerified"`
		IdentityPublicKey string `json:"identityPublicKey,omitempty"`
	}{
		Verified:          true,
		Identity:          rec.Name,
		Network:           rec.Network,
		DisplayID:         proof.DisplayID,
		ReceivingAddress:  proof.ReceivingAddress,
		AddressHash:       proof.AddressHash,
		SpendPK:           proof.SpendPK,
		KemProof:          proof.KemProof,
		IdentityVerified:  proof.IdentitySignature != "",
		IdentityPublicKey: proof.IdentityPublicKey,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(summary)
}
