package identity

import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcutil/bech32"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	fortAddressHRP       = "fort"
	fortAddrDomainSep    = "fort:addr:v1:"
	fortSigContext       = "fort:sig:v1"
	fortSpendPkDomainSep = "fort:spend-pk:v1:"
)

// FortitudeWalletSecret stores a Fortitude (FORT) post-quantum wallet inside Vault's
// client-encrypted identity record: ML-DSA-65 signing seed + optional ML-KEM-768 viewing
// seed and 32-byte shielded spend key.
type FortitudeWalletSecret struct {
	Alg         string `json:"alg"`
	Seed        string `json:"seed"`                  // 32-byte hex ML-DSA-65 seed
	ViewingSeed string `json:"viewingSeed,omitempty"` // 64-byte hex ML-KEM-768 seed
	SpendKey    string `json:"spendKey,omitempty"`    // 32-byte hex shielded spend key
}

// FortitudePublicIdentity exposes derived non-secret Fortitude identifiers.
type FortitudePublicIdentity struct {
	Address     string
	PublicKey   string
	ViewingEK   string
	SpendPK     string
	Canonical   []byte
}

// FortitudeAddress derives a canonical Bech32m `fort1...` address from a raw PQ public key
// using `Bech32m("fort", SHA3-256("fort:addr:v1:" || pubkey))` (bit-for-bit identical to fort-crypto).
func FortitudeAddress(pubkey []byte) (string, error) {
	if len(pubkey) == 0 {
		return "", errors.New("fortitude public key is empty")
	}
	h := sha3.New256()
	h.Write([]byte(fortAddrDomainSep))
	h.Write(pubkey)
	digest := h.Sum(nil)

	conv, err := bech32.ConvertBits(digest, 8, 5, true)
	if err != nil {
		return "", fmt.Errorf("fortitude bech32m bit conversion: %w", err)
	}
	return bech32.EncodeM(fortAddressHRP, conv)
}

// GenerateFortitudeSecret creates a fresh random Fortitude wallet (ML-DSA-65 + ML-KEM-768 + spend key).
func GenerateFortitudeSecret() ([]byte, error) {
	var sigSeed [32]byte
	var kemSeed [64]byte
	var spendKey [32]byte
	if _, err := rand.Read(sigSeed[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(kemSeed[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(spendKey[:]); err != nil {
		return nil, err
	}
	defer clear(sigSeed[:])
	defer clear(kemSeed[:])
	defer clear(spendKey[:])

	sec := FortitudeWalletSecret{
		Alg:         "ml-dsa-65",
		Seed:        hex.EncodeToString(sigSeed[:]),
		ViewingSeed: hex.EncodeToString(kemSeed[:]),
		SpendKey:    hex.EncodeToString(spendKey[:]),
	}
	return json.Marshal(sec)
}

// ParseFortitudeSecret accepts:
// 1. Vault's `FortitudeWalletSecret` JSON
// 2. Raw 32-byte hex ML-DSA-65 seed (64 hex chars, optional `0x` prefix)
// 3. `fort keygen` (`PqKeypair`) JSON (`{"alg":"MlDsa65","seed":[...]}`)
// 4. `fort wallet-init` (`ShieldedWallet`) JSON (`{"spend_key":[...],"viewing_key":{"seed":[...]},"identity_key":{"seed":[...]}}`)
func ParseFortitudeSecret(raw []byte) (FortitudePublicIdentity, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return FortitudePublicIdentity{}, errors.New("empty fortitude secret")
	}

	var sec FortitudeWalletSecret
	if strings.HasPrefix(trimmed, "{") {
		// Try Vault canonical JSON first
		if err := json.Unmarshal([]byte(trimmed), &sec); err != nil || sec.Seed == "" {
			// Try fort-cli `ShieldedWallet` or `PqKeypair` byte-array JSON formats
			var fortWallet struct {
				SpendKey    []byte `json:"spend_key"`
				ViewingKey  *struct {
					Seed []byte `json:"seed"`
				} `json:"viewing_key"`
				IdentityKey *struct {
					Seed []byte `json:"seed"`
				} `json:"identity_key"`
				Seed []byte `json:"seed"`
			}
			if err2 := json.Unmarshal([]byte(trimmed), &fortWallet); err2 != nil {
				return FortitudePublicIdentity{}, fmt.Errorf("invalid fortitude wallet JSON: %w", err2)
			}
			if fortWallet.IdentityKey != nil && len(fortWallet.IdentityKey.Seed) == 32 {
				sec.Alg = "ml-dsa-65"
				sec.Seed = hex.EncodeToString(fortWallet.IdentityKey.Seed)
				if fortWallet.ViewingKey != nil && len(fortWallet.ViewingKey.Seed) == 64 {
					sec.ViewingSeed = hex.EncodeToString(fortWallet.ViewingKey.Seed)
				}
				if len(fortWallet.SpendKey) == 32 {
					sec.SpendKey = hex.EncodeToString(fortWallet.SpendKey)
				}
			} else if len(fortWallet.Seed) == 32 {
				sec.Alg = "ml-dsa-65"
				sec.Seed = hex.EncodeToString(fortWallet.Seed)
			} else {
				return FortitudePublicIdentity{}, errors.New("fortitude wallet JSON missing 32-byte ML-DSA-65 seed")
			}
		}
	} else {
		hexSeed := strings.TrimPrefix(trimmed, "0x")
		b, err := hex.DecodeString(hexSeed)
		if err != nil || len(b) != 32 {
			return FortitudePublicIdentity{}, errors.New("fortitude raw seed must be 32-byte hex (64 chars)")
		}
		sec = FortitudeWalletSecret{
			Alg:  "ml-dsa-65",
			Seed: strings.ToLower(hexSeed),
		}
	}

	if sec.Alg == "" {
		sec.Alg = "ml-dsa-65"
	}
	if sec.Alg != "ml-dsa-65" {
		return FortitudePublicIdentity{}, fmt.Errorf("unsupported fortitude alg %q (expected ml-dsa-65)", sec.Alg)
	}

	seedBytes, err := hex.DecodeString(strings.TrimPrefix(sec.Seed, "0x"))
	if err != nil || len(seedBytes) != mldsa65.SeedSize {
		return FortitudePublicIdentity{}, errors.New("fortitude ML-DSA-65 seed must be exactly 32 bytes")
	}
	var seedArr [mldsa65.SeedSize]byte
	copy(seedArr[:], seedBytes)
	defer clear(seedArr[:])

	pk, _ := mldsa65.NewKeyFromSeed(&seedArr)
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		return FortitudePublicIdentity{}, err
	}
	addr, err := FortitudeAddress(pkBytes)
	if err != nil {
		return FortitudePublicIdentity{}, err
	}

	out := FortitudePublicIdentity{
		Address:   addr,
		PublicKey: hex.EncodeToString(pkBytes),
	}

	if sec.ViewingSeed != "" {
		vBytes, err := hex.DecodeString(strings.TrimPrefix(sec.ViewingSeed, "0x"))
		if err != nil || len(vBytes) != mlkem.SeedSize {
			return FortitudePublicIdentity{}, errors.New("fortitude ML-KEM-768 viewingSeed must be 64 bytes")
		}
		dk, err := mlkem.NewDecapsulationKey768(vBytes)
		if err != nil {
			return FortitudePublicIdentity{}, fmt.Errorf("invalid ML-KEM-768 seed: %w", err)
		}
		out.ViewingEK = hex.EncodeToString(dk.EncapsulationKey().Bytes())
	}

	if sec.SpendKey != "" {
		skBytes, err := hex.DecodeString(strings.TrimPrefix(sec.SpendKey, "0x"))
		if err != nil || len(skBytes) != 32 {
			return FortitudePublicIdentity{}, errors.New("fortitude spendKey must be 32 bytes")
		}
		h := sha3.New256()
		h.Write([]byte(fortSpendPkDomainSep))
		h.Write(skBytes)
		out.SpendPK = hex.EncodeToString(h.Sum(nil))
	}

	canonical, err := json.Marshal(sec)
	if err != nil {
		return FortitudePublicIdentity{}, err
	}
	out.Canonical = canonical
	return out, nil
}

// SignFortitudeMessage deterministically signs a Fortitude tx hash / message with ML-DSA-65
// under Fortitude's domain-separated context (`fort:sig:v1`).
func SignFortitudeMessage(secretRaw, msg []byte) ([]byte, error) {
	pub, err := ParseFortitudeSecret(secretRaw)
	if err != nil {
		return nil, err
	}
	var sec FortitudeWalletSecret
	if err := json.Unmarshal(pub.Canonical, &sec); err != nil {
		return nil, err
	}
	seedBytes, err := hex.DecodeString(sec.Seed)
	if err != nil || len(seedBytes) != mldsa65.SeedSize {
		return nil, errors.New("invalid ML-DSA-65 seed")
	}
	var seedArr [mldsa65.SeedSize]byte
	copy(seedArr[:], seedBytes)
	defer clear(seedArr[:])

	_, sk := mldsa65.NewKeyFromSeed(&seedArr)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, msg, []byte(fortSigContext), false, sig); err != nil {
		return nil, err
	}
	return sig, nil
}
