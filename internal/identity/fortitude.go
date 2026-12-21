package identity

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/btcsuite/btcd/btcutil/bech32"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	fortAddressHRP          = "fort"
	fortShieldedPrefix      = "forts1:"
	fortAddrDomainSep       = "fort:addr:v1:"
	fortSigContext          = "fort:sig:v1"
	fortCustodyVerifyDomain = "fort:vault:verify:v1:"
	fortCustodySignDomain   = "fort:vault:custody-check:v1:"
	fortSpendPKSize         = 32
	fortViewingEKSize       = 1184
	fortViewingCTSize       = 1088
	fortShieldedPayloadSize = fortSpendPKSize + fortViewingEKSize // 1216 bytes
	fortShieldedAddrLen     = 7 + 1622                            // "forts1:" + base64url_nopad(1216) = 1629 chars
	fortMaxImportBytes      = 65536
	fortWalletVersion       = 1
)

// FortitudeWalletSecret stores a Fortitude (FORT) post-quantum shielded wallet inside Vault's
// client-encrypted identity record: Rescue-Prime spendKey (32B), ML-KEM-768 viewingSeed (64B),
// and optional ML-DSA-65 identity seed (32B, always generated natively).
type FortitudeWalletSecret struct {
	Version     int    `json:"version,omitempty"`
	Alg         string `json:"alg"`
	SpendKey    string `json:"spendKey"`              // 32-byte hex shielded spend key
	ViewingSeed string `json:"viewingSeed"`           // 64-byte hex ML-KEM-768 seed (d || z)
	Seed        string `json:"seed,omitempty"`        // 32-byte hex ML-DSA-65 identity seed
}

// FortitudePublicIdentity exposes derived non-secret Fortitude shielded wallet identifiers.
type FortitudePublicIdentity struct {
	DisplayID         string // Canonical Bech32m fort1... over SHA3-256("fort:addr:v1:" || spend_pk || viewing_ek)
	ReceivingAddress  string // Canonical forts1:... (1,629 chars)
	AddressHash       string // hex(SHA3-256(ReceivingAddress UTF-8))
	SpendPK           string // 32-byte hex Rescue-Prime spend_pk
	ViewingEK         string // 1,184-byte hex ML-KEM-768 encapsulation key
	IdentityPublicKey string // optional ML-DSA-65 public key hex
	IdentityAddress   string // optional ML-DSA-65 fort1... address
	Canonical         []byte // canonical Vault JSON secret (for encrypted storage only)
}

// FortitudeParsedAddress holds a validated canonical forts1: receiving address and derived IDs.
type FortitudeParsedAddress struct {
	ReceivingAddress string
	DisplayID        string
	AddressHash      string
	SpendPK          [fortSpendPKSize]byte
	ViewingEK        []byte
}

// FortitudeCustodyChallenge is sent over an encrypted passkey-approved RPC to prove
// live custody & re-derivation of a stored Fortitude wallet without exporting any secret.
type FortitudeCustodyChallenge struct {
	ChallengeHex      string `json:"challengeHex"`      // 32-byte random hex challenge
	CiphertextB64     string `json:"ciphertextB64"`     // 1,088-byte ML-KEM-768 ciphertext (std base64)
	ExpectedAddress   string `json:"expectedAddress"`   // canonical forts1:...
	ExpectedDisplayID string `json:"expectedDisplayId"` // canonical fort1...
}

// FortitudeCustodyProof contains ONLY public verification output returned by the decrypting node.
type FortitudeCustodyProof struct {
	DisplayID         string `json:"displayId"`
	ReceivingAddress  string `json:"receivingAddress"`
	AddressHash       string `json:"addressHash"`
	SpendPK           string `json:"spendPk"`
	KemProof          string `json:"kemProof"`
	IdentityPublicKey string `json:"identityPublicKey,omitempty"`
	IdentitySignature string `json:"identitySignature,omitempty"`
}

func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// FortitudeAddressHash returns lowercase hex SHA3-256 of the UTF-8 forts1: receiving address.
func FortitudeAddressHash(receivingAddress string) string {
	sum := sha3.Sum256([]byte(receivingAddress))
	return hex.EncodeToString(sum[:])
}

// FortitudeAddress derives a canonical Bech32m `fort1...` identifier from raw bytes
// using `Bech32m("fort", SHA3-256("fort:addr:v1:" || payload))` (identical to fort-crypto).
// For shielded wallets, payload MUST be `spend_pk_32B || viewing_ek_1184B`.
func FortitudeAddress(payload []byte) (string, error) {
	if len(payload) == 0 {
		return "", errors.New("fortitude address payload is empty")
	}
	h := sha3.New256()
	h.Write([]byte(fortAddrDomainSep))
	h.Write(payload)
	digest := h.Sum(nil)

	conv, err := bech32.ConvertBits(digest, 8, 5, true)
	if err != nil {
		return "", errors.New("fortitude bech32m bit conversion failed")
	}
	addr, err := bech32.EncodeM(fortAddressHRP, conv)
	if err != nil {
		return "", errors.New("fortitude bech32m encoding failed")
	}
	return addr, nil
}

// ValidateFortitudeDisplayID enforces strict canonical lowercase Bech32m `fort1...` with 32-byte digest.
func ValidateFortitudeDisplayID(id string) error {
	if !strings.HasPrefix(id, fortAddressHRP+"1") {
		return errors.New("fortitude display ID must start with fort1")
	}
	hrp, data, err := bech32.DecodeNoLimit(id)
	if err != nil || hrp != fortAddressHRP {
		return errors.New("invalid fortitude Bech32m display ID")
	}
	raw, err := bech32.ConvertBits(data, 5, 8, false)
	if err != nil || len(raw) != 32 {
		return errors.New("fortitude display ID must encode a 32-byte digest")
	}
	reencoded, err := bech32.EncodeM(hrp, data)
	if err != nil || reencoded != id {
		return errors.New("fortitude display ID must be canonical lowercase Bech32m")
	}
	return nil
}

// ParseFortitudeReceivingAddress strictly validates a canonical 1,629-char `forts1:` receiving address.
func ParseFortitudeReceivingAddress(addr string) (FortitudeParsedAddress, error) {
	if !strings.HasPrefix(addr, fortShieldedPrefix) || len(addr) != fortShieldedAddrLen {
		return FortitudeParsedAddress{}, errors.New("fortitude receiving address must be canonical forts1: (1629 characters)")
	}
	encoded := strings.TrimPrefix(addr, fortShieldedPrefix)
	if strings.ContainsAny(encoded, "= \t\r\n") {
		return FortitudeParsedAddress{}, errors.New("fortitude receiving address contains invalid characters or padding")
	}
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(payload) != fortShieldedPayloadSize {
		return FortitudeParsedAddress{}, errors.New("invalid fortitude receiving address encoding")
	}
	if base64.RawURLEncoding.EncodeToString(payload) != encoded {
		return FortitudeParsedAddress{}, errors.New("fortitude receiving address is not canonical base64url")
	}
	if !fortIsCanonicalGoldilocksBytes32(payload[:fortSpendPKSize]) {
		return FortitudeParsedAddress{}, errors.New("fortitude spend_pk contains a non-canonical field element")
	}
	viewingEK := append([]byte(nil), payload[fortSpendPKSize:]...)
	if _, err := mlkem.NewEncapsulationKey768(viewingEK); err != nil {
		return FortitudeParsedAddress{}, errors.New("fortitude receiving address contains an invalid ML-KEM-768 encapsulation key")
	}
	displayID, err := FortitudeAddress(payload)
	if err != nil {
		return FortitudeParsedAddress{}, err
	}
	var spk [fortSpendPKSize]byte
	copy(spk[:], payload[:fortSpendPKSize])
	return FortitudeParsedAddress{
		ReceivingAddress: addr,
		DisplayID:        displayID,
		AddressHash:      FortitudeAddressHash(addr),
		SpendPK:          spk,
		ViewingEK:        viewingEK,
	}, nil
}

// ValidateFortitudeNetwork accepts empty, "mainnet", or "testnet".
func ValidateFortitudeNetwork(network string) error {
	switch network {
	case "", "mainnet", "testnet":
		return nil
	default:
		return errors.New("fortitude network must be mainnet or testnet")
	}
}

// GenerateFortitudeSecret creates a fresh random Fortitude shielded wallet using OS CSPRNG.
func GenerateFortitudeSecret() ([]byte, error) {
	var spendKey [32]byte
	var kemSeed [mlkem.SeedSize]byte
	var sigSeed [mldsa65.SeedSize]byte
	defer clear(spendKey[:])
	defer clear(kemSeed[:])
	defer clear(sigSeed[:])

	if _, err := rand.Read(spendKey[:]); err != nil {
		return nil, errors.New("failed to generate fortitude spend key")
	}
	if _, err := rand.Read(kemSeed[:]); err != nil {
		return nil, errors.New("failed to generate fortitude viewing key")
	}
	if _, err := rand.Read(sigSeed[:]); err != nil {
		return nil, errors.New("failed to generate fortitude identity key")
	}
	if isAllZero(spendKey[:]) || isAllZero(kemSeed[:]) || isAllZero(sigSeed[:]) {
		return nil, errors.New("generated fortitude key material was empty")
	}

	sec := FortitudeWalletSecret{
		Version:     fortWalletVersion,
		Alg:         "ml-dsa-65",
		SpendKey:    hex.EncodeToString(spendKey[:]),
		ViewingSeed: hex.EncodeToString(kemSeed[:]),
		Seed:        hex.EncodeToString(sigSeed[:]),
	}
	out, err := json.Marshal(sec)
	if err != nil {
		return nil, errors.New("failed to encode generated fortitude wallet")
	}
	return out, nil
}

func decodeExactHexRedacted(s string, want int, label string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	if len(s) != want*2 {
		return nil, fmt.Errorf("fortitude %s must be %d bytes (%d hex characters)", label, want, want*2)
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != want {
		return nil, fmt.Errorf("fortitude %s contains invalid hex", label)
	}
	return b, nil
}

// ParseFortitudeSecret validates and derives canonical public metadata from a Fortitude shielded wallet.
// Accepted formats:
// 1. Vault's canonical `FortitudeWalletSecret` JSON (`spendKey`, `viewingSeed`, optional `seed`)
// 2. Canonical Rust `fort-crypto` `ShieldedWallet` JSON (`spend_key`, `viewing_key.seed`, optional `identity_key`)
//
// All error messages are strictly redacted and never include secret input or parser fragments.
func ParseFortitudeSecret(raw []byte) (FortitudePublicIdentity, error) {
	if len(raw) > fortMaxImportBytes {
		return FortitudePublicIdentity{}, errors.New("fortitude wallet input exceeds maximum size")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return FortitudePublicIdentity{}, errors.New("empty fortitude secret")
	}
	if trimmed[0] != '{' {
		return FortitudePublicIdentity{}, errors.New("fortitude shielded wallet must be JSON containing spendKey and viewingSeed")
	}

	var sec FortitudeWalletSecret
	var expectedViewingEK []byte
	var expectedIdentityPK []byte
	var expectedDisplayID string
	var expectedReceivingAddr string

	// Inspect top-level keys to distinguish Vault JSON vs Rust ShieldedWallet JSON strictly.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil {
		return FortitudePublicIdentity{}, errors.New("invalid fortitude wallet JSON")
	}

	_, hasVaultSpend := top["spendKey"]
	_, hasVaultView := top["viewingSeed"]
	_, hasRustSpend := top["spend_key"]
	_, hasRustView := top["viewing_key"]

	switch {
	case hasVaultSpend || hasVaultView:
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&sec); err != nil {
			return FortitudePublicIdentity{}, errors.New("invalid fortitude Vault wallet JSON schema")
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return FortitudePublicIdentity{}, errors.New("invalid fortitude Vault wallet JSON schema")
		}
	case hasRustSpend || hasRustView:
		var rustWallet struct {
			SpendKey   []int `json:"spend_key"`
			ViewingKey *struct {
				Seed             []int `json:"seed"`
				EncapsulationKey []int `json:"encapsulation_key"`
			} `json:"viewing_key"`
			IdentityKey *struct {
				Alg       string `json:"alg"`
				Seed      []int  `json:"seed"`
				PublicKey []int  `json:"pubkey"`
			} `json:"identity_key"`
			DisplayID        string `json:"display_id"`
			ReceivingAddress string `json:"receiving_address"`
		}
		if err := json.Unmarshal(trimmed, &rustWallet); err != nil {
			return FortitudePublicIdentity{}, errors.New("invalid fortitude ShieldedWallet JSON schema")
		}
		spendBytes, err := intsToBytes(rustWallet.SpendKey, 32, "spend_key")
		if err != nil {
			return FortitudePublicIdentity{}, err
		}
		defer clear(spendBytes)
		if rustWallet.ViewingKey == nil {
			return FortitudePublicIdentity{}, errors.New("fortitude ShieldedWallet JSON missing viewing_key")
		}
		viewBytes, err := intsToBytes(rustWallet.ViewingKey.Seed, mlkem.SeedSize, "viewing_key.seed")
		if err != nil {
			return FortitudePublicIdentity{}, err
		}
		defer clear(viewBytes)
		if len(rustWallet.ViewingKey.EncapsulationKey) > 0 {
			expectedViewingEK, err = intsToBytes(rustWallet.ViewingKey.EncapsulationKey, fortViewingEKSize, "viewing_key.encapsulation_key")
			if err != nil {
				return FortitudePublicIdentity{}, err
			}
		}
		sec = FortitudeWalletSecret{
			Version:     fortWalletVersion,
			Alg:         "ml-dsa-65",
			SpendKey:    hex.EncodeToString(spendBytes),
			ViewingSeed: hex.EncodeToString(viewBytes),
		}
		if rustWallet.IdentityKey != nil && len(rustWallet.IdentityKey.Seed) > 0 {
			if rustWallet.IdentityKey.Alg != "" && rustWallet.IdentityKey.Alg != "MlDsa65" && rustWallet.IdentityKey.Alg != "ml-dsa-65" {
				return FortitudePublicIdentity{}, errors.New("unsupported fortitude identity_key algorithm (expected MlDsa65)")
			}
			idBytes, err := intsToBytes(rustWallet.IdentityKey.Seed, mldsa65.SeedSize, "identity_key.seed")
			if err != nil {
				return FortitudePublicIdentity{}, err
			}
			defer clear(idBytes)
			sec.Seed = hex.EncodeToString(idBytes)
			if len(rustWallet.IdentityKey.PublicKey) > 0 {
				expectedIdentityPK, err = intsToBytes(rustWallet.IdentityKey.PublicKey, mldsa65.PublicKeySize, "identity_key.public_key")
				if err != nil {
					return FortitudePublicIdentity{}, err
				}
			}
		}
		expectedDisplayID = strings.TrimSpace(rustWallet.DisplayID)
		expectedReceivingAddr = strings.TrimSpace(rustWallet.ReceivingAddress)
	default:
		return FortitudePublicIdentity{}, errors.New("fortitude wallet JSON missing spendKey and viewingSeed")
	}

	if sec.Version == 0 {
		sec.Version = fortWalletVersion
	}
	if sec.Version != fortWalletVersion {
		return FortitudePublicIdentity{}, errors.New("unsupported fortitude wallet version")
	}
	if sec.Alg == "" {
		sec.Alg = "ml-dsa-65"
	}
	if sec.Alg != "ml-dsa-65" {
		return FortitudePublicIdentity{}, errors.New("unsupported fortitude algorithm (expected ml-dsa-65)")
	}

	spendBytes, err := decodeExactHexRedacted(sec.SpendKey, 32, "spendKey")
	if err != nil {
		return FortitudePublicIdentity{}, err
	}
	defer clear(spendBytes)
	if isAllZero(spendBytes) {
		return FortitudePublicIdentity{}, errors.New("fortitude spendKey must not be all zeros")
	}
	var spendArr [32]byte
	copy(spendArr[:], spendBytes)
	defer clear(spendArr[:])

	viewBytes, err := decodeExactHexRedacted(sec.ViewingSeed, mlkem.SeedSize, "viewingSeed")
	if err != nil {
		return FortitudePublicIdentity{}, err
	}
	defer clear(viewBytes)
	if isAllZero(viewBytes) {
		return FortitudePublicIdentity{}, errors.New("fortitude viewingSeed must not be all zeros")
	}
	dk, err := mlkem.NewDecapsulationKey768(viewBytes)
	if err != nil {
		return FortitudePublicIdentity{}, errors.New("invalid fortitude ML-KEM-768 viewingSeed")
	}
	viewingEK := dk.EncapsulationKey().Bytes()
	if len(viewingEK) != fortViewingEKSize {
		return FortitudePublicIdentity{}, errors.New("unexpected ML-KEM-768 encapsulation key length")
	}
	if len(expectedViewingEK) > 0 && subtle.ConstantTimeCompare(viewingEK, expectedViewingEK) != 1 {
		return FortitudePublicIdentity{}, errors.New("fortitude viewing_key encapsulation_key does not match viewingSeed")
	}

	spendPK := fortDeriveSpendPK(spendArr)
	payload := make([]byte, fortShieldedPayloadSize)
	copy(payload[:fortSpendPKSize], spendPK[:])
	copy(payload[fortSpendPKSize:], viewingEK)

	receivingAddr := fortShieldedPrefix + base64.RawURLEncoding.EncodeToString(payload)
	if len(receivingAddr) != fortShieldedAddrLen {
		return FortitudePublicIdentity{}, errors.New("unexpected fortitude receiving address length")
	}
	displayID, err := FortitudeAddress(payload)
	if err != nil {
		return FortitudePublicIdentity{}, err
	}
	addrHash := FortitudeAddressHash(receivingAddr)

	if expectedReceivingAddr != "" && expectedReceivingAddr != receivingAddr {
		return FortitudePublicIdentity{}, errors.New("fortitude receiving_address does not match derived keys")
	}
	if expectedDisplayID != "" && expectedDisplayID != displayID {
		return FortitudePublicIdentity{}, errors.New("fortitude display_id does not match derived keys")
	}

	sec.SpendKey = hex.EncodeToString(spendArr[:])
	sec.ViewingSeed = hex.EncodeToString(viewBytes)

	out := FortitudePublicIdentity{
		DisplayID:        displayID,
		ReceivingAddress: receivingAddr,
		AddressHash:      addrHash,
		SpendPK:          hex.EncodeToString(spendPK[:]),
		ViewingEK:        hex.EncodeToString(viewingEK),
	}

	if strings.TrimSpace(sec.Seed) != "" {
		seedBytes, err := decodeExactHexRedacted(sec.Seed, mldsa65.SeedSize, "seed")
		if err != nil {
			return FortitudePublicIdentity{}, err
		}
		defer clear(seedBytes)
		if isAllZero(seedBytes) {
			return FortitudePublicIdentity{}, errors.New("fortitude identity seed must not be all zeros")
		}
		var seedArr [mldsa65.SeedSize]byte
		copy(seedArr[:], seedBytes)
		defer clear(seedArr[:])
		pk, _ := mldsa65.NewKeyFromSeed(&seedArr)
		pkBytes, err := pk.MarshalBinary()
		if err != nil {
			return FortitudePublicIdentity{}, errors.New("failed to derive fortitude identity public key")
		}
		if len(expectedIdentityPK) > 0 && subtle.ConstantTimeCompare(pkBytes, expectedIdentityPK) != 1 {
			return FortitudePublicIdentity{}, errors.New("fortitude identity_key public_key does not match seed")
		}
		idAddr, err := FortitudeAddress(pkBytes)
		if err != nil {
			return FortitudePublicIdentity{}, err
		}
		sec.Seed = hex.EncodeToString(seedArr[:])
		out.IdentityPublicKey = hex.EncodeToString(pkBytes)
		out.IdentityAddress = idAddr
	} else {
		sec.Seed = ""
	}

	canonical, err := json.Marshal(sec)
	if err != nil {
		return FortitudePublicIdentity{}, errors.New("failed to encode canonical fortitude wallet")
	}
	out.Canonical = canonical
	return out, nil
}

func intsToBytes(vals []int, want int, label string) ([]byte, error) {
	if len(vals) != want {
		return nil, fmt.Errorf("fortitude %s must have exactly %d bytes", label, want)
	}
	out := make([]byte, want)
	for i, v := range vals {
		if v < 0 || v > 255 {
			clear(out)
			return nil, fmt.Errorf("fortitude %s contains out-of-range byte value", label)
		}
		out[i] = byte(v)
	}
	return out, nil
}

// ValidateFortitudeCustodyChallenge verifies the wire structure of a custody challenge
// against a known canonical forts1: receiving address and fort1... display ID.
func ValidateFortitudeCustodyChallenge(ch FortitudeCustodyChallenge) (FortitudeParsedAddress, []byte, []byte, error) {
	parsed, err := ParseFortitudeReceivingAddress(ch.ExpectedAddress)
	if err != nil {
		return FortitudeParsedAddress{}, nil, nil, err
	}
	if ch.ExpectedDisplayID != parsed.DisplayID {
		return FortitudeParsedAddress{}, nil, nil, errors.New("fortitude custody challenge display ID does not match receiving address")
	}
	chalBytes, err := decodeExactHexRedacted(ch.ChallengeHex, 32, "challengeHex")
	if err != nil {
		return FortitudeParsedAddress{}, nil, nil, err
	}
	ctBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ch.CiphertextB64))
	if err != nil || len(ctBytes) != fortViewingCTSize {
		return FortitudeParsedAddress{}, nil, nil, errors.New("fortitude custody challenge ciphertext must be 1088-byte base64")
	}
	return parsed, chalBytes, ctBytes, nil
}

// ComputeFortitudeKemProof computes SHA3-256("fort:vault:verify:v1:" || sharedSecret || challenge || receivingAddressUTF8).
func ComputeFortitudeKemProof(sharedSecret, challenge []byte, receivingAddress string) string {
	h := sha3.New256()
	h.Write([]byte(fortCustodyVerifyDomain))
	h.Write(sharedSecret)
	h.Write(challenge)
	h.Write([]byte(receivingAddress))
	return hex.EncodeToString(h.Sum(nil))
}

func fortitudeCustodySignMessage(challenge []byte, receivingAddress string) []byte {
	addrSum := sha3.Sum256([]byte(receivingAddress))
	msg := make([]byte, 0, len(fortCustodySignDomain)+len(challenge)+len(addrSum))
	msg = append(msg, fortCustodySignDomain...)
	msg = append(msg, challenge...)
	msg = append(msg, addrSum[:]...)
	return msg
}

// VerifyFortitudeCustody runs inside the decrypting node to prove live private-key custody
// and key-address consistency without returning any secret bytes.
func VerifyFortitudeCustody(secretRaw []byte, ch FortitudeCustodyChallenge) (FortitudeCustodyProof, error) {
	parsed, chalBytes, ctBytes, err := ValidateFortitudeCustodyChallenge(ch)
	if err != nil {
		return FortitudeCustodyProof{}, err
	}
	pub, err := ParseFortitudeSecret(secretRaw)
	if err != nil {
		return FortitudeCustodyProof{}, err
	}
	defer clear(pub.Canonical)
	if pub.ReceivingAddress != parsed.ReceivingAddress || pub.DisplayID != parsed.DisplayID {
		return FortitudeCustodyProof{}, errors.New("stored fortitude wallet does not match expected address")
	}

	var sec FortitudeWalletSecret
	if err := json.Unmarshal(pub.Canonical, &sec); err != nil {
		return FortitudeCustodyProof{}, errors.New("failed to decode canonical fortitude wallet")
	}
	viewBytes, err := decodeExactHexRedacted(sec.ViewingSeed, mlkem.SeedSize, "viewingSeed")
	if err != nil {
		return FortitudeCustodyProof{}, err
	}
	defer clear(viewBytes)
	dk, err := mlkem.NewDecapsulationKey768(viewBytes)
	if err != nil {
		return FortitudeCustodyProof{}, errors.New("failed to expand fortitude viewing key")
	}
	ss, err := dk.Decapsulate(ctBytes)
	if err != nil {
		return FortitudeCustodyProof{}, errors.New("fortitude ML-KEM-768 decapsulation failed")
	}
	defer clear(ss)

	proof := FortitudeCustodyProof{
		DisplayID:         pub.DisplayID,
		ReceivingAddress:  pub.ReceivingAddress,
		AddressHash:       pub.AddressHash,
		SpendPK:           pub.SpendPK,
		KemProof:          ComputeFortitudeKemProof(ss, chalBytes, pub.ReceivingAddress),
		IdentityPublicKey: pub.IdentityPublicKey,
	}
	if sec.Seed != "" {
		msg := fortitudeCustodySignMessage(chalBytes, pub.ReceivingAddress)
		sig, err := SignFortitudeMessage(pub.Canonical, msg)
		if err != nil {
			return FortitudeCustodyProof{}, err
		}
		proof.IdentitySignature = hex.EncodeToString(sig)
	}
	return proof, nil
}

// VerifyFortitudeCustodyResponse checks a custody proof returned by the decrypting node.
func VerifyFortitudeCustodyResponse(proof FortitudeCustodyProof, expected FortitudeParsedAddress, challenge, sharedSecret []byte) error {
	if proof.DisplayID != expected.DisplayID || proof.ReceivingAddress != expected.ReceivingAddress || proof.AddressHash != expected.AddressHash {
		return errors.New("fortitude custody proof address mismatch")
	}
	if proof.SpendPK != hex.EncodeToString(expected.SpendPK[:]) {
		return errors.New("fortitude custody proof spend_pk mismatch")
	}
	wantKem := ComputeFortitudeKemProof(sharedSecret, challenge, expected.ReceivingAddress)
	if subtle.ConstantTimeCompare([]byte(proof.KemProof), []byte(wantKem)) != 1 {
		return errors.New("fortitude ML-KEM-768 custody proof failed")
	}
	if proof.IdentityPublicKey != "" || proof.IdentitySignature != "" {
		pkBytes, err := decodeExactHexRedacted(proof.IdentityPublicKey, mldsa65.PublicKeySize, "identityPublicKey")
		if err != nil {
			return err
		}
		sigBytes, err := decodeExactHexRedacted(proof.IdentitySignature, mldsa65.SignatureSize, "identitySignature")
		if err != nil {
			return err
		}
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(pkBytes); err != nil {
			return errors.New("invalid fortitude ML-DSA-65 identity public key")
		}
		msg := fortitudeCustodySignMessage(challenge, expected.ReceivingAddress)
		if !mldsa65.Verify(&pk, msg, []byte(fortSigContext), sigBytes) {
			return errors.New("fortitude ML-DSA-65 custody signature failed")
		}
	}
	return nil
}

// SignFortitudeMessage deterministically signs a message with ML-DSA-65
// under Fortitude's domain-separated context (`fort:sig:v1`).
func SignFortitudeMessage(secretRaw, msg []byte) ([]byte, error) {
	pub, err := ParseFortitudeSecret(secretRaw)
	if err != nil {
		return nil, err
	}
	defer clear(pub.Canonical)
	var sec FortitudeWalletSecret
	if err := json.Unmarshal(pub.Canonical, &sec); err != nil {
		return nil, errors.New("invalid canonical fortitude wallet")
	}
	if sec.Seed == "" {
		return nil, errors.New("fortitude wallet does not include an ML-DSA-65 identity seed")
	}
	seedBytes, err := decodeExactHexRedacted(sec.Seed, mldsa65.SeedSize, "seed")
	if err != nil {
		return nil, err
	}
	defer clear(seedBytes)
	var seedArr [mldsa65.SeedSize]byte
	copy(seedArr[:], seedBytes)
	defer clear(seedArr[:])

	_, sk := mldsa65.NewKeyFromSeed(&seedArr)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, msg, []byte(fortSigContext), false, sig); err != nil {
		return nil, errors.New("fortitude ML-DSA-65 signing failed")
	}
	return sig, nil
}
