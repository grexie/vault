package identity

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/grexie/vault/internal/backup"
)

// FIP-101 pinned Grexie public receiving address (public test vector only, zero secrets).
const fip101GrexieReceivingAddress = "forts1:VTJfjustLlL3bXSt4xspo3GUqYyR8e5M-pRNHt-BK_tqq3y-HMs2SmmMAAa_F4AOK6Md4ndj1bajhUPlKzl4UBbP1i3oIV2ezBuqUn6Lq36jO2TOSx8ANAX0A4imlGbY214h646VxxOmU0ixfMhooC0wqH9LQqmQ1TIoeGnB-z0AGYdEKqBZQ4wOnDJ6YkhvlGRuGSP8RoTRoJKoEpvLqSKQeoHe2a9Bi0jWzDgFXFgL0gpfpQ8KymmvM6pCbFLcjGFPRGOk7COP5cr2EFI8q01RBcWZwyEr4ravqoLvILUfMDMkEWjyGQ-V6pLqiBTIImcAsFRts8bfcQszYY9MYlYgwMWXGV7X0rIRSclvFs7Kax3GZgh3R34rmEG2yylH_CJ36Me6LDTGKLid6B__CJid2jt4FqgymYfk4IzpdVS8aFLoU4kfiU9o_LQj4TAlAY8C7KLHQpJ4xpWx3BtRrHcYizD3e07sCFqg9mTyKXDzFhs_GBP-Gq56lsBTk0VRaGEhyY49XBHHEpvXDMriyWMMVRRHu49VhGY20hqsIsk00QvcIFwOOnwXfLJnZ2GGCWh4xx2CZgTnN3lIq0MbEMaUS32ew2nThqoxtZvcyleZC2hY1FcJqgBOlw6rZqF3C7XcdMUrLDXmKb3rYcajiiAbVrL-0Y3zCH8sjCZLeVDutwDMQG3VvHULsG72KT3_TFdU2CstpY2OCaQifLUWaoQuWDQ57BLJ1UYvWYE-u8knkK6Sk7Z3Bccyt8MTm3WhAUFlNGiGdZIE5KDsGGOCt5ubR2vg6Zuc8yBy5c9S9mSScT5Go8BFhFwje1fU0DMgWlf61hrVI4RmuaV5CDU0RF8XWpA7uC_RSnUN80fCtaqw_B-7NTTwJwN63LgE5kTlc7ib1oGRNk4hwiyBESYtZYJNMIDgZc8J-0LpMjMVFajGJGx_e2f9ViGOZcLYozlHqq3PtXX4yWWskE2atoATplAu07fgZzdHuIYdV6ABe5qIw29coIaqBU9eJkdvS8nbkqgWizowWyeW8jnoV4StdwUA5cHnE5FES55WNjlcokbFcUwZRX81Q6BCImQ-I5NPklFpnJ4n3BLP1Bf9KzBe8MgjS4ZtGFFdPJhGZR0odRm1SmBhBJYcWL-wpGKLZhFWm7TbRswzGc64TI30ezf_YxylY8_LF7jBtqOVt1N2CmZcE7T4HGEZ6jhDdan54ERB9KmUAc3HNzvjhUB7AGoOKrNEtjIBGiKKJyFxbM39sLAR-a0ZASp_Cjv23L2LcRrW6kVDkCidIUg5NyvqphQsOirNKR7zVm7H3EL0AnfLO0fjQhdoGD0asbMyLBzKiRlBYX69qz30PFD2i22LognuNLVpRq8Oowb7ipvqZDBvUAk6klkFpS5Bw3gIm0UF0Qt1uQHPFkcSgAuMW8_6Zxn6qXp3HLwVIsj4I48ctc6ZeqCUt3ZSBpz68xcbJnpTIacpwpkaMgpoIgaduy3IzHZ8ZkpCgAb0GkZcJY6_SITnJBBVzHI0940fARdGGC5me8hj48rHyovo6mGekhQBQXQxah8oWbma170rTD8HDDrM-yIP4X1w2HppC_cllcX7_hNzT0HFrDGwUi76pisGOJOs-w"

func TestGoldilocksArithmeticAndInvSbox(t *testing.T) {
	p := new(big.Int).SetUint64(goldilocksP)
	edgeCases := []uint64{
		0, 1, 2, 7, 0xffffffff, 0x100000000,
		goldilocksP - 2, goldilocksP - 1,
		0xdeadbeefcafebabe, 0x123456789abcdef0,
	}
	for _, a := range edgeCases {
		for _, b := range edgeCases {
			got := gfMul(a, b)
			want := new(big.Int).Mul(new(big.Int).SetUint64(a), new(big.Int).SetUint64(b))
			want.Mod(want, p)
			if got != want.Uint64() {
				t.Fatalf("gfMul(%#x, %#x) = %#x, want %#x", a, b, got, want.Uint64())
			}
			gotAdd := gfAdd(a, b)
			wantAdd := new(big.Int).Add(new(big.Int).SetUint64(a), new(big.Int).SetUint64(b))
			wantAdd.Mod(wantAdd, p)
			if gotAdd != wantAdd.Uint64() {
				t.Fatalf("gfAdd(%#x, %#x) = %#x, want %#x", a, b, gotAdd, wantAdd.Uint64())
			}
			gotSub := gfSub(a, b)
			wantSub := new(big.Int).Sub(new(big.Int).SetUint64(a), new(big.Int).SetUint64(b))
			wantSub.Mod(wantSub, p)
			if gotSub != wantSub.Uint64() {
				t.Fatalf("gfSub(%#x, %#x) = %#x, want %#x", a, b, gotSub, wantSub.Uint64())
			}
		}
		if rt := gfInvSbox(gfExp7(a)); rt != a {
			t.Fatalf("inv_sbox(sbox(%#x)) = %#x", a, rt)
		}
	}
}

func TestFortitudeFIP101PinnedPublicVector(t *testing.T) {
	parsed, err := ParseFortitudeReceivingAddress(fip101GrexieReceivingAddress)
	if err != nil {
		t.Fatalf("ParseFortitudeReceivingAddress failed: %v", err)
	}
	const wantDisplay = "fort1tp35kst9k8qc8qd3hguqyjxzgxlcccrrl2aa8n9dngg4src66aksvdph3m"
	const wantSpendPK = "55325f8eeb2d2e52f76d74ade31b29a37194a98c91f1ee4cfa944d1edf812bfb"
	const wantAddrHash = "92d01c65111c007950c55ae1293039730b051a2ad8f909cddae6db4ab46d9e4a"
	if parsed.DisplayID != wantDisplay {
		t.Fatalf("display ID = %q, want %q", parsed.DisplayID, wantDisplay)
	}
	if got := hex.EncodeToString(parsed.SpendPK[:]); got != wantSpendPK {
		t.Fatalf("spend_pk = %q, want %q", got, wantSpendPK)
	}
	if parsed.AddressHash != wantAddrHash {
		t.Fatalf("address_hash = %q, want %q", parsed.AddressHash, wantAddrHash)
	}
	if len(parsed.ViewingEK) != fortViewingEKSize {
		t.Fatalf("viewing_ek len = %d, want %d", len(parsed.ViewingEK), fortViewingEKSize)
	}
}

func TestFortitudeRustCrossVectorParity(t *testing.T) {
	raw, err := os.ReadFile("testdata/fortitude_vectors.json")
	if err != nil {
		t.Fatalf("read cross-vectors: %v", err)
	}
	var vecs []struct {
		Name             string `json:"name"`
		SpendKeyHex      string `json:"spend_key_hex"`
		ViewingSeedHex   string `json:"viewing_seed_hex"`
		IdentitySeedHex  string `json:"identity_seed_hex"`
		IdentityPKHex    string `json:"identity_pk_hex"`
		IdentityAddr     string `json:"identity_addr"`
		SpendPKHex       string `json:"spend_pk_hex"`
		ViewingEKHex     string `json:"viewing_ek_hex"`
		ReceivingAddress string `json:"receiving_address"`
		DisplayID        string `json:"display_id"`
		AddressHash      string `json:"address_hash"`
		KemCTB64         string `json:"kem_ct_b64"`
		KemSSHex         string `json:"kem_ss_hex"`
		SigMsg           string `json:"sig_msg"`
		SigHex           string `json:"sig_hex"`
		RustWalletJSON   string `json:"rust_wallet_json"`
	}
	if err := json.Unmarshal(raw, &vecs); err != nil {
		t.Fatalf("unmarshal cross-vectors: %v", err)
	}
	if len(vecs) < 2 {
		t.Fatalf("expected at least 2 cross-vectors, got %d", len(vecs))
	}

	for _, v := range vecs {
		t.Run(v.Name, func(t *testing.T) {
			// 1. Import canonical Rust ShieldedWallet JSON
			recRust, err := Import(v.Name, "fortitude", "mainnet", []byte(v.RustWalletJSON), nil)
			if err != nil {
				t.Fatalf("Import Rust ShieldedWallet JSON failed: %v", err)
			}
			if recRust.PublicKey != v.ReceivingAddress {
				t.Fatalf("receiving_address mismatch:\n got=%q\nwant=%q", recRust.PublicKey, v.ReceivingAddress)
			}
			if recRust.Address != v.DisplayID {
				t.Fatalf("display_id = %q, want %q", recRust.Address, v.DisplayID)
			}
			if recRust.AddressHash != v.AddressHash {
				t.Fatalf("address_hash = %q, want %q", recRust.AddressHash, v.AddressHash)
			}
			if err := Validate(recRust); err != nil {
				t.Fatalf("Validate(recRust) failed: %v", err)
			}

			// 2. Import Vault canonical JSON built from same seeds and assert identical output
			vaultJSON, _ := json.Marshal(FortitudeWalletSecret{
				Version:     1,
				Alg:         "ml-dsa-65",
				SpendKey:    v.SpendKeyHex,
				ViewingSeed: v.ViewingSeedHex,
				Seed:        v.IdentitySeedHex,
			})
			pub, err := ParseFortitudeSecret(vaultJSON)
			if err != nil {
				t.Fatalf("ParseFortitudeSecret(vaultJSON) failed: %v", err)
			}
			if pub.SpendPK != v.SpendPKHex {
				t.Fatalf("spend_pk = %q, want %q", pub.SpendPK, v.SpendPKHex)
			}
			if pub.ViewingEK != v.ViewingEKHex {
				t.Fatalf("viewing_ek mismatch")
			}
			if pub.IdentityPublicKey != v.IdentityPKHex || pub.IdentityAddress != v.IdentityAddr {
				t.Fatalf("ML-DSA-65 identity mismatch")
			}

			// 3. Decapsulate Rust-generated ML-KEM-768 ciphertext via VerifyFortitudeCustody
			chal := bytes.Repeat([]byte{0x5A}, 32)
			wantSS, _ := hex.DecodeString(v.KemSSHex)
			ch := FortitudeCustodyChallenge{
				ChallengeHex:      hex.EncodeToString(chal),
				CiphertextB64:     v.KemCTB64,
				ExpectedAddress:   v.ReceivingAddress,
				ExpectedDisplayID: v.DisplayID,
			}
			proof, err := VerifyFortitudeCustody(recRust.Secret, ch)
			if err != nil {
				t.Fatalf("VerifyFortitudeCustody failed: %v", err)
			}
			parsed, _ := ParseFortitudeReceivingAddress(v.ReceivingAddress)
			if err := VerifyFortitudeCustodyResponse(proof, parsed, chal, wantSS); err != nil {
				t.Fatalf("VerifyFortitudeCustodyResponse (Rust ct/ss) failed: %v", err)
			}

			// 4. Verify Rust ML-DSA-65 signature using Go circl
			pkBytes, _ := hex.DecodeString(v.IdentityPKHex)
			sigBytes, _ := hex.DecodeString(v.SigHex)
			var pk mldsa65.PublicKey
			if err := pk.UnmarshalBinary(pkBytes); err != nil {
				t.Fatalf("unmarshal ML-DSA-65 pk: %v", err)
			}
			if !mldsa65.Verify(&pk, []byte(v.SigMsg), []byte(fortSigContext), sigBytes) {
				t.Fatalf("Rust ML-DSA-65 signature failed verification in Go")
			}
		})
	}
}

func TestFortitudeGenerateBackupRestoreAndCustody(t *testing.T) {
	rec, err := Generate("fip101-test", "fortitude", "mainnet")
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if rec.Type != "fortitude" || rec.Network != "mainnet" {
		t.Fatalf("unexpected type/network: %q/%q", rec.Type, rec.Network)
	}
	if !strings.HasPrefix(rec.Address, "fort1") || !strings.HasPrefix(rec.PublicKey, "forts1:") || len(rec.PublicKey) != fortShieldedAddrLen {
		t.Fatalf("unexpected public identity metadata")
	}
	if err := Validate(rec); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}

	// Encrypted backup round-trip
	bundle, _ := json.Marshal(map[string]any{"version": 1, "identities": []Record{rec}})
	enc, err := backup.Encrypt([]byte("correct-horse-battery-staple"), bundle)
	if err != nil {
		t.Fatalf("backup.Encrypt failed: %v", err)
	}
	dec, err := backup.Decrypt([]byte("correct-horse-battery-staple"), enc)
	if err != nil {
		t.Fatalf("backup.Decrypt failed: %v", err)
	}
	var out struct {
		Identities []Record `json:"identities"`
	}
	if err := json.Unmarshal(dec, &out); err != nil || len(out.Identities) != 1 {
		t.Fatalf("backup decode failed")
	}
	restored := out.Identities[0]
	if err := Validate(restored); err != nil {
		t.Fatalf("Validate(restored) failed: %v", err)
	}
	if restored.Address != rec.Address || restored.PublicKey != rec.PublicKey || restored.AddressHash != rec.AddressHash {
		t.Fatalf("restored public metadata mismatch")
	}

	// Private ML-KEM-768 + ML-DSA-65 custody round-trip
	parsed, err := ParseFortitudeReceivingAddress(restored.PublicKey)
	if err != nil {
		t.Fatalf("ParseFortitudeReceivingAddress failed: %v", err)
	}
	ek, _ := mlkem.NewEncapsulationKey768(parsed.ViewingEK)
	ss, ct := ek.Encapsulate()
	defer clear(ss)
	var chal [32]byte
	rand.Read(chal[:])
	proof, err := VerifyFortitudeCustody(restored.Secret, FortitudeCustodyChallenge{
		ChallengeHex:      hex.EncodeToString(chal[:]),
		CiphertextB64:     base64.StdEncoding.EncodeToString(ct),
		ExpectedAddress:   parsed.ReceivingAddress,
		ExpectedDisplayID: parsed.DisplayID,
	})
	if err != nil {
		t.Fatalf("VerifyFortitudeCustody failed: %v", err)
	}
	if err := VerifyFortitudeCustodyResponse(proof, parsed, chal[:], ss); err != nil {
		t.Fatalf("VerifyFortitudeCustodyResponse failed: %v", err)
	}
	proofBytes, _ := json.Marshal(proof)
	var sec FortitudeWalletSecret
	_ = json.Unmarshal(rec.Secret, &sec)
	for _, s := range []string{sec.SpendKey, sec.ViewingSeed, sec.Seed} {
		if s != "" && strings.Contains(string(proofBytes), s) {
			t.Fatalf("secret leaked in custody proof!")
		}
	}
}

func TestFortitudeNegativeAndSecretRedaction(t *testing.T) {
	sentinel := "deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef"
	badInputs := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"raw-32byte-seed-only", sentinel},
		{"malformed-json", `{` + sentinel},
		{"missing-spendKey", `{"alg":"ml-dsa-65","viewingSeed":"` + strings.Repeat("aa", 64) + `"}`},
		{"missing-viewingSeed", `{"alg":"ml-dsa-65","spendKey":"` + sentinel + `"}`},
		{"all-zero-spendKey", `{"alg":"ml-dsa-65","spendKey":"` + strings.Repeat("00", 32) + `","viewingSeed":"` + strings.Repeat("aa", 64) + `"}`},
		{"all-zero-viewingSeed", `{"alg":"ml-dsa-65","spendKey":"` + sentinel + `","viewingSeed":"` + strings.Repeat("00", 64) + `"}`},
		{"wrong-alg", `{"alg":"secp256k1","spendKey":"` + sentinel + `","viewingSeed":"` + strings.Repeat("aa", 64) + `"}`},
		{"unknown-field", `{"alg":"ml-dsa-65","spendKey":"` + sentinel + `","viewingSeed":"` + strings.Repeat("aa", 64) + `","extra":"` + sentinel + `"}`},
		{"bad-hex-spendKey", `{"alg":"ml-dsa-65","spendKey":"` + "zz" + sentinel[2:] + `","viewingSeed":"` + strings.Repeat("aa", 64) + `"}`},
		{"trailing-json", `{"alg":"ml-dsa-65","spendKey":"` + sentinel + `","viewingSeed":"` + strings.Repeat("aa", 64) + `"} {"extra":1}`},
		{"oversized", strings.Repeat("x", fortMaxImportBytes+10)},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseFortitudeSecret([]byte(tc.raw))
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), "deadbeef") {
				t.Fatalf("error leaked secret material: %q", err.Error())
			}
		})
	}

	// Tampered viewing_key.encapsulation_key & identity_key.pubkey mismatch
	rawVec, _ := os.ReadFile("testdata/fortitude_vectors.json")
	var vecs []map[string]any
	_ = json.Unmarshal(rawVec, &vecs)
	var rw map[string]any
	_ = json.Unmarshal([]byte(vecs[0]["rust_wallet_json"].(string)), &rw)
	vk := rw["viewing_key"].(map[string]any)
	ek := vk["encapsulation_key"].([]any)
	ek[0] = float64(int(ek[0].(float64)) ^ 1)
	tampered, _ := json.Marshal(rw)
	if _, err := ParseFortitudeSecret(tampered); err == nil {
		t.Fatalf("expected error for tampered encapsulation_key")
	}

	// Non-canonical Goldilocks lane in forts1: address
	rawAddr, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(fip101GrexieReceivingAddress, "forts1:"))
	binary.LittleEndian.PutUint64(rawAddr[0:8], goldilocksP)
	badAddr := "forts1:" + base64.RawURLEncoding.EncodeToString(rawAddr)
	if _, err := ParseFortitudeReceivingAddress(badAddr); err == nil {
		t.Fatalf("expected error for non-canonical Goldilocks spend_pk")
	}
	if _, err := ParseFortitudeReceivingAddress(fip101GrexieReceivingAddress + "="); err == nil {
		t.Fatalf("expected error for padded forts1: address")
	}
	if err := ValidateFortitudeDisplayID("FORT1TP35KST9K8QC8QD3HGUQYJXZGGX"); err == nil {
		t.Fatalf("expected error for uppercase/invalid fort1 display ID")
	}

	// Validate detects tampered public metadata
	rec, _ := Generate("tamper-check", "fortitude", "mainnet")
	tamperedRec := rec
	tamperedRec.AddressHash = strings.Repeat("0", 64)
	if err := Validate(tamperedRec); err == nil {
		t.Fatalf("expected Validate to reject tampered AddressHash")
	}
	if _, err := Import("bad-net", "fortitude", "devnet", rec.Secret, nil); err == nil {
		t.Fatalf("expected Import to reject unknown fortitude network")
	}
}

func TestFortitudeRecoveryExportShieldedAndLegacyRoundTrip(t *testing.T) {
	// 1. Canonical shielded disposable wallet export -> re-import -> validate -> tamper rejection
	shielded, err := Generate("disposable-shielded", "fortitude", "mainnet")
	if err != nil {
		t.Fatalf("generate shielded: %v", err)
	}
	if err := Validate(shielded); err != nil {
		t.Fatalf("validate shielded: %v", err)
	}
	var shieldedSec FortitudeWalletSecret
	if err := json.Unmarshal(shielded.Secret, &shieldedSec); err != nil {
		t.Fatalf("unmarshal shielded secret: %v", err)
	}

	shieldedExport, kind, err := BuildFortitudeRecoveryExport(shielded)
	if err != nil {
		t.Fatalf("export shielded: %v", err)
	}
	if kind != FortitudeKindShielded {
		t.Fatalf("expected shielded kind, got %q", kind)
	}
	reimportedShielded, err := Import("disposable-shielded-restored", "fortitude", "mainnet", shieldedExport, nil)
	if err != nil {
		t.Fatalf("reimport shielded recovery export: %v", err)
	}
	if reimportedShielded.PublicKey != shielded.PublicKey || reimportedShielded.Address != shielded.Address || reimportedShielded.AddressHash != shielded.AddressHash {
		t.Fatalf("shielded recovery export round-trip mismatch")
	}
	if err := Validate(reimportedShielded); err != nil {
		t.Fatalf("validate reimported shielded: %v", err)
	}
	// Also test importing fortCryptoShieldedWallet standalone (Rust format)
	var expDoc FortitudeRecoveryExport
	if err := json.Unmarshal(shieldedExport, &expDoc); err != nil {
		t.Fatalf("unmarshal shielded export doc: %v", err)
	}
	rustOnly, _ := json.Marshal(expDoc.FortCryptoShieldedWallet)
	fromRust, err := Import("from-rust-shielded", "fortitude", "mainnet", rustOnly, nil)
	if err != nil {
		t.Fatalf("import rust ShieldedWallet from export: %v", err)
	}
	if fromRust.PublicKey != shielded.PublicKey || fromRust.Address != shielded.Address {
		t.Fatalf("rust ShieldedWallet round-trip mismatch")
	}
	// Tampered recovery export must fail closed without leaking secrets
	var badShieldedDoc map[string]any
	_ = json.Unmarshal(shieldedExport, &badShieldedDoc)
	badShieldedDoc["address_hash"] = strings.Repeat("a", 64)
	badBytes, _ := json.Marshal(badShieldedDoc)
	if _, err := Import("bad-shielded", "fortitude", "mainnet", badBytes, nil); err == nil {
		t.Fatalf("expected tampered shielded recovery export to fail")
	} else if strings.Contains(err.Error(), shieldedSec.SpendKey) || strings.Contains(err.Error(), shieldedSec.ViewingSeed) || strings.Contains(err.Error(), shieldedSec.Seed) {
		t.Fatalf("secret leaked in redacted error: %v", err)
	}

	// 2. Legacy 25f429f signing-only wallet (with auxiliary viewingSeed + spendKey preserved!)
	legacyRaw := fmt.Sprintf(`{"alg":"ml-dsa-65","seed":"%s","viewingSeed":"%s","spendKey":"%s"}`,
		shieldedSec.Seed, shieldedSec.ViewingSeed, shieldedSec.SpendKey)
	legPub, err := ParseFortitudeLegacySecret([]byte(legacyRaw))
	if err != nil {
		t.Fatalf("parse legacy 25f429f record: %v", err)
	}
	legacyRec := Record{
		ID:        "synth-legacy-id-1",
		Name:      "disposable-legacy-aux",
		Type:      "fortitude",
		Network:   "mainnet",
		PublicKey: legPub.PublicKeyHex,
		Address:   legPub.DisplayID,
		Secret:    legPub.Canonical,
	}
	if !IsFortitudeLegacyPublicKey(legacyRec.PublicKey) {
		t.Fatalf("expected legacy 3904-char hex ML-DSA-65 pubkey, got len=%d", len(legacyRec.PublicKey))
	}
	if legacyRec.AddressHash != "" || !strings.HasPrefix(legacyRec.Address, "fort1") {
		t.Fatalf("unexpected legacy metadata: addr=%s hash=%s", legacyRec.Address, legacyRec.AddressHash)
	}
	if err := Validate(legacyRec); err != nil {
		t.Fatalf("validate legacy record: %v", err)
	}
	// Legacy record encrypted backup/restore round-trip (single-record protected export)
	passphrase := []byte("synthetic-backup-pass-123")
	legacyBackupPayload, _ := json.Marshal(map[string]any{"version": 1, "identities": []Record{legacyRec}})
	legacyEnc, err := backup.Encrypt(passphrase, legacyBackupPayload)
	if err != nil {
		t.Fatalf("encrypt legacy single-record backup: %v", err)
	}
	legacyDec, err := backup.Decrypt(passphrase, legacyEnc)
	if err != nil {
		t.Fatalf("decrypt legacy single-record backup: %v", err)
	}
	var decDoc struct {
		Version    int      `json:"version"`
		Identities []Record `json:"identities"`
	}
	if err := json.Unmarshal(legacyDec, &decDoc); err != nil || len(decDoc.Identities) != 1 {
		t.Fatalf("decode legacy backup: %v", err)
	}
	if err := Validate(decDoc.Identities[0]); err != nil {
		t.Fatalf("validate restored legacy backup record: %v", err)
	}
	// Pure seed-only legacy secret MUST be rejected by shielded ParseFortitudeSecret.
	seedOnlyLegacy := fmt.Sprintf(`{"alg":"ml-dsa-65","seed":"%s"}`, shieldedSec.Seed)
	if _, err := ParseFortitudeSecret([]byte(seedOnlyLegacy)); err == nil {
		t.Fatalf("expected ParseFortitudeSecret to reject seed-only legacy secret")
	}
	// Legacy public key MUST be rejected by ParseFortitudeReceivingAddress (no forts1:).
	if _, err := ParseFortitudeReceivingAddress(legacyRec.PublicKey); err == nil {
		t.Fatalf("expected ParseFortitudeReceivingAddress to reject legacy 3904-char hex pubkey")
	}
	legacyExport, legacyKind, err := BuildFortitudeRecoveryExport(legacyRec)
	if err != nil {
		t.Fatalf("export legacy record: %v", err)
	}
	if legacyKind != FortitudeKindLegacySigning {
		t.Fatalf("expected legacy-signing kind, got %q", legacyKind)
	}
	var legacyDoc FortitudeRecoveryExport
	if err := json.Unmarshal(legacyExport, &legacyDoc); err != nil {
		t.Fatalf("unmarshal legacy export doc: %v", err)
	}
	if legacyDoc.Warning == "" || legacyDoc.FortCryptoKeypair == nil || legacyDoc.FortCryptoShieldedWallet != nil {
		t.Fatalf("unexpected legacy recovery export structure")
	}
	// Ensure auxiliary viewingSeed & spendKey were preserved intact inside vaultSecret!
	var preserved FortitudeLegacySecret
	if err := json.Unmarshal(legacyDoc.VaultSecret, &preserved); err != nil {
		t.Fatalf("unmarshal preserved legacy vaultSecret: %v", err)
	}
	if preserved.ViewingSeed != shieldedSec.ViewingSeed || preserved.SpendKey != shieldedSec.SpendKey || preserved.Seed != shieldedSec.Seed {
		t.Fatalf("legacy export dropped auxiliary secret fields")
	}
	reimportedLegacy, err := Import("disposable-legacy-restored", "fortitude", "mainnet", legacyExport, nil)
	if err != nil {
		t.Fatalf("reimport legacy recovery export: %v", err)
	}
	if reimportedLegacy.PublicKey != legacyRec.PublicKey || reimportedLegacy.Address != legacyRec.Address || reimportedLegacy.AddressHash != "" {
		t.Fatalf("legacy recovery export round-trip mismatch")
	}
	// Also test pure seed-only Rust PqKeypair import
	rustKP, _ := json.Marshal(legacyDoc.FortCryptoKeypair)
	fromRustKP, err := Import("from-rust-kp", "fortitude", "mainnet", rustKP, nil)
	if err != nil {
		t.Fatalf("import rust PqKeypair: %v", err)
	}
	if fromRustKP.PublicKey != legacyRec.PublicKey || fromRustKP.Address != legacyRec.Address {
		t.Fatalf("rust PqKeypair round-trip mismatch")
	}
	// Tampered legacy recovery export must fail without leaking seed
	var badLegacyDoc map[string]any
	_ = json.Unmarshal(legacyExport, &badLegacyDoc)
	badLegacyDoc["display_id"] = "fort1invalid"
	badLegacyBytes, _ := json.Marshal(badLegacyDoc)
	if _, err := Import("bad-legacy", "fortitude", "mainnet", badLegacyBytes, nil); err == nil {
		t.Fatalf("expected tampered legacy recovery export to fail")
	} else if strings.Contains(err.Error(), shieldedSec.Seed) {
		t.Fatalf("legacy seed leaked in error: %v", err)
	}

	// Ensure Validate rejects legacy record with forged AddressHash
	forgedLegacy := legacyRec
	forgedLegacy.AddressHash = strings.Repeat("b", 64)
	if err := Validate(forgedLegacy); err == nil {
		t.Fatalf("expected Validate to reject legacy record with non-empty AddressHash")
	}

	// Write synthetic exports only when FORT_WRITE_EXPORT_FIXTURES is explicitly set (for offline Rust interop test).
	if dir := os.Getenv("FORT_WRITE_EXPORT_FIXTURES"); dir != "" {
		_ = os.WriteFile(dir+"/shielded_export.json", shieldedExport, 0o600)
		_ = os.WriteFile(dir+"/legacy_export.json", legacyExport, 0o600)
	}
}
