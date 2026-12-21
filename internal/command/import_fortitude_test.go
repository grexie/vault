//go:build unix

package command

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/identity"
	"github.com/grexie/vault/internal/vaultwire"
)

func TestFortitudeImportInputAndRedaction(t *testing.T) {
	rec, err := identity.Generate("treasury-fixture", "fortitude", "mainnet")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(rec.Secret)

	for _, expected := range []string{"", rec.Address, rec.PublicKey} {
		got, err := readFortitudeImport(bytes.NewReader(rec.Secret), "treasury-fixture", "mainnet", expected)
		if err != nil {
			t.Fatalf("valid import with expected=%q failed: %v", expected, err)
		}
		if got.Type != "fortitude" || got.Address != rec.Address || got.PublicKey != rec.PublicKey || got.AddressHash != rec.AddressHash {
			t.Fatalf("import metadata mismatch")
		}
		clear(got.Secret)
	}

	other, _ := identity.Generate("other", "fortitude", "mainnet")
	defer clear(other.Secret)
	var sec identity.FortitudeWalletSecret
	_ = json.Unmarshal(rec.Secret, &sec)

	for _, tc := range []struct{ name, input, addr string }{
		{"wrong-fort1", string(rec.Secret), other.Address},
		{"wrong-forts1", string(rec.Secret), other.PublicKey},
		{"bad-address", string(rec.Secret), "not-an-address"},
		{"empty", "", ""},
		{"raw-hex-seed", sec.SpendKey, ""},
		{"malformed", "{not-json-" + sec.SpendKey, ""},
		{"oversized", strings.Repeat(" ", 65540), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readFortitudeImport(strings.NewReader(tc.input), "treasury-fixture", "mainnet", tc.addr)
			if err == nil || len(got.Secret) != 0 {
				t.Fatalf("expected rejection for %s", tc.name)
			}
			if strings.Contains(err.Error(), sec.SpendKey) || strings.Contains(err.Error(), sec.ViewingSeed) {
				t.Fatalf("error leaked secret: %q", err.Error())
			}
		})
	}
}

func TestFortitudeImportRejectsKeyArguments(t *testing.T) {
	secret := "super-secret-fortitude-material"
	for _, args := range [][]string{
		{"--name", "test", "--private-key=" + secret},
		{"--name", "test", "--stdin", secret},
		{"--name", "test"},
	} {
		err := importFortitudeVault(context.Background(), vaultOptions{}, args)
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("invalid args accepted or leaked secret: %v", err)
		}
	}
}

func TestFortitudeImportEncryptedApproval(t *testing.T) {
	record, err := identity.Generate("fort-fip101-test", "fortitude", "mainnet")
	if err != nil {
		t.Fatal(err)
	}
	defer clear(record.Secret)

	for _, outcome := range []string{"success", "wrong-address-hash", "wrong-receiving-address", "secret-in-reply"} {
		t.Run(outcome, func(t *testing.T) {
			owner, _ := vaultwire.NewKey()
			boxKey, _ := vaultwire.NewKey()
			config, err := device.NewConfig("http://127.0.0.1", "fixture")
			if err != nil {
				t.Fatal(err)
			}
			config.OwnerID = "owner"
			config.OwnerPublic = owner.PublicKey().Bytes()
			config.OwnerBoxPublic = boxKey.PublicKey().Bytes()

			var submitted vaultwire.Signed
			var q vaultwire.Request
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/device/requests" {
					body, _ := io.ReadAll(r.Body)
					if bytes.Contains(body, record.Secret) || bytes.Contains(body, []byte(base64.StdEncoding.EncodeToString(record.Secret))) {
						t.Error("fortitude secret escaped encryption")
					}
					var in struct {
						Signed vaultwire.Signed `json:"signed"`
					}
					if json.Unmarshal(body, &in) != nil || vaultwire.Verify(config.Device.PublicKey, "request", in.Signed, &q) != nil {
						t.Error("invalid signed import request")
					}
					submitted = in.Signed
					io.WriteString(w, "{}")
					return
				}
				if r.URL.Path == "/api/v1/device/requests/"+q.ID+"/revoke" {
					io.WriteString(w, "{}")
					return
				}
				public := record
				public.Secret = nil
				switch outcome {
				case "wrong-address-hash":
					public.AddressHash = strings.Repeat("f", 64)
				case "wrong-receiving-address":
					public.PublicKey = "forts1:tampered"
				case "secret-in-reply":
					public.Secret = record.Secret
				}
				result, _ := json.Marshal(public)
				response, _ := vaultwire.Sign(owner.Bytes(), "response", vaultwire.Response{RequestID: q.ID, RequestHash: vaultwire.Digest(submitted.Payload), Result: result, ExpiresAt: time.Now().Add(time.Minute)})
				json.NewEncoder(w).Encode(vaultwire.RequestState{Status: "completed", Response: &response})
			}))
			defer server.Close()
			config.Server = server.URL
			err = approveIdentityImport(context.Background(), device.New(config), vaultOptions{Reason: "fixture fortitude import", Timeout: time.Second}, record)
			if (err == nil) != (outcome == "success") {
				t.Fatalf("unexpected result for %s: %v", outcome, err)
			}
		})
	}
}
