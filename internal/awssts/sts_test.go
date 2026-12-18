package awssts

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestGetSessionTokenAndAssumeRole(t *testing.T) {
	fixedNow := time.Date(2026, 12, 18, 18, 0, 0, 0, time.UTC)
	var lastForm url.Values
	var lastAuth string
	var lastSecToken string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		lastForm, _ = url.ParseQuery(string(body))
		lastAuth = r.Header.Get("Authorization")
		lastSecToken = r.Header.Get("X-Amz-Security-Token")
		action := lastForm.Get("Action")
		switch action {
		case "GetSessionToken":
			w.Header().Set("Content-Type", "text/xml")
			_, _ = w.Write([]byte(`
<GetSessionTokenResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetSessionTokenResult>
    <Credentials>
      <AccessKeyId>ASIAIOSFODNN7EXAMPLE</AccessKeyId>
      <SecretAccessKey>wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY</SecretAccessKey>
      <SessionToken>AQoDYXdzEJrEXAMPLE</SessionToken>
      <Expiration>2026-12-18T18:30:00Z</Expiration>
    </Credentials>
  </GetSessionTokenResult>
</GetSessionTokenResponse>`))
		case "AssumeRole":
			w.Header().Set("Content-Type", "text/xml")
			_, _ = w.Write([]byte(`
<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <AssumedRoleUser>
      <Arn>arn:aws:sts::123456789012:assumed-role/deploy-role/grexie-vault</Arn>
    </AssumedRoleUser>
    <Credentials>
      <AccessKeyId>ASIAASSUMEDEXAMPLE123</AccessKeyId>
      <SecretAccessKey>assumedSecretKeyExampleValue1234567890</SecretAccessKey>
      <SessionToken>AQoDYXdzASSUMEDTOKEN</SessionToken>
      <Expiration>2026-12-18T19:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>InvalidAction</Code><Message>bad action</Message></Error></ErrorResponse>`))
		}
	}))
	defer srv.Close()

	client := &Client{
		HTTP: srv.Client(),
		Now:  func() time.Time { return fixedNow },
	}
	src := SourceCredentials{
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		Region:          "eu-west-1",
	}

	// 1. GetSessionToken (clamps < 900s up to 900s)
	creds, err := client.Mint(context.Background(), src, Request{
		DurationSeconds: 300,
		Endpoint:        srv.URL,
	})
	if err != nil {
		t.Fatalf("GetSessionToken failed: %v", err)
	}
	if creds.AccessKeyID != "ASIAIOSFODNN7EXAMPLE" || creds.SessionToken != "AQoDYXdzEJrEXAMPLE" || creds.Method != "GetSessionToken" {
		t.Fatalf("unexpected credentials: %+v", creds)
	}
	if lastForm.Get("DurationSeconds") != "900" {
		t.Fatalf("expected DurationSeconds=900, got %q", lastForm.Get("DurationSeconds"))
	}
	if !strings.HasPrefix(lastAuth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261218/eu-west-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=") {
		t.Fatalf("unexpected SigV4 Authorization header: %s", lastAuth)
	}
	cp := creds.CredentialProcess()
	if cp.Version != 1 || cp.AccessKeyID != creds.AccessKeyID || cp.Expiration != "2026-12-18T18:30:00Z" {
		t.Fatalf("unexpected credential_process output: %+v", cp)
	}

	// 2. AssumeRole with chained session token + external ID
	srcWithTok := src
	srcWithTok.SessionToken = "base-session-token"
	assumed, err := client.Mint(context.Background(), srcWithTok, Request{
		RoleARN:         "arn:aws:iam::123456789012:role/deploy-role",
		RoleSessionName: "vault-deploy",
		ExternalID:      "ext-123",
		DurationSeconds: 1800,
		Endpoint:        srv.URL,
	})
	if err != nil {
		t.Fatalf("AssumeRole failed: %v", err)
	}
	if assumed.Method != "AssumeRole" || assumed.AccessKeyID != "ASIAASSUMEDEXAMPLE123" || assumed.AssumedRoleARN == "" {
		t.Fatalf("unexpected AssumeRole result: %+v", assumed)
	}
	if lastForm.Get("RoleSessionName") != "vault-deploy" || lastForm.Get("ExternalId") != "ext-123" || lastForm.Get("DurationSeconds") != "1800" {
		t.Fatalf("unexpected AssumeRole form: %v", lastForm)
	}
	if lastSecToken != "base-session-token" || !strings.Contains(lastAuth, "x-amz-security-token") {
		t.Fatalf("expected x-amz-security-token in signed headers, got %q", lastAuth)
	}

	// 3. Reject GetSessionToken when source already has SessionToken
	if _, err := client.Mint(context.Background(), srcWithTok, Request{Endpoint: srv.URL}); err == nil {
		t.Fatal("expected error calling GetSessionToken with existing session token")
	}

	// 4. Reject invalid role ARN
	if _, err := client.Mint(context.Background(), src, Request{RoleARN: "not-an-arn", Endpoint: srv.URL}); err == nil {
		t.Fatal("expected error for invalid role ARN")
	}
}
