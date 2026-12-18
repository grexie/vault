// Package awssts mints short-lived AWS Security Token Service (STS) credentials
// using AWS Signature Version 4 with zero external SDK dependencies.
package awssts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// MinDurationSeconds is the minimum DurationSeconds accepted by AWS STS.
	MinDurationSeconds = 900
	// MaxSessionTokenSeconds is the maximum DurationSeconds for GetSessionToken (36h).
	MaxSessionTokenSeconds = 129600
	// MaxAssumeRoleSeconds is the maximum DurationSeconds for AssumeRole (12h).
	MaxAssumeRoleSeconds = 43200
)

var (
	regionPattern      = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
	roleARNPattern     = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}$`)
	sessionNamePattern = regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)
)

// SourceCredentials are the base IAM credentials held inside the Vault decrypting node.
type SourceCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Region          string
}

// Request specifies how to mint temporary STS credentials.
type Request struct {
	RoleARN         string
	RoleSessionName string
	ExternalID      string
	DurationSeconds int64
	Region          string
	// Endpoint overrides the STS HTTPS endpoint (for isolated tests only).
	Endpoint string
}

// TemporaryCredentials represents short-lived AWS STS credentials.
type TemporaryCredentials struct {
	AccessKeyID     string    `json:"accessKeyId"`
	SecretAccessKey string    `json:"secretAccessKey"`
	SessionToken    string    `json:"sessionToken"`
	Expiration      time.Time `json:"expiration"`
	Region          string    `json:"region,omitempty"`
	Method          string    `json:"method"` // "GetSessionToken" or "AssumeRole"
	RoleARN         string    `json:"roleArn,omitempty"`
	AssumedRoleARN  string    `json:"assumedRoleArn,omitempty"`
}

// CredentialProcessOutput matches the AWS CLI credential_process JSON contract (Version 1).
type CredentialProcessOutput struct {
	Version         int    `json:"Version"`
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
	Expiration      string `json:"Expiration"`
}

func (c TemporaryCredentials) CredentialProcess() CredentialProcessOutput {
	return CredentialProcessOutput{
		Version:         1,
		AccessKeyID:     c.AccessKeyID,
		SecretAccessKey: c.SecretAccessKey,
		SessionToken:    c.SessionToken,
		Expiration:      c.Expiration.UTC().Format(time.RFC3339),
	}
}

// Client mints temporary AWS STS credentials.
type Client struct {
	HTTP *http.Client
	Now  func() time.Time
}

func NewClient() *Client {
	return &Client{
		HTTP: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		Now: func() time.Time { return time.Now().UTC() },
	}
}

// ValidateRoleARN checks an optional IAM role ARN.
func ValidateRoleARN(arn string) error {
	if arn == "" {
		return nil
	}
	if !roleARNPattern.MatchString(arn) {
		return errors.New("invalid AWS IAM role ARN")
	}
	return nil
}

// ValidateSessionName checks an optional STS role session name.
func ValidateSessionName(name string) error {
	if name == "" {
		return nil
	}
	if !sessionNamePattern.MatchString(name) {
		return errors.New("invalid AWS STS role session name")
	}
	return nil
}

// ClampDuration constrains a requested duration to AWS STS limits.
func ClampDuration(seconds int64, assumeRole bool) int64 {
	if seconds <= 0 {
		seconds = 3600
	}
	if seconds < MinDurationSeconds {
		seconds = MinDurationSeconds
	}
	maxSec := int64(MaxSessionTokenSeconds)
	if assumeRole {
		maxSec = MaxAssumeRoleSeconds
	}
	if seconds > maxSec {
		seconds = maxSec
	}
	return seconds
}

// Mint obtains short-lived AWS STS credentials via AssumeRole (if RoleARN is set)
// or GetSessionToken (otherwise).
func (c *Client) Mint(ctx context.Context, src SourceCredentials, req Request) (TemporaryCredentials, error) {
	if strings.TrimSpace(src.AccessKeyID) == "" || strings.TrimSpace(src.SecretAccessKey) == "" {
		return TemporaryCredentials{}, errors.New("AWS accessKeyId and secretAccessKey are required")
	}
	if err := ValidateRoleARN(req.RoleARN); err != nil {
		return TemporaryCredentials{}, err
	}
	if err := ValidateSessionName(req.RoleSessionName); err != nil {
		return TemporaryCredentials{}, err
	}
	if len(req.ExternalID) > 1224 || strings.ContainsAny(req.ExternalID, "\x00\r\n") {
		return TemporaryCredentials{}, errors.New("invalid AWS STS external ID")
	}

	region := strings.TrimSpace(req.Region)
	if region == "" {
		region = strings.TrimSpace(src.Region)
	}
	if region != "" && !regionPattern.MatchString(region) {
		return TemporaryCredentials{}, errors.New("invalid AWS region")
	}

	assumeRole := req.RoleARN != ""
	if !assumeRole && strings.TrimSpace(src.SessionToken) != "" {
		return TemporaryCredentials{}, errors.New("AWS GetSessionToken requires long-lived IAM credentials (provide a roleArn for AssumeRole chaining)")
	}
	duration := ClampDuration(req.DurationSeconds, assumeRole)

	endpoint := strings.TrimSpace(req.Endpoint)
	signingRegion := region
	if endpoint == "" {
		if region != "" {
			endpoint = "https://sts." + region + ".amazonaws.com/"
		} else {
			endpoint = "https://sts.amazonaws.com/"
			signingRegion = "us-east-1"
		}
	} else {
		if signingRegion == "" {
			signingRegion = "us-east-1"
		}
	}
	parsedEndpoint, err := url.Parse(endpoint)
	if err != nil || parsedEndpoint.Host == "" || (parsedEndpoint.Scheme != "https" && parsedEndpoint.Scheme != "http") {
		return TemporaryCredentials{}, errors.New("invalid AWS STS endpoint")
	}

	form := url.Values{}
	form.Set("Version", "2011-06-15")
	form.Set("DurationSeconds", strconv.FormatInt(duration, 10))
	method := "GetSessionToken"
	if assumeRole {
		method = "AssumeRole"
		form.Set("Action", "AssumeRole")
		form.Set("RoleArn", req.RoleARN)
		sessionName := req.RoleSessionName
		if sessionName == "" {
			sessionName = "grexie-vault"
		}
		form.Set("RoleSessionName", sessionName)
		if req.ExternalID != "" {
			form.Set("ExternalId", req.ExternalID)
		}
	} else {
		form.Set("Action", "GetSessionToken")
	}

	bodyStr := form.Encode()
	now := time.Now().UTC()
	if c.Now != nil {
		now = c.Now().UTC()
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, parsedEndpoint.String(), strings.NewReader(bodyStr))
	if err != nil {
		return TemporaryCredentials{}, err
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	httpReq.Header.Set("Host", parsedEndpoint.Host)
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	httpReq.Header.Set("X-Amz-Date", amzDate)
	if src.SessionToken != "" {
		httpReq.Header.Set("X-Amz-Security-Token", src.SessionToken)
	}

	signV4(httpReq, []byte(bodyStr), src.AccessKeyID, src.SecretAccessKey, signingRegion, "sts", amzDate, dateStamp)

	hc := c.HTTP
	if hc == nil {
		hc = NewClient().HTTP
	}
	res, err := hc.Do(httpReq)
	if err != nil {
		return TemporaryCredentials{}, fmt.Errorf("AWS STS request failed: %w", err)
	}
	defer res.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(res.Body, 256*1024+1))
	if err != nil || len(raw) > 256*1024 {
		return TemporaryCredentials{}, errors.New("invalid AWS STS response")
	}
	defer clear(raw)

	if res.StatusCode != http.StatusOK {
		var errResp struct {
			Error struct {
				Code    string `xml:"Code"`
				Message string `xml:"Message"`
			} `xml:"Error"`
		}
		if xml.Unmarshal(raw, &errResp) == nil && errResp.Error.Code != "" {
			return TemporaryCredentials{}, fmt.Errorf("AWS STS %s: %s", errResp.Error.Code, errResp.Error.Message)
		}
		return TemporaryCredentials{}, fmt.Errorf("AWS STS returned HTTP %d", res.StatusCode)
	}

	if assumeRole {
		var parsed struct {
			Result struct {
				Credentials struct {
					AccessKeyID     string `xml:"AccessKeyId"`
					SecretAccessKey string `xml:"SecretAccessKey"`
					SessionToken    string `xml:"SessionToken"`
					Expiration      string `xml:"Expiration"`
				} `xml:"Credentials"`
				AssumedRoleUser struct {
					Arn string `xml:"Arn"`
				} `xml:"AssumedRoleUser"`
			} `xml:"AssumeRoleResult"`
		}
		if err := xml.Unmarshal(raw, &parsed); err != nil {
			return TemporaryCredentials{}, errors.New("could not parse AWS STS AssumeRole response")
		}
		exp, err := time.Parse(time.RFC3339, parsed.Result.Credentials.Expiration)
		if err != nil || parsed.Result.Credentials.AccessKeyID == "" || parsed.Result.Credentials.SecretAccessKey == "" || parsed.Result.Credentials.SessionToken == "" {
			return TemporaryCredentials{}, errors.New("incomplete AWS STS AssumeRole credentials")
		}
		return TemporaryCredentials{
			AccessKeyID:     parsed.Result.Credentials.AccessKeyID,
			SecretAccessKey: parsed.Result.Credentials.SecretAccessKey,
			SessionToken:    parsed.Result.Credentials.SessionToken,
			Expiration:      exp.UTC(),
			Region:          region,
			Method:          method,
			RoleARN:         req.RoleARN,
			AssumedRoleARN:  parsed.Result.AssumedRoleUser.Arn,
		}, nil
	}

	var parsed struct {
		Result struct {
			Credentials struct {
				AccessKeyID     string `xml:"AccessKeyId"`
				SecretAccessKey string `xml:"SecretAccessKey"`
				SessionToken    string `xml:"SessionToken"`
				Expiration      string `xml:"Expiration"`
			} `xml:"Credentials"`
		} `xml:"GetSessionTokenResult"`
	}
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return TemporaryCredentials{}, errors.New("could not parse AWS STS GetSessionToken response")
	}
	exp, err := time.Parse(time.RFC3339, parsed.Result.Credentials.Expiration)
	if err != nil || parsed.Result.Credentials.AccessKeyID == "" || parsed.Result.Credentials.SecretAccessKey == "" || parsed.Result.Credentials.SessionToken == "" {
		return TemporaryCredentials{}, errors.New("incomplete AWS STS GetSessionToken credentials")
	}
	return TemporaryCredentials{
		AccessKeyID:     parsed.Result.Credentials.AccessKeyID,
		SecretAccessKey: parsed.Result.Credentials.SecretAccessKey,
		SessionToken:    parsed.Result.Credentials.SessionToken,
		Expiration:      exp.UTC(),
		Region:          region,
		Method:          method,
	}, nil
}

func signV4(r *http.Request, payload []byte, accessKey, secretKey, region, service, amzDate, dateStamp string) {
	canonicalURI := r.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := r.URL.Query().Encode()

	headerNames := []string{"content-type", "host", "x-amz-date"}
	if r.Header.Get("X-Amz-Security-Token") != "" {
		headerNames = append(headerNames, "x-amz-security-token")
	}
	sort.Strings(headerNames)

	var canonicalHeaders strings.Builder
	for _, h := range headerNames {
		var val string
		if h == "host" {
			val = r.URL.Host
		} else {
			val = strings.TrimSpace(r.Header.Get(h))
		}
		canonicalHeaders.WriteString(h)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(val)
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerNames, ";")
	payloadHash := sha256Hex(payload)

	canonicalRequest := strings.Join([]string{
		r.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := deriveSigningKey(secretKey, dateStamp, region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credentialScope, signedHeaders, signature,
	)
	r.Header.Set("Authorization", authHeader)
}

func deriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
