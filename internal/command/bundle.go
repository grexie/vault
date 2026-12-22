//go:build unix

package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/grexie/vault/internal/awssts"
	"github.com/grexie/vault/internal/device"
	"github.com/grexie/vault/internal/provider"
	"github.com/grexie/vault/internal/vaultwire"
)

// parseBundleKey parses a --key flag in the form:
//   TYPE[:NAME[:MODE[:ROLE_ARN]]]
// Examples:
//   ssh:timothy@behrsin.org
//   age:timothy@behrsin.org
//   aws:aws2026:sts
//   aws:aws2026:direct
//   aws:aws2026:sts:arn:aws:iam::123456789012:role/deploy
//   github:github
//   docker:ghcr
//   cloudflare:cloudflare
//   credentials:custom-provider:my-identity
func parseBundleKey(spec string) (vaultwire.RequestItem, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return vaultwire.RequestItem{}, errors.New("empty --key specification")
	}
	parts := strings.SplitN(spec, ":", 4)
	rawType := strings.ToLower(strings.TrimSpace(parts[0]))
	item := vaultwire.RequestItem{}

	switch rawType {
	case "ssh", "age":
		item.Kind = rawType
		item.IdentityType = "ssh"
		if len(parts) >= 2 {
			item.Identity = strings.TrimSpace(parts[1])
		}
	case "aws-sts":
		item.Kind = "aws-sts"
		item.IdentityType = "aws"
		item.AWSMode = "sts"
		if len(parts) >= 2 {
			item.Identity = strings.TrimSpace(parts[1])
		}
		if len(parts) >= 3 && strings.HasPrefix(parts[2], "arn:") {
			item.RoleARN = strings.Join(parts[2:], ":")
		} else if len(parts) >= 4 {
			item.RoleARN = strings.TrimSpace(parts[3])
		}
	case "aws":
		item.IdentityType = "aws"
		if len(parts) >= 2 {
			item.Identity = strings.TrimSpace(parts[1])
		}
		mode := "sts"
		if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
			mode = strings.ToLower(strings.TrimSpace(parts[2]))
		}
		switch mode {
		case "sts":
			item.Kind = "aws-sts"
			item.AWSMode = "sts"
		case "direct":
			item.Kind = "credentials"
			item.AWSMode = "direct"
		default:
			if strings.HasPrefix(mode, "arn:") {
				item.Kind = "aws-sts"
				item.AWSMode = "sts"
				item.RoleARN = strings.Join(parts[2:], ":")
			} else {
				return vaultwire.RequestItem{}, fmt.Errorf("invalid aws mode %q (use sts or direct)", mode)
			}
		}
		if len(parts) >= 4 && item.RoleARN == "" {
			item.RoleARN = strings.TrimSpace(parts[3])
		}
	case "credentials":
		if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
			return vaultwire.RequestItem{}, errors.New("credentials key requires credentials:PROVIDER[:IDENTITY]")
		}
		item.Kind = "credentials"
		item.IdentityType = "credentials"
		item.Network = strings.TrimSpace(parts[1])
		if len(parts) >= 3 {
			item.Identity = strings.TrimSpace(parts[2])
		}
	default:
		aliased := provider.Alias(rawType)
		switch aliased {
		case "github", "cloudflare", "docker", "login":
			item.Kind = "credentials"
			item.IdentityType = aliased
			if len(parts) >= 2 {
				item.Identity = strings.TrimSpace(parts[1])
			}
		default:
			return vaultwire.RequestItem{}, fmt.Errorf("unsupported --key type %q", rawType)
		}
	}
	if err := awssts.ValidateRoleARN(item.RoleARN); err != nil {
		return vaultwire.RequestItem{}, err
	}
	return item, vaultwire.ValidateRequestItem(item)
}

type bundleCredResponse struct {
	Mode        string                       `json:"mode"`
	Identity    string                       `json:"identity"`
	Provider    string                       `json:"provider"`
	ExpiresAt   time.Time                    `json:"expiresAt"`
	Credentials *provider.Credentials        `json:"credentials,omitempty"`
	STS         *awssts.TemporaryCredentials `json:"sts,omitempty"`
}

func fetchBundleCredentials(ctx context.Context, o vaultOptions, query vaultwire.BundleCredentialQuery) (bundleCredResponse, error) {
	var resp bundleCredResponse
	c, err := loadVault(o)
	if err != nil {
		return resp, err
	}
	active, err := loadActiveManagedSession(ctx, o, c)
	if err != nil {
		return resp, err
	}
	return fetchBundleCredentialsWithSession(ctx, c, active, query)
}

func fetchBundleCredentialsWithSession(ctx context.Context, c *device.Client, active activeManagedSession, query vaultwire.BundleCredentialQuery) (bundleCredResponse, error) {
	var resp bundleCredResponse
	if err := validateBundleCredentialMatch(active, query); err != nil {
		return resp, err
	}
	qBytes, _ := json.Marshal(query)
	raw, err := managedRPC(ctx, c, active.Saved.Endpoint, active.Saved.Pending, active.State, "bundle-credential", qBytes)
	if err != nil {
		if errors.Is(err, device.ErrPending) {
			return resp, fmt.Errorf("signing device does not hold an active lease for session %q", active.Saved.Pending.Request.Session)
		}
		return resp, err
	}
	defer clear(raw)
	if err := json.Unmarshal(raw, &resp); err != nil {
		return resp, errors.New("invalid credential reply from signing device")
	}
	return resp, nil
}

func bundleHasKind(items []vaultwire.RequestItem, kind string) bool {
	for _, it := range items {
		if it.Kind == kind {
			return true
		}
	}
	return false
}

func awsSTSCommand(ctx context.Context, o vaultOptions, args []string) error {
	f := flags("aws-sts")
	f.StringVar(&o.Identity, "identity", o.Identity, "AWS identity name")
	f.StringVar(&o.Session, "session", o.Session, "existing active bundle session")
	f.StringVar(&o.Reason, "reason", o.Reason, "justification for one-shot STS request")
	f.StringVar(&o.Agent, "agent", o.Agent, "paired signing device ID")
	f.StringVar(&o.AgentURL, "agent-url", o.AgentURL, "signing device HTTPS endpoint")
	f.DurationVar(&o.Duration, "duration", o.Duration, "STS lease duration")
	f.DurationVar(&o.Timeout, "timeout", o.Timeout, "approval wait timeout")
	roleARN := f.String("role-arn", o.RoleARN, "optional IAM Role ARN for STS AssumeRole")
	roleSession := f.String("role-session", o.RoleSession, "optional STS RoleSessionName")
	externalID := f.String("external-id", o.ExternalID, "optional STS ExternalId")
	region := f.String("region", "", "optional AWS region override")
	format := f.String("format", "json", "output format: json, credential-process, or env")
	if err := f.Parse(args); err != nil {
		return err
	}
	if err := awssts.ValidateRoleARN(*roleARN); err != nil {
		return err
	}
	if err := awssts.ValidateSessionName(*roleSession); err != nil {
		return err
	}

	var resp bundleCredResponse
	var err error
	if o.Session != "" {
		resp, err = fetchBundleCredentials(ctx, o, vaultwire.BundleCredentialQuery{
			Identity:        o.Identity,
			IdentityType:    "aws",
			AWSMode:         "sts",
			RoleARN:         *roleARN,
			RoleSession:     *roleSession,
			ExternalID:      *externalID,
			Region:          *region,
			DurationSeconds: int64(o.Duration / time.Second),
		})
		if err != nil {
			return err
		}
	} else {
		c, err := loadVault(o)
		if err != nil {
			return err
		}
		managedSettings(&o, c)
		if device.ValidateServer(o.AgentURL) != nil {
			return errors.New("agent endpoint must use HTTPS or literal loopback")
		}
		item := vaultwire.RequestItem{
			Kind:         "aws-sts",
			Identity:     o.Identity,
			IdentityType: "aws",
			AWSMode:      "sts",
			RoleARN:      *roleARN,
			RoleSession:  *roleSession,
			ExternalID:   *externalID,
		}
		q := requestSpec(o, "bundle", "", "bundle", nil)
		q.Managed = true
		q.AgentID = o.Agent
		q.Items = []vaultwire.RequestItem{item}
		p, state, err := waitVault(ctx, c, o, q)
		if err != nil {
			return err
		}
		defer c.CloseRequest(p.Request.ID)
		qBytes, _ := json.Marshal(vaultwire.BundleCredentialQuery{
			Identity:        o.Identity,
			IdentityType:    "aws",
			AWSMode:         "sts",
			RoleARN:         *roleARN,
			RoleSession:     *roleSession,
			ExternalID:      *externalID,
			Region:          *region,
			DurationSeconds: int64(o.Duration / time.Second),
		})
		raw, err := managedRPC(ctx, c, o.AgentURL, p, state, "bundle-credential", qBytes)
		if err != nil {
			return err
		}
		defer clear(raw)
		if err := json.Unmarshal(raw, &resp); err != nil {
			return errors.New("invalid STS reply from signing device")
		}
	}
	if resp.Credentials != nil {
		defer clearCredentials(resp.Credentials)
	}
	if resp.STS == nil {
		return errors.New("signing device did not return AWS STS credentials")
	}
	switch *format {
	case "credential-process":
		return json.NewEncoder(os.Stdout).Encode(resp.STS.CredentialProcess())
	case "env":
		fmt.Fprintf(os.Stdout, "export AWS_ACCESS_KEY_ID=%q\n", resp.STS.AccessKeyID)
		fmt.Fprintf(os.Stdout, "export AWS_SECRET_ACCESS_KEY=%q\n", resp.STS.SecretAccessKey)
		fmt.Fprintf(os.Stdout, "export AWS_SESSION_TOKEN=%q\n", resp.STS.SessionToken)
		if resp.STS.Region != "" {
			fmt.Fprintf(os.Stdout, "export AWS_REGION=%q\n", resp.STS.Region)
			fmt.Fprintf(os.Stdout, "export AWS_DEFAULT_REGION=%q\n", resp.STS.Region)
		}
		return nil
	case "json":
		return json.NewEncoder(os.Stdout).Encode(resp.STS)
	default:
		return errors.New("format must be json, credential-process, or env")
	}
}
