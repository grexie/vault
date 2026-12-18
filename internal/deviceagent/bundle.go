package deviceagent

import (
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"github.com/grexie/vault/internal/awssts"
	"github.com/grexie/vault/internal/keyparse"
	"github.com/grexie/vault/internal/provider"
	"github.com/grexie/vault/internal/sshproxy"
	"github.com/grexie/vault/internal/vaultwire"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func buildBundleEntries(approval vaultwire.Approval) ([]*bundleEntry, error) {
	if len(approval.Items) == 0 {
		return nil, errors.New("bundle approval has no items")
	}
	entries := make([]*bundleEntry, 0, len(approval.Items))
	cleanup := func() {
		for _, entry := range entries {
			clear(entry.item.Secret)
			if entry.ring != nil {
				entry.ring.RemoveAll()
			}
			if entry.creds != nil {
				for k := range entry.creds.Fields {
					entry.creds.Fields[k] = ""
				}
			}
		}
	}
	for _, item := range approval.Items {
		entry := &bundleEntry{item: item}
		switch item.Kind {
		case "ssh", "age", "ssh-proxy":
			key, err := keyparse.ParseRaw(item.Secret, nil)
			if err != nil {
				cleanup()
				return nil, err
			}
			signer, err := ssh.NewSignerFromKey(key)
			if err != nil || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) != strings.TrimSpace(item.PublicKey) {
				cleanup()
				return nil, errors.New("bundle SSH key does not match public key")
			}
			switch item.Kind {
			case "ssh":
				entry.ring = agent.NewKeyring()
				lifetime := uint32(max(1, int64(time.Until(approval.ExpiresAt).Seconds())))
				if err := entry.ring.Add(agent.AddedKey{PrivateKey: key, Comment: item.Identity, LifetimeSecs: lifetime}); err != nil {
					cleanup()
					return nil, err
				}
			case "ssh-proxy":
				strong, err := sshproxy.StrongSigner(signer)
				if err != nil {
					cleanup()
					return nil, err
				}
				entry.signer = strong
				entry.ring = agent.NewKeyring()
				lifetime := uint32(max(1, int64(time.Until(approval.ExpiresAt).Seconds())))
				if err := entry.ring.Add(agent.AddedKey{PrivateKey: key, Comment: item.Identity, LifetimeSecs: lifetime}); err != nil {
					cleanup()
					return nil, err
				}
			default:
				var err error
				switch k := key.(type) {
				case ed25519.PrivateKey:
					entry.age, err = agessh.NewEd25519Identity(k)
				case *ed25519.PrivateKey:
					entry.age, err = agessh.NewEd25519Identity(*k)
				case *rsa.PrivateKey:
					entry.age, err = agessh.NewRSAIdentity(k)
				default:
					err = errors.New("age requires RSA or Ed25519")
				}
				if err != nil {
					cleanup()
					return nil, err
				}
			}
			clear(entry.item.Secret)
			entry.item.Secret = nil
		case "credentials", "aws-sts":
			creds, err := provider.DecodeCredentials(item.Secret)
			if err != nil {
				cleanup()
				return nil, err
			}
			entry.creds = &creds
			clear(entry.item.Secret)
			entry.item.Secret = nil
		default:
			cleanup()
			return nil, errors.New("unsupported bundle item kind")
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func executeSSHMessage(ring agent.Agent, data []byte) ([]byte, error) {
	if ring == nil || len(data) < 5 || len(data) > 262144 || binary.BigEndian.Uint32(data[:4]) != uint32(len(data)-4) || (data[4] != 11 && data[4] != 13) {
		return nil, errors.New("SSH operation is outside this approval")
	}
	// Block SHA-1 RSA requests. OpenSSH sends one of the SHA-2 flags.
	if data[4] == 13 {
		var msg struct {
			Type  byte
			Key   []byte
			Data  []byte
			Flags uint32
		}
		if ssh.Unmarshal(data[4:], &msg) != nil {
			return nil, errors.New("invalid SSH signature request")
		}
		pub, e := ssh.ParsePublicKey(msg.Key)
		if e != nil {
			return nil, e
		}
		if pub.Type() == ssh.KeyAlgoRSA && msg.Flags != uint32(agent.SignatureFlagRsaSha256) && msg.Flags != uint32(agent.SignatureFlagRsaSha512) {
			return nil, errors.New("RSA requires SHA-256 or SHA-512")
		}
	}
	left, right := net.Pipe()
	defer left.Close()
	go func() { defer right.Close(); agent.ServeAgent(ring, right) }()
	left.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e := left.Write(data); e != nil {
		return nil, e
	}
	header := make([]byte, 4)
	if _, e := io.ReadFull(left, header); e != nil {
		return nil, e
	}
	n := binary.BigEndian.Uint32(header)
	if n > 262144 {
		return nil, errors.New("SSH reply too large")
	}
	out := make([]byte, 4+int(n))
	copy(out, header)
	_, e := io.ReadFull(left, out[4:])
	return out, e
}

func (l *lease) findBundleRing(identityName string) (agent.Agent, error) {
	var matched []*bundleEntry
	for _, entry := range l.bundle {
		if entry.item.Kind == "ssh" && entry.ring != nil && (identityName == "" || entry.item.Identity == identityName) {
			matched = append(matched, entry)
		}
	}
	if len(matched) == 0 {
		return nil, errors.New("requested SSH key is not in this lease")
	}
	if len(matched) == 1 {
		return matched[0].ring, nil
	}
	return nil, errors.New("multiple SSH keys in bundle; specify identity name")
}

func (l *lease) findBundleAge(identityName string) (age.Identity, error) {
	var matched []*bundleEntry
	for _, entry := range l.bundle {
		if entry.item.Kind == "age" && entry.age != nil && (identityName == "" || entry.item.Identity == identityName) {
			matched = append(matched, entry)
		}
	}
	if len(matched) == 0 {
		return nil, errors.New("requested age key is not in this lease")
	}
	if len(matched) > 1 {
		return nil, errors.New("multiple age keys in bundle; specify identity name")
	}
	return matched[0].age, nil
}

func (l *lease) findBundleCredentialEntry(query vaultwire.BundleCredentialQuery) (*bundleEntry, error) {
	var matched []*bundleEntry
	for _, entry := range l.bundle {
		if entry.creds == nil {
			continue
		}
		if query.Identity != "" && entry.item.Identity != query.Identity {
			continue
		}
		if query.IdentityType != "" && entry.item.IdentityType != query.IdentityType {
			continue
		}
		if query.Network != "" && entry.item.Network != query.Network && entry.creds.Provider != query.Network {
			continue
		}
		matched = append(matched, entry)
	}
	if len(matched) == 0 {
		return nil, errors.New("requested credential is not in this lease")
	}
	if len(matched) > 1 {
		return nil, errors.New("multiple credentials match; specify identity and identityType")
	}
	return matched[0], nil
}

type bundleCredentialReply struct {
	Mode        string                       `json:"mode"` // "sts" or "credentials"
	Identity    string                       `json:"identity"`
	Provider    string                       `json:"provider"`
	ExpiresAt   time.Time                    `json:"expiresAt"`
	Credentials *provider.Credentials        `json:"credentials,omitempty"`
	STS         *awssts.TemporaryCredentials `json:"sts,omitempty"`
}

func (l *lease) resolveBundleCredential(ctx context.Context, query vaultwire.BundleCredentialQuery) ([]byte, error) {
	entry, err := l.findBundleCredentialEntry(query)
	if err != nil {
		return nil, err
	}
	useSTS := entry.item.Kind == "aws-sts" || entry.item.AWSMode == "sts" || (entry.item.IdentityType == "aws" && query.AWSMode == "sts")
	if (entry.item.Kind == "aws-sts" || entry.item.AWSMode == "sts") && query.AWSMode == "direct" {
		return nil, errors.New("this AWS lease only authorizes temporary STS credentials")
	}
	if useSTS {
		if entry.item.IdentityType != "aws" {
			return nil, errors.New("STS temporary credentials are only supported for AWS identities")
		}
		roleARN := entry.item.RoleARN
		if query.RoleARN != "" {
			if roleARN != "" && query.RoleARN != roleARN {
				return nil, errors.New("requested roleArn does not match the approved roleArn")
			}
			roleARN = query.RoleARN
		}
		if roleARN == "" {
			roleARN = entry.creds.Fields["roleArn"]
		}
		externalID := entry.item.ExternalID
		if externalID == "" {
			externalID = query.ExternalID
		}
		if externalID == "" {
			externalID = entry.creds.Fields["externalId"]
		}
		roleSession := entry.item.RoleSession
		if roleSession == "" {
			roleSession = query.RoleSession
		}
		remaining := int64(time.Until(l.approval.ExpiresAt).Seconds())
		reqDur := query.DurationSeconds
		if reqDur <= 0 || reqDur > remaining {
			reqDur = remaining
		}
		stsClient := l.stsClient
		if stsClient == nil {
			stsClient = awssts.NewClient()
		}
		temp, err := stsClient.Mint(ctx, awssts.SourceCredentials{
			AccessKeyID:     entry.creds.Fields["accessKeyId"],
			SecretAccessKey: entry.creds.Fields["secretAccessKey"],
			SessionToken:    entry.creds.Fields["sessionToken"],
			Region:          entry.creds.Fields["region"],
		}, awssts.Request{
			RoleARN:         roleARN,
			RoleSessionName: roleSession,
			ExternalID:      externalID,
			DurationSeconds: reqDur,
			Region:          query.Region,
		})
		if err != nil {
			return nil, err
		}
		return json.Marshal(bundleCredentialReply{
			Mode:      "sts",
			Identity:  entry.item.Identity,
			Provider:  "aws",
			ExpiresAt: l.approval.ExpiresAt,
			STS:       &temp,
		})
	}
	// Copy credential fields so the response marshaling does not alias internal state.
	fieldsCopy := make(map[string]string, len(entry.creds.Fields))
	for k, v := range entry.creds.Fields {
		fieldsCopy[k] = v
	}
	credsCopy := provider.Credentials{Provider: entry.creds.Provider, Fields: fieldsCopy}
	return json.Marshal(bundleCredentialReply{
		Mode:        "credentials",
		Identity:    entry.item.Identity,
		Provider:    entry.creds.Provider,
		ExpiresAt:   l.approval.ExpiresAt,
		Credentials: &credsCopy,
	})
}
