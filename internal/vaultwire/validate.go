package vaultwire

import (
	"encoding/json"
	"errors"
	"strings"
)

// ValidateRequest is shared by the API and the browser worker. A review for one
// operation must never authorize a different class of identity or a raw key export.
func ValidateRequest(q Request) error {
	if len(q.RenewOf) > 64 || strings.ContainsAny(q.RenewOf, "\x00\r\n") {
		return errors.New("invalid renewal reference")
	}
	if len(q.ClientName) > 120 || strings.ContainsAny(q.ClientName, "\x00\r\n") {
		return errors.New("invalid client name")
	}
	crypto := q.IdentityType == "ssh" || q.IdentityType == "ethereum" || q.IdentityType == "bitcoin"
	credential := q.IdentityType == "aws" || q.IdentityType == "github" || q.IdentityType == "cloudflare" || q.IdentityType == "docker" || q.IdentityType == "credentials"
	valid := false
	switch q.Kind {
	case "bundle":
		valid = q.Managed && q.IdentityType == "bundle" && len(q.Items) >= 1 && len(q.Items) <= 32
		if valid {
			seen := map[string]bool{}
			for _, item := range q.Items {
				if err := ValidateRequestItem(item); err != nil {
					valid = false
					break
				}
				key := item.Kind + "\x00" + item.IdentityType + "\x00" + item.Network + "\x00" + item.Identity + "\x00" + item.AWSMode + "\x00" + item.RoleARN
				if seen[key] {
					valid = false
					break
				}
				seen[key] = true
			}
		}
	case "ssh", "age":
		valid = q.IdentityType == "ssh" && q.Managed
	case "wallet-connect":
		var control WalletControl
		valid = q.IdentityType == "ethereum" && !q.Managed && q.AgentID == q.DeviceID && json.Unmarshal(q.Payload, &control) == nil && control.Validate() == nil
	case "wallet-sign":
		_, e := WalletChainID(q.Network)
		valid = q.IdentityType == "ethereum" && q.Managed && q.Duration == 60 && e == nil
	case "hyperliquid":
		valid = q.IdentityType == "ethereum" && q.Managed && (q.Network == "mainnet" || q.Network == "testnet") && q.Duration == 60
	case "ethereum", "bitcoin":
		valid = q.IdentityType == q.Kind && q.Managed
	case "create":
		valid = crypto
	case "import":
		valid = crypto || credential || q.IdentityType == "login" || q.IdentityType == "payment-card"
	case "lookup":
		valid = crypto || credential || q.IdentityType == "login" || q.IdentityType == "payment-card" || q.IdentityType == ""
	case "keychain-import":
		valid = q.IdentityType == "login"
	case "credentials", "api":
		var inv Invocation
		valid = credential && json.Unmarshal(q.Payload, &inv) == nil && inv.Provider != "" && (q.IdentityType == inv.Provider || q.IdentityType == "credentials" && q.Network == inv.Provider)
	case "autofill":
		var inv struct {
			Provider string `json:"provider"`
		}
		valid = (q.IdentityType == "login" || q.IdentityType == "payment-card") && json.Unmarshal(q.Payload, &inv) == nil && inv.Provider == q.IdentityType
	}
	if !valid {
		return errors.New("request operation and identity type do not match, or require a managed signing device")
	}
	return nil
}

// ValidateRequestItem checks a single key entry inside a multi-key bundle request.
func ValidateRequestItem(item RequestItem) error {
	if len(item.Identity) > 80 || len(item.Network) > 80 || strings.ContainsAny(item.Identity+item.Network+item.RoleARN+item.RoleSession+item.ExternalID, "\x00\r\n") {
		return errors.New("invalid bundle item")
	}
	if len(item.RoleARN) > 512 || len(item.RoleSession) > 64 || len(item.ExternalID) > 1224 {
		return errors.New("invalid bundle STS parameters")
	}
	switch item.Kind {
	case "ssh", "age":
		if item.IdentityType != "ssh" || item.AWSMode != "" || item.RoleARN != "" {
			return errors.New("ssh/age bundle item requires ssh identity type")
		}
	case "aws-sts":
		if item.IdentityType != "aws" {
			return errors.New("aws-sts bundle item requires aws identity type")
		}
		if item.AWSMode != "" && item.AWSMode != "sts" {
			return errors.New("aws-sts bundle item must use sts mode")
		}
	case "credentials":
		switch item.IdentityType {
		case "aws":
			if item.AWSMode != "" && item.AWSMode != "sts" && item.AWSMode != "direct" {
				return errors.New("invalid awsMode for aws bundle item")
			}
		case "github", "cloudflare", "docker", "login":
			if item.AWSMode != "" || item.RoleARN != "" {
				return errors.New("STS options apply only to aws identities")
			}
		case "credentials":
			if item.Network == "" || item.AWSMode != "" || item.RoleARN != "" {
				return errors.New("custom credentials bundle item requires network/provider name")
			}
		default:
			return errors.New("unsupported credential identity type in bundle")
		}
	default:
		return errors.New("unsupported bundle item kind")
	}
	return nil
}
