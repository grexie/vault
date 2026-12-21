package vaultwire

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	sshHostPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
	sshUserPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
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
	crypto := q.IdentityType == "ssh" || q.IdentityType == "ethereum" || q.IdentityType == "bitcoin" || q.IdentityType == "fortitude"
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
				key := item.Kind + "\x00" + item.IdentityType + "\x00" + item.Network + "\x00" + item.Identity + "\x00" + item.AWSMode + "\x00" + item.RoleARN + "\x00" + item.SSHHost + "\x00" + strconv.Itoa(item.SSHPort) + "\x00" + item.SSHUser + "\x00" + item.SSHCommand + "\x00" + item.ProxyJump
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
	case "ethereum", "bitcoin", "fortitude":
		valid = q.IdentityType == q.Kind && q.Managed
	case "fortitude-verify":
		if q.IdentityType == "fortitude" && q.Managed && q.Duration == 60 {
			var ch struct {
				ChallengeHex      string `json:"challengeHex"`
				CiphertextB64     string `json:"ciphertextB64"`
				ExpectedAddress   string `json:"expectedAddress"`
				ExpectedDisplayID string `json:"expectedDisplayId"`
			}
			if json.Unmarshal(q.Payload, &ch) == nil {
				chalBytes, err1 := hex.DecodeString(strings.TrimSpace(ch.ChallengeHex))
				ctBytes, err2 := base64.StdEncoding.DecodeString(strings.TrimSpace(ch.CiphertextB64))
				valid = err1 == nil && len(chalBytes) == 32 &&
					err2 == nil && len(ctBytes) == 1088 &&
					strings.HasPrefix(ch.ExpectedAddress, "forts1:") && len(ch.ExpectedAddress) == 1629 &&
					strings.HasPrefix(ch.ExpectedDisplayID, "fort1")
			}
		}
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

// ValidateProxyJump checks a comma-separated OpenSSH ProxyJump chain (up to 4 hops).
func ValidateProxyJump(jump string) error {
	if jump == "" {
		return nil
	}
	if len(jump) > 256 || strings.ContainsAny(jump, "\x00\r\n\t ") {
		return errors.New("invalid proxyJump specification")
	}
	hops := strings.Split(jump, ",")
	if len(hops) > 4 {
		return errors.New("proxyJump supports at most 4 hops")
	}
	for _, hop := range hops {
		if hop == "" {
			return errors.New("empty proxyJump hop")
		}
		rest := hop
		if user, after, ok := strings.Cut(rest, "@"); ok {
			if !sshUserPattern.MatchString(user) {
				return errors.New("invalid proxyJump username")
			}
			rest = after
		}
		host := rest
		if h, p, ok := strings.Cut(rest, ":"); ok {
			port, err := strconv.Atoi(p)
			if err != nil || port < 1 || port > 65535 {
				return errors.New("invalid proxyJump port")
			}
			host = h
		}
		if !sshHostPattern.MatchString(host) {
			return errors.New("invalid proxyJump host")
		}
	}
	return nil
}

// ValidateRequestItem checks a single key entry inside a multi-key bundle request.
func ValidateRequestItem(item RequestItem) error {
	if len(item.Identity) > 80 || len(item.Network) > 80 || strings.ContainsAny(item.Identity+item.Network+item.RoleARN+item.RoleSession+item.ExternalID+item.SSHHost+item.SSHUser+item.ProxyJump, "\x00\r\n") {
		return errors.New("invalid bundle item")
	}
	if len(item.RoleARN) > 512 || len(item.RoleSession) > 64 || len(item.ExternalID) > 1224 {
		return errors.New("invalid bundle STS parameters")
	}
	if item.Kind != "ssh-proxy" && (item.SSHHost != "" || item.SSHPort != 0 || item.SSHUser != "" || item.SSHCommand != "" || item.ProxyJump != "" || item.UseSSHConfig || item.SSHAllowSCP || len(item.SSHForwardTargets) > 0) {
		return errors.New("SSH proxy target fields apply only to ssh-proxy items")
	}
	switch item.Kind {
	case "ssh", "age":
		if item.IdentityType != "ssh" || item.AWSMode != "" || item.RoleARN != "" {
			return errors.New("ssh/age bundle item requires ssh identity type")
		}
	case "ssh-proxy":
		if item.IdentityType != "ssh" || item.AWSMode != "" || item.RoleARN != "" || item.RoleSession != "" || item.ExternalID != "" {
			return errors.New("ssh-proxy bundle item requires ssh identity type")
		}
		if !sshHostPattern.MatchString(item.SSHHost) {
			return errors.New("ssh-proxy requires a valid target sshHost (no wildcards or whitespace)")
		}
		if item.SSHPort < 0 || item.SSHPort > 65535 {
			return errors.New("invalid sshPort")
		}
		if item.SSHUser != "" && !sshUserPattern.MatchString(item.SSHUser) {
			return errors.New("invalid sshUser")
		}
		if len(item.SSHCommand) > 4096 || strings.ContainsRune(item.SSHCommand, '\x00') {
			return errors.New("invalid sshCommand")
		}
		if err := ValidateProxyJump(item.ProxyJump); err != nil {
			return err
		}
		if len(item.SSHForwardTargets) > 16 {
			return errors.New("sshForwardTargets supports at most 16 entries")
		}
		for _, target := range item.SSHForwardTargets {
			if len(target) > 260 || strings.ContainsAny(target, "\x00\r\n\t ") {
				return errors.New("invalid sshForwardTarget")
			}
			host, portStr, err := net.SplitHostPort(target)
			if err != nil {
				return errors.New("sshForwardTargets entries must be host:port")
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port < 1 || port > 65535 {
				return errors.New("invalid sshForwardTargets port")
			}
			if ip := net.ParseIP(host); ip == nil && !sshHostPattern.MatchString(host) {
				return errors.New("invalid sshForwardTargets host")
			}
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
