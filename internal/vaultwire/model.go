package vaultwire

import "time"

type RequestItem struct {
	Kind         string `json:"kind"` // ssh, age, credentials, aws-sts, ssh-proxy
	Identity     string `json:"identity"`
	IdentityType string `json:"identityType"`
	Network      string `json:"network,omitempty"`
	AWSMode      string `json:"awsMode,omitempty"` // "", "sts", "direct"
	RoleARN      string `json:"roleArn,omitempty"`
	RoleSession  string `json:"roleSession,omitempty"`
	ExternalID   string `json:"externalId,omitempty"`
	SSHHost           string   `json:"sshHost,omitempty"`           // target host or decrypting-node ~/.ssh/config alias
	SSHPort           int      `json:"sshPort,omitempty"`           // optional port override (1-65535)
	SSHUser           string   `json:"sshUser,omitempty"`           // optional login user override
	SSHCommand        string   `json:"sshCommand,omitempty"`        // optional exact command restriction
	ProxyJump         string   `json:"proxyJump,omitempty"`         // optional jumphost chain override
	UseSSHConfig      bool     `json:"useSshConfig,omitempty"`      // honor decrypting node ~/.ssh/config & ProxyJump
	SSHAllowSCP       bool     `json:"sshAllowScp,omitempty"`       // explicitly authorize SCP/SFTP file transfer
	SSHForwardTargets []string `json:"sshForwardTargets,omitempty"` // explicit host:port allowlist for SSH port forwarding
}

// Request is immutable and signed by the paired requesting device. A browser
// verifies that signature against its locally encrypted pinned device list.
type Request struct {
	ID           string        `json:"id"`
	DeviceID     string        `json:"deviceId"`
	AgentID      string        `json:"agentId"`
	Session      string        `json:"session"`
	Reason       string        `json:"reason"`
	Kind         string        `json:"kind"` // create, ssh, age, ethereum, bitcoin, lookup, bundle, ...
	Identity     string        `json:"identity"`
	IdentityType string        `json:"identityType"`
	Network      string        `json:"network,omitempty"`
	Payload      []byte        `json:"payload,omitempty"`
	Items        []RequestItem `json:"items,omitempty"`
	RenewOf      string        `json:"renewOf,omitempty"`
	ClientName   string        `json:"clientName,omitempty"`
	Duration     int64         `json:"duration"`
	CreatedAt    time.Time     `json:"createdAt"`
	ExpiresAt    time.Time     `json:"expiresAt"`
	Managed      bool          `json:"managed,omitempty"`
}

// Receiver is signed by the pinned agent, so a relay cannot substitute an
// ephemeral recipient key and receive decrypted key material itself.
type Receiver struct {
	RequestID   string    `json:"requestId"`
	RequestHash string    `json:"requestHash"`
	PublicKey   []byte    `json:"publicKey"`
	ExpiresAt   time.Time `json:"expiresAt"`
}
type ApprovalItem struct {
	Kind         string `json:"kind"`
	Identity     string `json:"identity"`
	IdentityID   string `json:"identityId"`
	IdentityType string `json:"identityType"`
	Network      string `json:"network,omitempty"`
	PublicKey    string `json:"publicKey,omitempty"`
	Secret       []byte `json:"secret"`
	AWSMode      string `json:"awsMode,omitempty"`
	RoleARN      string `json:"roleArn,omitempty"`
	RoleSession  string `json:"roleSession,omitempty"`
	ExternalID   string `json:"externalId,omitempty"`
	SSHHost           string   `json:"sshHost,omitempty"`
	SSHPort           int      `json:"sshPort,omitempty"`
	SSHUser           string   `json:"sshUser,omitempty"`
	SSHCommand        string   `json:"sshCommand,omitempty"`
	ProxyJump         string   `json:"proxyJump,omitempty"`
	UseSSHConfig      bool     `json:"useSshConfig,omitempty"`
	SSHAllowSCP       bool     `json:"sshAllowScp,omitempty"`
	SSHForwardTargets []string `json:"sshForwardTargets,omitempty"`
}

type Approval struct {
	RequestID       string         `json:"requestId"`
	RequestHash     string         `json:"requestHash"`
	ReceiverHash    string         `json:"receiverHash"`
	IdentityID      string         `json:"identityId"`
	IdentityType    string         `json:"identityType"`
	PublicKey       string         `json:"publicKey"`
	Secret          []byte         `json:"secret"`
	Items           []ApprovalItem `json:"items,omitempty"`
	ExpiresAt       time.Time      `json:"expiresAt"`
	RequesterPublic []byte         `json:"requesterPublic,omitempty"`
}

type AuthorizedItem struct {
	Kind         string `json:"kind"`
	Identity     string `json:"identity"`
	IdentityID   string `json:"identityId"`
	IdentityType string `json:"identityType"`
	Network      string `json:"network,omitempty"`
	PublicKey    string `json:"publicKey,omitempty"`
	AWSMode      string `json:"awsMode,omitempty"`
	RoleARN      string `json:"roleArn,omitempty"`
	SSHHost           string   `json:"sshHost,omitempty"`
	SSHPort           int      `json:"sshPort,omitempty"`
	SSHUser           string   `json:"sshUser,omitempty"`
	SSHCommand        string   `json:"sshCommand,omitempty"`
	ProxyJump         string   `json:"proxyJump,omitempty"`
	UseSSHConfig      bool     `json:"useSshConfig,omitempty"`
	SSHAllowSCP       bool     `json:"sshAllowScp,omitempty"`
	SSHForwardTargets []string `json:"sshForwardTargets,omitempty"`
}

// Authorization is public approval metadata. The owner signs the exact routing
// keys and receiver so callers can authenticate a remote agent through a relay.
type Authorization struct {
	RequestID    string           `json:"requestId"`
	RequestHash  string           `json:"requestHash"`
	ReceiverHash string           `json:"receiverHash"`
	AgentPublic  []byte           `json:"agentPublic"`
	PublicKey    string           `json:"publicKey"`
	Items        []AuthorizedItem `json:"items,omitempty"`
	ExpiresAt    time.Time        `json:"expiresAt"`
}

type RPC struct {
	RequestID   string    `json:"requestId"`
	Nonce       string    `json:"nonce"`
	Method      string    `json:"method"`
	Data        []byte    `json:"data,omitempty"`
	ReplyPublic []byte    `json:"replyPublic"`
	ExpiresAt   time.Time `json:"expiresAt"`
}
type RPCResult struct {
	Nonce       string `json:"nonce"`
	RequestHash string `json:"requestHash"`
	Data        []byte `json:"data,omitempty"`
	Error       string `json:"error,omitempty"`
}
type Pairing struct {
	DeviceID       string `json:"deviceId"`
	OwnerID        string `json:"ownerId"`
	OwnerPublic    []byte `json:"ownerPublic"`
	OwnerBoxPublic []byte `json:"ownerBoxPublic"`
	MAC            []byte `json:"mac"`
}
type Response struct {
	RequestID   string    `json:"requestId"`
	RequestHash string    `json:"requestHash"`
	Result      []byte    `json:"result,omitempty"`
	Error       string    `json:"error,omitempty"`
	ExpiresAt   time.Time `json:"expiresAt"`
}
type DeviceDescriptor struct {
	Role      string `json:"role"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	PublicKey []byte `json:"publicKey"`
	BoxPublic []byte `json:"boxPublic"`
}

type HTTPProof struct {
	DeviceID string    `json:"deviceId"`
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	BodyHash string    `json:"bodyHash"`
	Nonce    string    `json:"nonce"`
	At       time.Time `json:"at"`
}
type Enrollment struct {
	Device      DeviceDescriptor `json:"device"`
	PairingHash string           `json:"pairingHash"`
}
type RequestState struct {
	ID               string    `json:"id"`
	OwnerID          string    `json:"ownerId"`
	DeviceID         string    `json:"deviceId"`
	AgentID          string    `json:"agentId"`
	Session          string    `json:"session"`
	Reason           string    `json:"reason"`
	RenewOf          string    `json:"renewOf,omitempty"`
	Status           string    `json:"status"`
	Signed           Signed    `json:"signed"`
	Receiver         *Signed   `json:"receiver,omitempty"`
	Box              *Envelope `json:"box,omitempty"`
	Response         *Signed   `json:"response,omitempty"`
	Authorization    *Signed   `json:"authorization,omitempty"`
	ExpiresAt        time.Time `json:"expiresAt"`
	ApprovalDeadline time.Time `json:"approvalDeadline"`
}

// MCPGrant is signed by the owner's browser approval key during Passkey OAuth 2.1
// consent and verified by the target decrypting node against its pinned OwnerPublic.
// AgentPublic and AgentBoxPublic pin the decrypting node's identity and encryption
// keys so clients can establish zero-MITM end-to-end encryption through central.
type MCPGrant struct {
	TokenID        string    `json:"tokenId"`
	OwnerID        string    `json:"ownerId"`
	ClientID       string    `json:"clientId"`
	ClientName     string    `json:"clientName"`
	AgentID        string    `json:"agentId"`
	AgentPublic    []byte    `json:"agentPublic,omitempty"`
	AgentBoxPublic []byte    `json:"agentBoxPublic,omitempty"`
	Scopes         []string  `json:"scopes"`
	IssuedAt       time.Time `json:"issuedAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

// TunnelFrame carries authenticated MCP control/RPC and proxied SSH stream
// traffic over the outbound WebSocket tunnel from a paired decrypting node to central.
type TunnelFrame struct {
	ID         string  `json:"id,omitempty"`
	Type       string  `json:"type"` // mcp_call, mcp_reply, revoke_token, ping, pong, ssh_open, ssh_opened, ssh_data, ssh_stderr, ssh_resize, ssh_eof, ssh_exit, ssh_close
	TokenID    string  `json:"tokenId,omitempty"`
	Grant      *Signed `json:"grant,omitempty"`
	Payload    []byte  `json:"payload,omitempty"`
	Error      string  `json:"error,omitempty"`
	StatusCode int     `json:"statusCode,omitempty"`
	Cols       int     `json:"cols,omitempty"`
	Rows       int     `json:"rows,omitempty"`
	ExitCode   *int    `json:"exitCode,omitempty"`
}

// SSHStreamOpen is carried in TunnelFrame.Payload for Type="ssh_open".
type SSHStreamOpen struct {
	Session       string `json:"session,omitempty"`
	RequestID     string `json:"requestId,omitempty"`
	Identity      string `json:"identity,omitempty"`
	Host          string `json:"host,omitempty"`
	User          string `json:"user,omitempty"`
	Mode          string `json:"mode,omitempty"` // "exec", "shell", "subsystem", "forward", "tcp", "agent"
	Command       string `json:"command,omitempty"`
	Subsystem     string `json:"subsystem,omitempty"`     // e.g. "sftp"
	ForwardTarget string `json:"forwardTarget,omitempty"` // host:port for mode="forward"
	Term          string `json:"term,omitempty"`
	Cols          int    `json:"cols,omitempty"`
	Rows          int    `json:"rows,omitempty"`
	E2E           bool   `json:"e2e,omitempty"`       // enable client <-> decrypting-node AES-256-GCM E2E encryption
	ClientPub     []byte `json:"clientPub,omitempty"` // client's ephemeral P-256 ECDH public key
}

// E2EInnerFrame is encrypted inside an E2EStream payload so central never sees
// stdout, stderr, stdin, SCP files, forwarded TCP payloads, or terminal control.
type E2EInnerFrame struct {
	Type string `json:"type"` // "data", "stderr", "resize", "eof", "exit", "error", "close"
	Data []byte `json:"data,omitempty"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
	Code *int   `json:"code,omitempty"`
	Err  string `json:"error,omitempty"`
}

// MCPE2ERequest is sealed to the decrypting node's BoxPublic inside vault_e2e_call
// so central never sees the inner MCP tool name, arguments, or credentials.
type MCPE2ERequest struct {
	Nonce       string `json:"nonce"`
	Tool        string `json:"tool"`
	Arguments   []byte `json:"arguments,omitempty"`
	ReplyPublic []byte `json:"replyPublic"`
}

// MCPE2EResponse is signed by the decrypting node's PrivateKey ("mcp-e2e-res")
// and sealed to the caller's ephemeral ReplyPublic key.
type MCPE2EResponse struct {
	Nonce   string `json:"nonce"`
	Result  []byte `json:"result,omitempty"`
	Error   string `json:"error,omitempty"`
	IsError bool   `json:"isError,omitempty"`
}

// BundleCredentialQuery asks a decrypting node for one approved item inside an
// active bundle lease (including optional STS minting for AWS items).
type BundleCredentialQuery struct {
	Identity        string `json:"identity,omitempty"`
	IdentityType    string `json:"identityType,omitempty"`
	Network         string `json:"network,omitempty"`
	AWSMode         string `json:"awsMode,omitempty"` // "", "sts", "direct"
	RoleARN         string `json:"roleArn,omitempty"`
	RoleSession     string `json:"roleSession,omitempty"`
	ExternalID      string `json:"externalId,omitempty"`
	DurationSeconds int64  `json:"durationSeconds,omitempty"`
	Region          string `json:"region,omitempty"`
}

// BundleSSHQuery wraps an SSH agent wire frame for a specific SSH key in a bundle.
type BundleSSHQuery struct {
	Identity string `json:"identity,omitempty"`
	Message  []byte `json:"message"`
}

// BundleAgeQuery wraps an age header for a specific SSH/age key in a bundle.
type BundleAgeQuery struct {
	Identity string `json:"identity,omitempty"`
	Header   []byte `json:"header"`
}
type Invocation struct {
	Provider    string   `json:"provider"`
	ProfileHash string   `json:"profileHash"`
	Command     string   `json:"command"`
	Arguments   []string `json:"arguments"`
	Mode        string   `json:"mode"` // command releases credentials; api retains them
}
