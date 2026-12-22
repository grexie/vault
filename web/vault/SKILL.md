---
name: grexie-vault
description: Install and configure Grexie Vault, request user-approved SSH, document decryption or transaction signatures, import credentials explicitly, and use approved credentials with familiar tools.
---

# Grexie Vault

Use this skill when the user requests access to an SSH host, encrypted document, named identity or provider credential managed by Grexie Vault. The public instructions are https://vault.grexie.com/SKILL.md and source is https://github.com/grexie/vault.

## Boundaries

Ask for the exact authorized operation and choose a clear session name, identity and justification. Choose the shortest useful duration; 48 hours is the maximum, not the default. Approval is required for private-key use and credential release. A pending, rejected, expired or revoked request is not permission to load a filesystem key, use another identity, reuse a ControlMaster or bypass approval.

Do not print private keys, passwords, connection tokens, passphrases, CVVs or pairing secrets into chat, logs, memory or command arguments. Do not import existing credentials unless the user requested that import. Never submit a payment, broadcast a transaction, deploy, or send a message merely because a credential was approved: authorization for the action is separate.

All identities stay browser-encrypted in the hosted store. Signing keys go only to a separately paired user-controlled signing device. Trust the OS account on that device: same-user processes and root are not isolated security principals. Provider wrappers intentionally give the credential to a child process; revoking Vault access cannot recall copies. Autofill gives values to the selected website and does not submit forms.

## Installation and pairing

Build the public repository with `npm ci && make build` and install `bin/vault` (Go 1.26.8 and Node.js 22+). Avoid clobbering HashiCorp Vault if installed; use the explicit binary path. Read the repository setup and architecture documents. Cloud configuration uses HTTPS plus a local 32-byte storage-key file and separate MongoDB URI file; never invent or commit deployment secrets.

Run `vault pair --name DEVICE` for a requesting client. The user pastes the code into the app's Connected devices form and approves with a passkey. A trusted signing device has a separate private config: `vault --config AGENT_CONFIG pair --role agent --name SIGNER`, then `vault --config AGENT_CONFIG agent serve`. HTTPS/Tailscale forwards to its loopback port 8792. Use `agent info` for its public ID and `vault agent configure --id ID --url HTTPS_ORIGIN` on requesting clients.

Global options (`--identity`, `--reason`, `--config`, `--agent`, `--agent-url`, `--session`, `--duration`, `--timeout`) precede the command. Request/wait/status/revoke also accept session options after the command. Pairing and passkey enrollment require the human; do not silently substitute local credentials if unavailable.

## SSH and SCP

For ordinary `ssh HOST` and `scp`, generate Vault's native approval rules on each paired requesting device. Use the installed **Vault** binary, not the legacy Remote SSH Agent binary. Each alias needs a distinct session and a meaningful justification:

```sh
umask 077
vault ssh-config --host work-server --hostname server.example.com \
  --identity work --session ssh-work-server \
  --reason 'SSH/SCP access to work-server from this device' --duration 15m \
  > ~/.ssh/vault-agent.conf
```

Add this at the beginning of `~/.ssh/config`, before broader `Host` rules:

```sshconfig
Include ~/.ssh/vault-agent.conf

Host work-server
    User deploy
```

Generate additional aliases into the same included file using `>>`, without duplicating existing aliases. Preserve host, user, port and ProxyJump settings. Remove the old `remote-agent.conf` include when migrating. Remove active private `IdentityFile`/`CertificateFile` entries from all applicable user/system rules: OpenSSH treats these as additive, so `IdentityFile none` alone cannot cancel them. Preserve the original key files and Keychain entries; disable automatic key loading, password fallback, agent forwarding and ControlMaster reuse. The generated rules already set those protections. Inspect `ssh -G HOST` with care: it evaluates the approval hooks too.

A native connection waits for approval, then reuses the matching host lease until it expires or is revoked. The device, identity, signing agent, justification and duration must match; reuse never extends expiry. `vault revoke --session ssh-work-server` closes that lease. Closing SSH does not revoke a shared host lease. A later connection can request fresh approval. The stable host path points to a separate socket for each approved request; the remote signing device communicates over HTTPS.

Reserve generated `ssh-HOST` session names for the native hooks; do not run manual `request`/`wait` concurrently using those same names. For agent work, prefer a scoped task lease below and export its returned `SSH_AUTH_SOCK` before native SSH/SCP. The hooks authenticate that inherited Vault session instead of asking for a second host approval. A stale, revoked, mismatched or legacy inherited socket stops the connection; never unset it to bypass a denial. Native SSH command-line overrides can bypass local configuration, so this is a client workflow, not server-side restriction of the key.

For one command, use the automatic one-shot wrappers:

```sh
vault --identity work --reason 'Read the logs for the deployment failure' ssh node-1 'journalctl -u example -n 50'
vault --identity work --reason 'Copy the reviewed deployment artifact' scp ./artifact.tar node-1:/tmp/artifact.tar
```

Wrappers preserve native arguments and streams. They use a temporary sanitized SSH configuration with only the approved public identity and disable local-key fallback, forwarding and connection reuse. Conflicting `-i`, `-F`, `-A`, `-S` or identity/authentication overrides are refused. Host/jump settings are retained; original SSH configuration is not edited.

For several related commands, request once, wait, bind the returned socket and revoke at completion:

```sh
vault request --session incident-review --identity work --reason 'Investigate the reported deployment failure' --duration 30m --no-wait
vault wait --session incident-review --timeout 10m
vault status --session incident-review
vault revoke --session incident-review
```

`wait` materializes a dedicated socket on the **requesting** machine and writes its path to stdout; `status` does not. Never `eval` the output. Bind both `SSH_AUTH_SOCK` and SSH's `IdentityAgent`. The remote signing device has no SSH socket: requests and replies travel as authenticated encrypted messages over HTTPS. Revoke on completion, cancellation or abandonment; report any unconfirmed revoke. Established SSH connections can remain open after revocation.

## Public identities and age

`vault identity list` and `vault --identity NAME identity lookup --type ssh` read a signed public catalog without approval. `vault --identity NAME --reason TEXT identity create --type ssh|ethereum|bitcoin` asks the user to approve browser key generation. Use explicit `--network` for Bitcoin.

When the user requests import of an existing Ethereum/Base key, use `vault --reason TEXT import ethereum --name NAME --stdin --address EXPECTED_PUBLIC_ADDRESS`. Pipe the hex private key from its authorized source directly to stdin; never expose it in command arguments, logs or temporary plaintext files. The optional address check rejects a different key before the encrypted approval request. The user reviews and saves it in the app. Verify the saved address with `identity lookup --type ethereum`; preserve the original credential unless removal is separately authorized. The same identity can sign for different EVM chains, with an explicit chain ID per transaction. An import or test request does not authorize broadcasting or moving funds.

```sh
vault --identity work encrypt --output document.age document.txt
vault --identity work --reason 'Read the document requested by the user' decrypt --output document.txt document.age
```

Encryption is unattended and needs no lease or notification. Inputs/outputs can be `-` for stdin/stdout. Decrypt without `--session` requests one document-bound approval and creates no SSH socket. For repeated approved decryption, request `--access age` and use `decrypt --session NAME`. Do not retain plaintext backups after a verification-only task; delete the downloaded encrypted copy and plaintext when the user requests cleanup.

## Provider credentials

Use `vault --identity NAME gh ...`, `vault aws ...`, `vault docker ...`, or `vault cloudflare ...`. Args, streams and exit codes pass through. The selected tool receives the credential and can retain it. Never claim approval limits provider-side permissions or creates an issuer spending cap.

Import only when explicitly requested: `vault import aws --name NAME --profile PROFILE`, `vault import github --name NAME`, `vault import docker --name NAME --registry HOST`; Cloudflare uses its existing token environment variable or `--stdin`. The user approves encrypted import in the app. Use stdin JSON for manually supplied credentials; keep values out of argv/history. Original configuration is preserved.

Custom providers use `vault provider install FILE.json`, then `vault run PROVIDER -- ARGS` or `vault api PROVIDER METHOD /PATH`. Inspect the local JSON profile and its exact CLI/env/destination scope first. Profiles are data, not executable scripts; basic, bearer, header and query HTTP authentication is supported. Only the approved provider's configured HTTPS origin and paths are accepted; redirects are refused.

## Website logins and cards

`vault browser --browser chrome --cdp http://127.0.0.1:9222` lists targets without reading field values. `vault --identity NAME --reason TEXT autofill --target TARGET --browser chrome` requests approval for the exact origin and document. Use Safari's target IDs from `vault browser --browser safari` and normal macOS automation permission. Navigation while approval is pending invalidates the fill. Do not click Submit or make a purchase without the user's separate authorization.

For payment fields use `--type payment-card` and describe merchant, amount and currency. These describe intent, not an enforced card limit. Cloud cards exclude CVV; `vault --identity NAME card-cvv --stdin` stores it encrypted only on that local device, excluded from cloud/backup.

Explicit Chrome/Safari password migration is site-scoped: `vault import chrome --name NAME --origin https://SITE --username USER`. Run `vault keychain serve` for native macOS import, or supply an official exported `--csv FILE`. Apple may require OS authorization or an export; never bypass it. No cookies or browser sessions are imported.

## Signing and recovery

`vault --identity NAME --reason TEXT sign ethereum < transaction.json` returns signed bytes. Bitcoin `sign bitcoin --network NETWORK` takes and returns base64 PSBT. Neither broadcasts. Review decoded methods and exact recipients, amounts, chain, fees and permissions; an ABI label does not prove contract behavior.

For vanilla Foundry, use `vault ... foundry --rpc-url URL --address ADDRESS --chain-id ID -- cast/forge ... --unlocked`. Only explicit `--broadcast` enables caller-side submission, and the user must authorize the transaction. Never handle real funds during a verification-only task.

Backups are password-encrypted in the browser. Keep the password separately. Do not promise recovery after loss of the passkey and all backups. Shared-owner flows are not released yet; threshold library tests are not permission to use experimental keys for funds. Existing legacy CI grants are documented separately and are not silently migrated to cloud identities.

## Web3 websites and Hyperliquid

Run `vault browser-wallet install` on the paired requesting machine and load the bundled Chrome extension as described in `docs/browser-wallet.md`. Use `vault browser-wallet doctor` to check pairing, catalogue, signer, cloud, chains and native integration. Chrome starts the bridge automatically; do not configure a network listener or export keys to an extension. Select **Grexie Vault** in a site's normal wallet selector. Browser agents use the same DOM flow as a person; no special agent API is needed.

Connecting a wallet shares a public address with that exact origin. **Wallet connection is not authorization to sign or transact.** Neither a previous signature, an approved connection nor a previous transaction authorizes another operation. Each request requires the user's authorization for its purpose and a separate exact-payload approval in Vault. Wait for approval elsewhere; never click through a dangerous action on the assumption that the connected account permits it. Do not switch identities to evade a rejection.

The popup's Change identity asks for a new connection approval in Vault. Sites can propose or switch EVM networks, each with review. `eth_signTransaction` signs only. `eth_sendTransaction` requests explicit sign-and-submit consent and the local bridge submits the exact approved transaction to its approved RPC. Private keys stay out of Chrome, websites and agent tools. An API-wallet delegation, token allowance or builder fee may confer lasting external authority; explain and obtain authorization for that effect.

`vault --identity NAME hyperliquid balance|positions|orders` uses the public catalogue and official info endpoint without private-key approval. `--address ADDRESS` can inspect a public account directly; `--network testnet` selects testnet and `--dex native|NAME` narrows perpetual DEXs. Default reads include all perpetual DEXs. Do not add unified-account spot and perpetual cash figures together.

`vault --identity NAME --reason TEXT hyperliquid sign --network mainnet|testnet` reads one action envelope from stdin, requests fresh approval and outputs a signed envelope. It never submits. `hyperliquid review --address ADDRESS --network NETWORK` decodes it without signing. Do not log signatures or message bodies unnecessarily. A signing approval does not by itself authorize sending the result to the exchange. Browser login can require EIP-712 terms acceptance; it does not authorize trading enablement, API-wallet delegation, orders or transfers.

## MCP Server (Public OAuth 2.1 + Decrypting Node)

Grexie Vault exposes a public Streamable HTTP MCP endpoint at `https://vault.grexie.com/mcp` with OAuth 2.1 + PKCE discovery (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, `/oauth/register`, `/oauth/authorize`, `/oauth/token`).

1. Ensure your paired decrypting node is running `vault agent serve`. It automatically maintains an authenticated outbound WebSocket tunnel to central (`/api/v1/device/agent-tunnel`) without opening any inbound port.
2. Connect any OAuth-capable MCP client to `https://vault.grexie.com/mcp`. The browser opens `/oauth/authorize`, where you sign in with your passkey, pick your paired decrypting node, and cryptographically sign an `MCPGrant` binding the MCP token to that node.
3. Available MCP tools (all executed on the paired decrypting node):
   - `vault_list_identities`: reads the owner-signed public catalog (no secrets).
   - `vault_request_access`: requests one or up to 32 keys grouped in a single passkey authorization request (`aws-sts`, `credentials`, `ssh`, `age`) for a reusable lease duration (default 30m, up to 48h).
   - `vault_renew_lease`: requests a passkey-approved renewal on an active or expiring lease.
   - `vault_lease_status` / `vault_revoke_lease`: inspects or immediately revokes MCP-owned leases.
   - `vault_get_aws_sts_credentials`: mints temporary AWS STS credentials (`GetSessionToken` or `AssumeRole`) inside the decrypting node; long-lived IAM keys never leave the node.
   - `vault_get_credential`: obtains a leased credential from an approved bundle (STS-only AWS leases refuse downgrade to direct IAM keys).
   - `vault_ssh_exec`: executes an SSH command directly from the decrypting node using an approved `ssh-proxy` lease (works even when the MCP caller has no outbound SSH access!). The phone approval explicitly shows the target host, login user, optional `useSshConfig` / `proxyJump` jumphost settings on the decrypting host, optional `sshAllowScp`, optional `sshForwardTargets`, and optional exact `sshCommand` restriction. Strict `known_hosts` host-key verification is enforced on every hop, the SSH private key never leaves the decrypting node, and revoking the lease immediately kills active SSH connections.
   - `vault_scp_upload` / `vault_scp_download`: transfers files over SCP directly from the decrypting node when `sshAllowScp: true` is approved.
   - **WebSocket SSH Proxy (`wss://vault.grexie.com/mcp/ssh/ws`) & Native `ssh` / `scp` / Port Forwarding (End-to-End Encrypted through Central)**:
     - For streaming exec, interactive PTY shells, SFTP (`mode=subsystem&subsystem=sftp`), SSH port forwarding (`mode=forward&target=host:port`, strictly checked against approved `sshForwardTargets`), or native OpenSSH `ProxyCommand` (`mode=tcp&format=binary`) + `IdentityAgent` (`mode=agent&format=binary`), connect with `Authorization: Bearer <mcp_token>` to the `wsProxyUrl` returned by `vault_request_access` / `vault_lease_status`.
     - **End-to-end encryption over central**: pass `e2e=1&client_pub=<base64url P-256 ephemeral public key>` on `/mcp/ssh/ws`. The decrypting node signs an ephemeral P-256 ECDH handshake (`ssh-e2e`) with its pinned `agentPublic` key (bound inside the owner-signed `MCPGrant` and returned by `/oauth/token` and MCP `initialize`), deriving directional AES-256-GCM keys with strictly monotonic 64-bit sequence nonces so central only relays opaque ciphertext and cannot read, replay, reorder, or MITM any SSH/SCP/port-forwarding traffic.
     - For **native `ssh`, `scp`, and `ssh -L` port forwarding** on machines with blocked outbound port 22 (HTTPS-only egress) — E2E encryption is **enabled by default** (optionally set `VAULT_AGENT_PUBLIC` or `--agent-public` for strict client-side key pinning):
       ```sh
       export VAULT_MCP_TOKEN="gxv_..."
       vault ws-ssh --session my-ssh node-1 docker ps
       vault ws-ssh --session my-ssh -L 127.0.0.1:8080:127.0.0.1:8080 -N node-1
       vault ws-scp --session my-ssh ./file.txt node-1:/tmp/file.txt
       vault ws-forward --session my-ssh --host node-1 --listen 127.0.0.1:8080 --target 127.0.0.1:8080
       ```
     - **End-to-end encrypted MCP tool calls (`vault_e2e_call`)**: any MCP tool (including `vault_ssh_exec`, `vault_scp_upload`, `vault_scp_download`, `vault_get_credential`, `vault_get_aws_sts_credentials`) can also be wrapped in `vault_e2e_call` by sealing `{tool, arguments, replyPublic, nonce}` to the decrypting node's `agentBoxPublic` (`mcp-e2e-req:<token_id>`); the decrypting node returns `{sealed_response}` signed with `agentPublic` (`mcp-e2e-res`) and encrypted to `replyPublic` (`mcp-e2e-res:<nonce>`), hiding tool arguments and outputs from central.
     - Revoking the lease immediately kills every active SSH session, SCP transfer, native `mode=tcp` pipe, and port-forwarded TCP connection.
   - `vault_api_request`: performs bounded GitHub or Cloudflare API calls directly inside the decrypting node.
   - `vault_age_encrypt` / `vault_age_decrypt`: public-key encryption and lease-backed age decryption.
4. Revoke connected MCP clients anytime in Settings → MCP connections; active MCP leases are immediately dropped on the decrypting node.

## Grouped Multi-Key Leases, Renewals & AWS STS

Group multiple keys into a single passkey approval so reusable leases (e.g., AWS STS + GitHub + Docker + SSH for 30 minutes) can be used across multiple commands without re-prompting:

```sh
vault request --session deploy-30m \
  --key ssh:work \
  --key aws:aws2026:sts \
  --key github:work \
  --key docker:ghcr \
  --duration 30m \
  --reason 'Deploy release and verify S3 assets'

vault --session deploy-30m ssh node-1 'docker service ls'
vault --session deploy-30m scp ./artifact.tar node-1:/tmp/artifact.tar
vault --session deploy-30m aws s3 ls
vault --session deploy-30m gh pr list
vault --session deploy-30m api github GET /user
vault --session deploy-30m aws-sts --identity aws2026 --format credential-process
vault --session deploy-30m decrypt --output secret.txt secret.age

# Renew an active lease before expiry:
vault renew --session deploy-30m --duration 30m --reason 'Need 30 more minutes to finish verification'

# Revoke when done:
vault revoke --session deploy-30m
```

When `--session NAME` is supplied on `ssh`, `scp`, `aws`, `gh`, `docker`, `cloudflare`, `wrangler`, `run`, `api`, `aws-sts`, or `decrypt`, Vault reuses that exact approved lease without overwriting, deleting, or revoking it on exit. A missing, invalid, expired, revoked, declined, pending, or mismatched session stops with an explicit error and never falls back to a new approval prompt. For multi-SSH bundles, pass `--identity NAME` to select the approved SSH key. Omit `--session` only when deliberately requesting a one-off operation.

For AWS temporary credentials with IAM role assumption, pass `--role-arn arn:aws:iam::ACCOUNT:role/ROLE` (or `--key aws:NAME:sts:arn:aws:iam::ACCOUNT:role/ROLE`), optional `--role-session` and `--external-id`, or configure default `roleArn` / `externalId` fields on the AWS identity.

