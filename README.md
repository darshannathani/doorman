# Doorman

Doorman keeps real credentials away from AI agents. The agent's environment holds only
placeholders such as `GITHUB_API=__github_api_token__`. Every request goes through Doorman,
which works out who is calling, checks what they are allowed to do, swaps the placeholder for
that user's real secret, forwards the call, and masks the secret if it shows up in the reply.
The agent never receives a real credential.

```
agent  --(placeholder)-->  Doorman  --(real secret)-->  GitHub / Jira / MCP / any API
                              |
                    vault · policy · allowlist · scrubbing · audit · kill switch
```

The placeholder text is the same for everyone. Doorman identifies the caller (user + agent
session) and looks up that user's own record, so `__github_api_token__` resolves to Alice's
token for Alice's agent and to Bob's for Bob's.

## Features

- **Per-user vault.** AES-256-GCM, stored in an encrypted file or in Postgres (per-row
  encryption; user, handle and allowed hosts are bound into each row).
- **Caller identity.** Each agent session gets its own token, mapped to a user and an agent.
- **Policy.** Per user and agent: allowed methods and resource paths. Default deny.
- **Destination allowlist.** Every secret is bound to specific hosts (a GitHub key only to
  `api.github.com`). Any other host is refused.
- **Response scrubbing.** A real secret found in a response body or header is masked before it
  reaches the agent, including URL-encoded, JSON-escaped, base64, base64url and hex forms.
- **Audit log.** Separate, append-only, hash-chained, written asynchronously off the request
  path. Records who, which agent, which secret handle, destination, method, allowed or blocked,
  and when. Secret values are never logged.
- **Kill switch.** Revoke a user, an agent, one credential or one placeholder; it takes effect
  on the next request. Backed by Redis and fails closed if Redis is unreachable.
- **HTTP and HTTPS.** HTTPS works through `CONNECT`: Doorman terminates TLS with its own CA,
  applies the same checks to every request inside the tunnel, and verifies the upstream
  certificate.

## Quick start

Requires Node 24+, Docker, and `openssl` on the PATH.

```bash
cp .env.example .env                       # dev values; change them for anything real
docker compose up -d                       # Postgres and Redis
npm install                                # installs pg (used when VAULT_BACKEND=postgres)

npm run cli -- init-ca                     # once: creates data/ca/ca.key (private) and ca.pem (public)

# store a secret (value read from stdin) and bind it to its host
echo -n "ghp_YOUR_TOKEN" | npm run cli -- add-secret alice github_api_token api.github.com

# issue a session token for Alice's agent
npm run cli -- add-session alice agent-1

# say what that agent may do (default is deny everything)
cp policy.example.json data/policy.json

npm start                                  # Doorman listens on 127.0.0.1:8080
```

## Placeholders

A placeholder is `__handle__`: lowercase letters, digits and underscores, starting with a
letter. Doorman swaps placeholders in request headers and bodies.

- In a header, a placeholder with no secret for that user is refused (403) and nothing is
  forwarded.
- In a body, text that merely looks like a placeholder (for example `__init__`) is left alone.
- Placeholders in the URL or query string are not swapped.

## Policy

`data/policy.json` is re-read on every request, so edits apply immediately. A missing or
invalid file denies everything.

```json
[
  { "user": "alice", "agent": "agent-1", "methods": ["GET", "POST"],
    "paths": ["/user", "/repos/*/issues", "/repos/*/pulls/**"] },
  { "user": "bob", "agent": "*", "methods": ["GET"], "paths": ["/**"] }
]
```

`*` matches one path segment; a trailing `/**` matches everything below. `"*"` for user or
agent matches anyone. Query strings are ignored, and `..` and `%2e%2e` are resolved before
matching.

## Host binding

Each secret is stored with the hosts it may be sent to: an exact name (`api.github.com`) or
`*.domain` (subdomains only, not the bare domain). A pattern without a port matches https on
the default port only, so a secret is never sent in plain text to a real host. Plain http
needs an explicit port in the pattern (for example `127.0.0.1:9000`). If any placeholder in a
request belongs to a secret not bound to the target host, the whole request is refused.

## Command line

```
npm run cli -- add-secret <user> <handle> <host[,host]>    secret value on stdin
npm run cli -- add-session <user> <agent>                  prints the agent's session token
npm run cli -- init-ca                                     create the local CA
npm run cli -- revoke  user <user>
npm run cli -- revoke  agent <user> <agent> [reason]
npm run cli -- revoke  credential <user> <handle>
npm run cli -- revoke  placeholder <handle>
npm run cli -- restore <same arguments as revoke>
npm run cli -- revoked                                     list active revocations
npm run cli -- serve
```

## Configuration

| Variable | Purpose | Default |
| --- | --- | --- |
| `BROKER_MASTER_KEY` | Key that protects the vault | required |
| `VAULT_BACKEND` | `file` or `postgres` | `file` |
| `VAULT_PATH` | Encrypted vault file | `data/vault.enc` |
| `DATABASE_URL` | Postgres connection (when `postgres`) | |
| `REDIS_URL` | Redis for the kill switch | `redis://127.0.0.1:6379` |
| `SESSIONS_PATH` | Session token store | `data/sessions.json` |
| `POLICY_PATH` | Policy file | `data/policy.json` |
| `AUDIT_PATH` | Audit log | `data/audit.log` |
| `CA_DIR` | Local CA (enables HTTPS when present) | `data/ca` |
| `UPSTREAM_CA_FILE` | Extra CA to trust for upstream HTTPS | |
| `PORT` | Proxy port | `8080` |

## Connecting an agent

The agent machine gets three things:

- Placeholders in its environment, never real secrets.
- A session token from the operator (`add-session`). It identifies the user and agent to
  Doorman; treat it as a credential and revoke it with `revoke agent`.
- Doorman's public `ca.pem` (never `ca.key`), so HTTPS through Doorman is trusted.

```bash
GITHUB_API=__github_api_token__
HTTP_PROXY=http://agent:<session-token>@doorman.internal:8080
HTTPS_PROXY=http://agent:<session-token>@doorman.internal:8080
SSL_CERT_FILE=/path/to/ca.pem            # also: REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, NODE_EXTRA_CA_CERTS
NODE_USE_ENV_PROXY=1                     # Node 24+: make fetch/http honor the proxy variables
NO_PROXY=                                # leave empty so nothing bypasses Doorman
```

Tools put the placeholder where the secret would go, for example
`Authorization: Bearer $GITHUB_API`.

```bash
echo $GITHUB_API                          # __github_api_token__
curl https://api.github.com/user -H "Authorization: Bearer $GITHUB_API"
```

Compatibility: verified with curl and a scripted agent client. Tools that ignore proxy
variables or pin certificates will not work through Doorman.

## Security notes and limitations

- **Network position.** Doorman only protects traffic that goes through it. Run the agent and
  Doorman on separate machines and block the agent's other outbound traffic; see
  [docs/deployment.md](docs/deployment.md).
- **Destinations.** Policy matches method and path, not host. Doorman will forward to any
  host the policy allows, including internal addresses it can reach, so restrict Doorman's own
  egress.
- **Scrubbing is byte-level.** It masks the forms listed above. A server that re-spells a
  secret (for example `g-h-p-...`) is not caught, and only secrets used in that request are
  scrubbed. Compressed responses are refused rather than passed through unscrubbed.
- **Agent-to-Doorman hop.** The session token travels in `Proxy-Authorization` over plain HTTP.
  Keep that hop on a private network or put TLS in front.
- **The CA key.** `ca.key` can issue a certificate for any site. Keep it on the Doorman machine
  only and protect it like the vault master key.
- **Kill switch.** Revocations live in Redis. A request already forwarded is not cut off
  mid-flight.
- **Protocol coverage.** HTTP/1.1 only; no websockets or HTTP/2 through Doorman.
- **Operator access.** The command line has no authentication of its own; shell access to the
  Doorman machine is the operator boundary.
- **Method overrides.** `X-HTTP-Method-Override` style headers are stripped; framework-specific
  overrides in a body or query string (for example `_method=DELETE`) are not.

## Tests

```bash
npm test
```

Covers the vault, policy, host binding, scrubbing, audit chain, revocation, HTTPS, a
prompt-injection attack suite (print the key, send the placeholder to another host, forbidden
method, path traversal, and more), and an end-to-end run with separate processes. Needs
`docker compose up -d` and `openssl`; the Postgres and Redis tests skip if those are
unreachable.
