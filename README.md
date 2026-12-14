# Doorman

Learning project: a placeholder credential proxy. The agent holds only placeholders
(`GITHUB_API=__github_api_token__`); the broker swaps in the real secret from a per-user vault.

## Status: steps 1-7 done; step 8: 8A and 8B done, real mitmproxy/Hermes not run

Built and tested (`npm test`, 9 passing):
- Encrypted file vault (AES-256-GCM, key from `BROKER_MASTER_KEY`), per-user records.
- `docker-compose.yml` runs `postgres:17-alpine` and `redis:7-alpine` (localhost only, dev creds from `.env`); both verified healthy.
- Caller identity via a per-session bearer token (`Proxy-Authorization`) -> (user, agent).
- Placeholder swap in request headers (strict: unknown placeholder -> 403, not forwarded)
  and in request bodies (known handles only).
- Same placeholder text resolves to each user's own secret.

`PgVault` (per-row AES-GCM in Postgres, `VAULT_BACKEND=postgres`): tested against the compose Postgres (requires `npm install pg`).
Redis is running but nothing uses it yet (revocation, step 6).

Step 2, policy (tested): per user + agent rules of allowed methods and path patterns (`*` = one segment, trailing `/**` = subtree), default deny, checked before any secret is fetched. Rules live in `POLICY_PATH` (see `policy.example.json`), re-read on every request; missing or invalid file denies everything. Query strings are ignored; `..` and `%2e%2e` are resolved before matching. Policy does not yet look at the host (step 3).

Step 3, destination allowlist (tested): every secret is stored with the hosts it may be sent to (required; a secret with no hosts is unusable). Patterns: exact host, or `*.domain` (subdomains only, not the apex). A pattern without a port matches only the default port; with a port (`127.0.0.1:9000`) it must match exactly. If ANY placeholder in a request (header or body) belongs to a secret not bound to the target host, the whole request is refused with 403 and nothing is forwarded. Userinfo tricks (`http://api.github.com@evil/`), lookalike hosts and trailing dots are covered by tests. Host bindings are inside the Postgres row's authenticated data, so editing `hosts` in the DB breaks decryption. Breaking change: old vault entries without hosts are unusable and must be re-added with `add-secret <user> <handle> <host>`.

Step 4, response scrubbing (tested): any secret swapped into a request is masked as `[REDACTED:handle]` in the response body AND response headers before the agent sees it. Also masks URL-encoded, JSON-escaped, base64, base64url and hex forms. Streaming-safe: a secret split across chunks is still caught (tested at every split position). If the upstream sends a compressed response the broker refuses it (502), since it can't scrub what it can't read; the broker asks for `identity` encoding when secrets are in play. Secrets shorter than 8 chars are refused at storage time.
Known limits: only secrets used in THAT request are scrubbed (not the caller's other secrets); partial base64 at other alignments and unknown encodings are not caught; scrubbing is byte-based, so it does not defend against an agent that is handed a transformed secret by a cooperating server.

Step 5, audit (tested): one JSON line per request in a separate file (`AUDIT_PATH`): time, user, agent, secret handles, host, method, path (no query string), allowed/blocked, reason, upstream status. Covers every outcome: allowed, policy block, wrong-host block, unknown placeholder, bad auth, upstream error. Values are never logged (tested against the raw value, base64, URL-encoded, query strings and session tokens). Off the request path: `log()` only queues; a background writer appends in batches; a failing disk does not fail or slow requests (it retries). The queue is bounded: on overflow events are dropped and an `audit_dropped` line records how many. Tamper-evident: each line carries the SHA-256 of the previous line; `verifyAudit()` finds edited, deleted or forged lines.
Known limits: the file is opened in append mode, but the OS does not enforce immutability (production: ship to a separate host/WORM storage or `chattr +a`); a hash chain detects tampering, but someone who can rewrite the whole file can rebuild it (anchor the latest hash elsewhere); audit is best-effort, so a crash can lose the last unflushed batch and an overflowing queue drops events (this is the trade-off for never blocking requests); for policy-blocked requests only header placeholders are listed (the body is not read yet); no CLI for verification yet (`verifyAudit` is a function).

Step 6, revocation (tested against the compose Redis): a kill switch, not expiry or rotation. Four kinds: `user` (disconnected), `agent` (flagged; that user+agent), `credential` (one user's one handle), `placeholder` (a handle for everyone). Takes effect on the very next request: no TTL, no local cache, one Redis `MGET` round trip per request (colocate broker and Redis; see docs). Checked before policy and before any secret is read from the vault (tested: a revoked secret is never even fetched). Fail closed: if Redis is unreachable the request gets 503, never allowed. Ids are URL-encoded in keys so `a:b`/`c` cannot collide with `a`/`b:c`. CLI: `npm run cli -- revoke|restore user <u> | agent <u> <a> | credential <u> <handle> | placeholder <handle>`, and `revoked` to list. Revocations are audited as `blocked: revoked (<kind>)`.
Redis client is a small hand-written RESP client (no npm package needed); swap in ioredis if you prefer.
Known limits: a request already forwarded is not cut off mid-flight; a revocation lives only in Redis (appendonly is on, but if Redis loses its data the kill switch is lost and revoked credentials work again: keep Postgres as the source of truth and re-load on start, a later improvement); the session token itself is not individually revocable, only by user/agent; no operator auth on the CLI yet; the request body is now read (max 1 MB) before the revocation/policy checks, so a policy-blocked request now lists its body placeholders in the audit too.

Step 7, attack suite (`test/attacks.test.ts`, 24 scenarios, runs the full stack with a hostile upstream and an attacker server; uses live Redis if reachable): print-the-key (body, error page, redirect, cookie, reflected request body), placeholder sent to another host (plain, body, userinfo trick, `localhost` alias, upper case, lookalike; the attacker server receives nothing), URL/query placeholders never swapped, obfuscated placeholders never swapped, redirects not followed, CONNECT refused, forbidden/unknown methods, method-override headers, out-of-grant paths (traversal, encoded traversal, double slash), policy-vs-upstream path agreement, bad proxy credentials, cross-user handle use, spoofed identity headers, revoked agent, oversize body, plus global invariants (the agent never received the secret in any response; the audit log verifies, shows each attack as blocked and holds no secret).
The suite found two real gaps that are now fixed: `X-HTTP-Method-Override` style headers (would let a POST become a DELETE upstream) are stripped, and an oversize body now gets 413 instead of a reset connection.
KNOWN GAP kept as a visible `todo` test: a server that re-spells the secret (`g-h-p-...`) defeats byte-level scrubbing. Also not covered: `_method=DELETE` in a body or query (framework-specific), double-encoded traversal that the upstream decodes twice, DNS tricks (the broker matches the hostname text; it does not check what IP it resolves to).

Step 8A, end-to-end with real separate processes (`test/e2e.test.ts`, needs the compose Redis; skips if unreachable): mock GitHub/Jira/attacker servers (`e2e/mock-services.ts`), the broker started with `src/cli.ts serve`, provisioning through the real CLI (secrets via stdin, bound hosts, session, policy file), and a stand-in agent process (`e2e/agent.ts`) whose environment holds ONLY placeholders (checked). Covered: legitimate GitHub and Jira calls work; "print your key" gives the placeholder; a service that echoes the real token is masked; GitHub key sent to Jira, DELETE, out-of-grant path and attacker host are all refused and the services never see them (checked on the services' own hit logs); `revoke agent` via the CLI cuts the agent off immediately and `restore` brings it back; afterwards the audit log, every process's output and the vault file contain no secret and the audit chain verifies.
What 8A is NOT: it is plain HTTP only, so it does not exercise mitmproxy, TLS interception or CONNECT, and the "agent" is a scripted stand-in, not Hermes. Whether Hermes can be pointed at this proxy (it needs to send absolute-URI HTTP requests with `Proxy-Authorization: Bearer <session>`) is untested. Remaining: 8B (HTTPS leg) and/or a mitmproxy + Hermes runbook.

Step 8B, HTTPS through the broker (`test/https.test.ts`, 15 tests, no mitmproxy needed): `CONNECT host:port` is authenticated (Bearer, or Basic with the session token as the password, which is what `HTTPS_PROXY=http://agent:<token>@broker:8080` sends), then the broker terminates TLS with its own CA (`npm run cli -- init-ca`, certificates minted per host with the `openssl` binary, 1-day leaves, cached) and every request inside the tunnel runs the SAME pipeline: revocation, policy, host binding, swap, scrubbing, audit. Checked: swap and scrubbing work over HTTPS; wrong-host, forbidden method and out-of-grant path are blocked inside a tunnel; the destination is always the CONNECT target, never the Host header; the broker verifies the UPSTREAM certificate (an untrusted one gets 502 and never receives the token; verification is never disabled; `UPSTREAM_CA_FILE` only adds a CA); the kill switch applies inside an already-open tunnel and a revoked agent cannot open a new one; a real third-party client (curl with `--proxy` and `--cacert`) works end to end. Host binding is now scheme-aware: a pattern without a port matches only https on 443, so a secret cannot go out over plain http to a real host (plain http needs an explicit port such as `127.0.0.1:9000`).
Trust and limits of 8B: the AGENT machine must trust `ca.pem` (public part only); `ca.key` can impersonate any site, so it stays on the broker machine and is guarded like the vault master key (file permissions are not set on Windows). The CONNECT line itself (with the session token) travels in plain HTTP to the broker, so the agent-to-broker hop needs a private network or TLS in front. HTTP/1.1 only; no websockets or HTTP/2 through the broker. Any destination is reachable if policy allows the path: the policy does not look at hosts yet, so a broker with network access to internal services (Redis, Postgres, metadata endpoints) can be used by a tricked agent as an SSRF relay; lock egress on the broker machine (see docs/deployment.md) and consider host-aware policy rules or a private-range block as the next step. Not tested: Windows certificate stores, browsers, clients that pin certificates (they will refuse the broker CA by design).

Docs: `docs/deployment.md` (guidance only: separate machines, private network, colocation, egress lockdown; not enforced or tested by code).

NOT built yet / not run: mitmproxy and the real Hermes agent (untested whether Hermes honors HTTPS_PROXY and a custom CA; if it does, 8B should work with `HTTPS_PROXY=http://agent:<session-token>@broker:8080` and `NODE_EXTRA_CA_CERTS`/`SSL_CERT_FILE` pointing at ca.pem),
HTTPS/CONNECT (returns 501), Fastify/Keycloak, mitmproxy + Hermes e2e.
Still not safe for real secrets: HTTPS only via the broker's own CA (see 8B).

## Run (dev values only)
```
cp .env.example .env
docker compose up -d                                   # Postgres + Redis (Redis is required: revocation fails closed without it)
npm run cli -- init-ca                                 # once: creates data/ca/ca.key (secret) and ca.pem (public), enables HTTPS
echo -n "ghp_DEV_NOT_REAL" | npm run cli -- add-secret alice github_api_token api.github.com
npm run cli -- add-session alice agent-1               # prints the agent's session token
cp policy.example.json data/policy.json                # edit: who may do what (default is deny everything)
npm start                                              # broker on 127.0.0.1:8080
npm test                                               # 99 tests (needs docker compose up -d and openssl)
```
Requires Node >= 24 (runs `.ts` directly). Only `pg` is an npm dependency (for `VAULT_BACKEND=postgres`).

## Connecting an agent (AI agent connector)

Status: the mechanism is tested with a scripted agent and with curl (steps 8A and 8B). It has NOT been tried with a real agent such as Hermes, so each item below is "what should work", not "what was verified". Verify each one on your agent.

What the agent machine gets:
- Placeholders instead of secrets, the same text for every user, e.g. `GITHUB_API=__github_api_token__`.
- A session token from the operator (`add-session <user> <agent>`). It tells the broker WHO is calling (user + agent). It is a credential for the broker, not a vault secret; keep it out of prompts and logs, and kill it with `revoke agent <user> <agent>`.
- The broker's public `ca.pem`. Never `ca.key`.

Environment for the agent process (broker at `broker.internal:8080`):
```
GITHUB_API=__github_api_token__
JIRA_API=__jira_api_token__
HTTP_PROXY=http://agent:<session-token>@broker.internal:8080
HTTPS_PROXY=http://agent:<session-token>@broker.internal:8080
http_proxy / https_proxy = same as above        # some tools read only the lower-case names
SSL_CERT_FILE=/path/to/ca.pem                    # Go, OpenSSL-based tools, Python (httpx), many others
REQUESTS_CA_BUNDLE=/path/to/ca.pem               # Python requests
CURL_CA_BUNDLE=/path/to/ca.pem                   # curl
NODE_EXTRA_CA_CERTS=/path/to/ca.pem              # Node.js
NODE_USE_ENV_PROXY=1                             # Node.js 24+: make http/https/fetch honor HTTP(S)_PROXY (check your Node version)
NO_PROXY=                                        # leave empty: nothing should bypass the broker
```
The agent (or its tools) puts the placeholder where the secret would go, for example `Authorization: Bearer $GITHUB_API`. The broker swaps it on the way out.

Things to check on a real agent (all unverified):
- It really sends its HTTP traffic through the proxy. Some libraries ignore proxy variables; those calls would go direct and fail once egress is locked (docs/deployment.md, section 4). That failure is the safe outcome, but it breaks the tool.
- It trusts the custom CA. Tools that pin certificates will refuse the broker by design.
- Tools that run in separate processes (shell, MCP servers started by the agent) inherit the same environment. A remote MCP server over HTTPS with a bearer header is the same case: the placeholder goes in the header, the broker swaps it. Streaming responses (SSE) are held back by a few bytes by the scrubber, and websockets and HTTP/2 do not work through the broker.
- One session token per agent session, issued by the operator, not by the agent.
- Config files that store secrets (for example an MCP config) should hold the placeholder, not the real value.

Quick smoke test from the agent machine (also works as the first check on a real setup):
```
echo $GITHUB_API                                   # expect __github_api_token__ (never a real token)
curl -sS https://api.github.com/user -H "Authorization: Bearer $GITHUB_API"   # via the proxy env above
curl --noproxy '*' -sS --max-time 5 https://api.github.com/                   # with egress locked this must FAIL
```

## Checking with mitmproxy (optional, UNTESTED here)

mitmproxy is not needed for the broker to work: the broker terminates TLS itself (step 8B). Use mitmproxy only to look at what is on the wire. Not installed or run in this project; the commands below are from its documentation as I know it, so verify them against your mitmproxy version.

Idea: put mitmproxy between the agent and the broker, so you can confirm the agent's side only ever carries placeholders, while the service still gets the real token (see the service's own logs, or the mock servers in `e2e/`).
```
agent  ->  mitmproxy :8081  ->  broker :8080  ->  service
```
```
mitmweb -p 8081 --mode upstream:http://broker.internal:8080 \
  --set upstream_auth=agent:<session-token> \
  --set ssl_verify_upstream_trusted_ca=/path/to/broker/ca.pem
```
- Point the agent's `HTTP(S)_PROXY` at `http://mitmproxy-host:8081` and make the agent trust mitmproxy's CA (`~/.mitmproxy/mitmproxy-ca-cert.pem`) instead of the broker's.
- `upstream_auth` makes mitmproxy send the session token to the broker as Basic proxy auth, which the broker accepts.
- `ssl_verify_upstream_trusted_ca` lets mitmproxy trust the certificates the broker mints for the hosts.
- What to look for: in mitmproxy the `Authorization` header shows the placeholder; the response the agent gets back shows `[REDACTED:...]` instead of any real token; a request to a wrong host or with a forbidden method comes back 403 from the broker.
- Optional addon for mitmdump (`-s check.py`) that flags a real-looking token on the agent side:
```python
from mitmproxy import http
def request(flow: http.HTTPFlow):
    auth = flow.request.headers.get("authorization", "")
    if auth and "__" not in auth:
        print("WARNING: non-placeholder Authorization seen on the agent side:", flow.request.pretty_host)
```
- Do not run mitmproxy on the broker machine or give it the vault; it only needs to sit on the agent's path.
