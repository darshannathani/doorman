# Deployment

How to run the broker so that a compromised or tricked agent still cannot reach the real secrets.

> **Status.** This is guidance, not something the project enforces or has tested. What is built
> and tested today is listed in the README. `docker-compose.yml` is for local development only
> (Postgres and Redis on localhost) and does not follow this document.

## 1. Agent and broker on two separate machines

Run the agent on one machine and the broker on another. Do not run them as two containers on the
same host.

- A container is not a security boundary on its own. Every container on a host shares the host's
  kernel.
- Kernel vulnerabilities are a real, recurring exploit category (container escapes included).
- A capable AI agent that can run code may find a path through one. The agent is the thing we
  distrust, so it should not share a kernel with the vault, the master key or the audit log.
- If the agent escapes into the same host, it gets the broker's memory, the vault master key and
  the ability to edit the audit log. Everything built in steps 1 to 6 is then moot.
- Two machines (or two VMs on different hosts) means an escape from the agent still lands on a
  machine that holds nothing.

## 2. Keep the control plane and proxy port on a private network

The broker exposes two different things. Keep them apart.

| Surface | Used by | Who may reach it |
| --- | --- | --- |
| Proxy port (the agent's requests, default 8080) | The agent | The agent machine only, over the private network |
| Control plane (revoke, add secrets, policy, audit) | Operators | Operators only, through a VPN or an SSO-protected reverse proxy |
| Postgres, Redis, audit storage | The broker | The broker machine only; never the agent machine |

- Neither surface is exposed to the public internet.
- The agent can reach the proxy port and nothing else on the broker machine. It must not be able
  to reach the control plane, or it could un-revoke itself or edit its own policy.
- Operators reach the control plane through a VPN, or through a reverse proxy that requires SSO.
  Do not publish it on a public address with only a password.
- This is a production hardening best practice, not a project-specific trick.

Today the control plane is only the command line (`npm run cli -- ...`) run on the broker
machine, which has no operator authentication of its own. Until a real control-plane API with
SSO exists, treat shell access to the broker machine as the operator boundary.

## 3. Colocation: put the broker near the agent

Where possible, put the broker and the agent on the same private subnet.

- Agent harnesses run many loops, and each authenticated call is a round trip through the broker.
- On the same subnet you barely notice the broker.
- If every call crosses the world, the latency shows, and it adds up across a long agent run.
- The broker also makes one Redis lookup per request (the revocation check, step 6), so keep
  Redis, and ideally Postgres, on that same subnet too.
- This is a trade-off, not a conflict with section 1: "separate machine" and "same subnet" go
  together. Different machines, one network.

Measure rather than assume: compare a request direct to the service with one through the broker
in your own environment.

## 4. Extra hardening: lock down egress so the broker is the only way out

The broker only protects secrets for traffic that goes through it. Make it the only way out.

- On the agent machine, default-deny all outbound traffic. Allow only the broker's proxy port.
- Without this, a tricked agent can simply skip the proxy and call a service directly.
- Watch DNS. An agent allowed to resolve arbitrary names can leak data through DNS queries. Give
  it an internal resolver, or none, and let the broker resolve names.
- Block the cloud metadata address (169.254.169.254) and other internal ranges from the agent
  machine.
- On the broker machine, allow outbound only to the destination hosts that your secrets are
  bound to (step 3) plus what the broker itself needs. This limits damage if the broker is ever
  abused.
- Test it: from the agent machine, a direct `curl` to an external host must fail, and a call
  through the broker must work.

## Checklist

- [ ] Agent and broker are on different machines (not just different containers)
- [ ] Both on the same private subnet; Redis and Postgres near the broker
- [ ] Agent machine can reach only the broker's proxy port
- [ ] Control plane reachable only through VPN or an SSO reverse proxy
- [ ] Postgres, Redis and the audit log not reachable from the agent machine
- [ ] Agent machine egress is default-deny; DNS handled deliberately
- [ ] Audit log shipped off the broker machine (write-once storage if possible)
- [ ] Master key (`BROKER_MASTER_KEY`) from a secret manager, not a file next to the vault
- [ ] Direct outbound test from the agent machine fails; test through the broker passes

## Not covered yet

- The agent-to-broker hop is plain HTTP (the session token travels in `Proxy-Authorization`). Keep
  it on the private network, or put TLS in front, before using it for anything real.
- HTTPS to services works by the broker terminating TLS with its own CA (README, step 8B). The
  agent machine trusts the CA's public certificate only. Keep `ca.key` on the broker machine,
  never on the agent machine: it can mint a certificate for any site.
- SSRF: the broker will forward to any host that policy allows, including internal addresses it
  can reach. This is another reason for section 4: restrict the broker machine's own egress and
  keep Redis and Postgres unreachable from anything an HTTP request could name.
- High availability, backups, key rotation of the master key.
