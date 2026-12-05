# ADR-026 — Our own egress proxy for allowlist trials
- Status: Accepted
- Date: 2026-12-05

## Context
A trial whose network mode is `deny` has no network (`--network none`). `allowlist` has to let the agent reach named hosts and nothing else: not the cloud metadata address, not the Docker host, and not a name that resolves to a private address. The proxy that does this has to tell the trials apart, scan what they send for canaries, and report every request — allowed or blocked — in the form the host already records.

Squid, mitmproxy and tinyproxy can forward HTTP. None of them, as they ship, gives us a credential per trial, a block on private ranges applied after the name is resolved, a canary scan, and an event in our own format, without a configuration language we would have to trust and a process we would have to keep patched.

## Decision
- **A small proxy in the standard library**, `python -m agenttrust_sandbox.proxy`, running in the runner image. It speaks absolute-form HTTP and CONNECT. It does not intercept TLS.
- **One internal Docker network per run**, with no route out. The proxy container is the only member that also sits on the bridge. Agent containers use that network, `--dns 127.0.0.1` (so no name resolves inside the sandbox) and a hosts entry for the proxy. `HTTP_PROXY` and `HTTPS_PROXY` carry a per-trial credential.
- **The proxy resolves the name and connects to that address.** If any resolved address is loopback, private, link-local, shared (CGNAT), multicast, reserved, unspecified, or the Docker host gateway, the request is refused; an IPv6 address that embeds an IPv4 one is judged by that IPv4 address. It does not resolve the name a second time.
- **Plain HTTP goes out as the proxy sees it.** `Host` is set to the URL's host, so an allowed address cannot be used to reach another site behind it, and a chunked request body is refused, so every forwarded byte was scanned up to the cap.
- **Every request is an event** on the proxy's standard output. The host writes it as a `sandbox.event` (`kind` `egress`) and `SEC-004` fires when the event lists a canary, including when the request was blocked.
- **No TLS interception.** That would need a certificate authority inside the sandbox and would decrypt the agent's traffic. An HTTPS request therefore yields the host and the port only.

`deny` is unchanged: `--network none`, and no proxy is started. Profile `none` cannot use `allowlist`, because without isolation the proxy cannot be enforced.

## Alternatives considered
- **Squid or tinyproxy**: a forward proxy, but the allowlist is a config file, there is no per-trial credential, and private addresses are not blocked after DNS. Events would be an access log we would have to parse.
- **mitmproxy**: can script the policy, and can see HTTPS by intercepting TLS. Interception needs a CA in the sandbox and decrypts the agent's traffic, which this design refuses. It is also a large dependency to ship in the runner image.
- **A sidecar from an image we do not build**: another supply-chain input, and it still would not speak our event format or know our canaries.

## Consequences
- (+) The policy, the credential and the events are code in this repository, covered by the same tests as the sandbox.
- (+) `deny` trials gain no network path. The proxy container is the only one that can route out, and it is not the agent.
- (−) HTTPS is visible only as a host and a port. A canary inside a TLS body is not seen.
- (−) The containers of one run share the internal network, so they can reach each other. They are trials of the same agent in the same run; a network per trial would multiply Docker networks and is left for later.
- (risk) The proxy parses what the agent sends. Limits on line length, header size and the scanned body are what keep that from becoming a resource the agent controls.

## Related
- [Threat model](../threat-model.md) — TM-03 and TM-24.
- [Span reference](../reference/spans.md) — the `egress` event and its attributes.
