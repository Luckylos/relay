# claude-ingress

Cloudflare Worker front end for Anthropic-compatible HTTPS requests. Every
upstream request leaves through a signed HTTPS relay on a VPS, so the upstream
sees the VPS address rather than Cloudflare's.

```text
Claude Code → Worker → HTTPS relay (VPS) → dynamic HTTPS upstream:443
```

> **Package independence:** this directory is a standalone deployment artifact.
> It carries its own copy of the relay pipeline, signing and target code, so it
> installs, tests, builds and deploys without `codex-ingress/` or the repository
> root present. The Codex Worker carries its own copy; the two are kept
> byte-compatible by `protocol/conformance.py`, which drives both TypeScript
> implementations over the same vectors as the Rust relay.

The relay is the **only** egress path. There is no direct-`fetch()` mode and no
proxy mode: an incomplete relay configuration fails the request instead of
falling back, because a fallback would send traffic from Cloudflare's address
space and defeat the reason the relay exists.

## How this differs from the Codex Worker

Both Workers project the caller's identity; what they project differs:

| | `codex-ingress/` | `claude-ingress/` (this package) |
| --- | --- | --- |
| Caller identity | **Synthesized Codex identity** in headers and `client_metadata`. | **Claude Code profile**, rebuilt from a pinned version. |
| Body | May receive injected `client_metadata` | Forwarded as-is except `metadata.user_id` and the billing attribution block |
| Body ceiling variable | `CODEX_PROXY_MAX_BODY_BYTES` | `CLAUDE_PROXY_MAX_BODY_BYTES` |

Everything else — target parsing, the signed relay envelope, header hygiene,
redirect rewriting, bounded bodies, error mapping, fail-closed relay
configuration — is identical, and is covered by this package's own tests. Both
Workers also deploy with an empty `ALLOWED_UPSTREAM_HOSTS`, so upstream reach is
no longer a difference between them either; see Configuration.

## Claude Code header cloak

The defaults follow the two-request local capture of Claude Code **2.1.357**, entrypoint **sdk-cli**, SDK **0.128.0**, runtime **v26.12.1**, Linux/x64. The allowlisted capture is in [the 2026-12-23 baseline](../docs/baselines/cli-2026-12-23/claude-code.json); the earlier 2.1.325 baseline remains historical.

```text
claude-cli/2.1.357 (external, sdk-cli)
```

UA, the existing Stainless identity fields and API-version headers use the selected profile. `x-app` remains `cli`; Accept, Content-Type, compression and beta processing retain their original logic. Captured values are observations for their scenarios, not a global transport template. See the [CLI capture conditions](../docs/baselines/cli-2026-11-16/README.md).

After the original `messages` JSON-object shaping succeeds, `x-claude-code-session-id` is rebuilt from the same existing identity used for final `metadata.user_id.session_id`. Caller session values are replaced. Non-JSON, malformed JSON, non-objects, unknown endpoints and `count_tokens` retain the old session-header omission. No second body parse or new identity derivation is introduced.

Identity keeps the original SHA256 derivation from identity salt and `x-api-key` (including the original empty-key handling). Metadata merging, scalar extras and length fallback stay unchanged. No credential/target-scoped identity HMAC or session-hint validation is added. Original relay-envelope signing remains required.

The existing attribution block follows the same profile as the headers:

```text
x-anthropic-billing-header: cc_version=2.1.357.<fingerprint>; cc_entrypoint=sdk-cli;
```

The fingerprint uses the original public salt, UTF-16 sampling at offsets 4/7/20 of the first user text, CLI version and SHA256 prefix. For `hi`, the default fingerprint is `ff3`; captures with different input can differ. Attribution keeps its original position, replacement behavior and cache/system handling. `count_tokens` still receives attribution under the original body rules.

Models, stream settings, tools, thinking, cache controls, unknown betas and other business fields retain original processing. Header cloaking adds no route, media, auth, model or tools admission checks. Original allowlist, target, signing, redirect and streaming policy stays in place.

Existing operator variables remain available: `CLAUDE_CLOAK_CLI_VERSION`, `CLAUDE_CLOAK_SDK_VERSION`, `CLAUDE_CLOAK_RUNTIME_VERSION`, `CLAUDE_CLOAK_OS`, `CLAUDE_CLOAK_ARCH`, `CLAUDE_CLOAK_TIMEOUT_SECONDS`, and `CLAUDE_CLOAK_IDENTITY_SALT`. Values are trimmed and blank values fall back. Entrypoint has no environment override, as before. CLI version overrides also update the existing attribution version/fingerprint.

## Request URL

The first path segment is the upstream hostname. The remaining path and query
are preserved, and the upstream scheme is always HTTPS:

```text
https://claude.example.com/api.anthropic.com/v1/messages
→ https://api.anthropic.com/v1/messages
```

A hostname-only target forwards to `/` through the original signed-relay path, subject to the normal target policy.

Rejected with `400 invalid_target`: non-HTTPS schemes, credentials, explicit
ports, IP literals, `localhost`, malformed hostnames, and a first segment that
disagrees with the parsed hostname. IP literals and loopback names are refused
here as well as by the relay's post-DNS SSRF policy — the edge check keeps
requests that must always fail from consuming relay capacity.

## Client authentication

There is no **Worker-specific** credential. The caller's upstream credentials retain the original forwarding rules. The Worker adds no CLI authentication admission; upstream decides whether forwarded credentials are sufficient.

```bash
curl --request POST \
  --url 'https://claude.example.com/api.anthropic.com/v1/messages' \
  --header 'x-api-key: <your own Anthropic key>' \
  --header 'anthropic-version: 2023-06-01' \
  --header 'Content-Type: application/json' \
  --data '{"model":"claude-sonnet-4-6","max_tokens":1024,"stream":true,"messages":[{"role":"user","content":"hi"}],"tools":[]}'
```

The only credential involved is the caller's own `x-api-key`, forwarded
untouched — the cloak rebuilds the client profile around it but never replaces
it. The Worker holds no shared upstream key, so a caller can never spend someone
else's quota.

Two properties are deliberately retained despite the open ingress:

- Every client-supplied relay control header is stripped before egress
  (`src/headers.ts`) — both the current `x-egress-relay-*` prefix and the retired
  `x-codex-relay-*` one — so an open caller still cannot forge the Worker→relay
  envelope or its result attribution. A live relay reads both, so dropping the
  retired prefix from the strip set would reopen the forgery it prevents.
- `ALLOWED_UPSTREAM_HOSTS` can bound *what* an open caller reaches, but the
  deployed value is empty: any public HTTPS host is reachable. That is a
  deliberate operator decision, and it means abuse of this Worker egresses from
  the relay's VPS address and is attributed there. Target *shape* is still
  enforced — HTTPS only, hostname only, no IP literals, no `localhost`.

The rules below apply whenever a list *is* configured; with the allowlist empty
only the redirect row's non-host checks can fire:

| Condition | Status | `type` |
| --- | --- | --- |
| Target host not in `ALLOWED_UPSTREAM_HOSTS` | `400` | `invalid_target` |
| Upstream redirect to a non-allowed host | `502` | `invalid_upstream_redirect` |

A rejected target fails closed before the body is read and before any egress, so
a disallowed request consumes no relay capacity.

## Relay protocol

The Worker signs each request and posts it to the fixed relay endpoint. Method,
target, and business headers travel as control headers, so the relay verifies
the exact bytes that were signed:

```text
POST <EGRESS_RELAY_URL>
x-egress-relay-version      2
x-egress-relay-key-id       <key id>
x-egress-relay-timestamp    <unix seconds>
x-egress-relay-nonce        <base64url, 16 random bytes>
x-egress-relay-method       <business method>
x-egress-relay-target       <base64url absolute https URL>
x-egress-relay-headers      <base64url canonical header block>
x-egress-relay-body-sha256  <base64url SHA-256 of body>
x-egress-relay-signature    <base64url HMAC-SHA256 over the canonical request>
```

The `x-egress-relay-` prefix is the wire protocol's name, shared with the Rust
relay and the Codex ingress. The retired `x-codex-relay-` prefix named the
project's origin rather than the hop, and v1 still uses it: the relay reads both
generations during the migration window, so the old names remain reserved rather
than free.

The canonical request and its encoding are frozen per generation by
language-independent fixtures, so a change on either side that breaks
compatibility fails the other side's tests:

```text
test/fixtures/relay-protocol-v1.json   frozen; the signing domain stays codex-relay-v1
test/fixtures/relay-protocol-v2.json   current; egress-relay-v2
```

Only line 1 of the canonical request — the signing domain — differs between the
two. Everything else is byte-for-byte the same, which is what makes the pair
reviewable as a version bump rather than a protocol rewrite.

The relay verifies the signature, rejects a stale timestamp or a replayed nonce,
re-derives the upstream request from the signed block, and streams the response
back.

### Header hygiene

`x-api-key`, `Content-Type` and the cloak's rebuilt identity headers
(`anthropic-version`, `anthropic-beta`, `user-agent`, `x-app`, `X-Stainless-*`)
are signed and reach the upstream. Three groups never do:

- request hop-by-hop and framing headers (`connection`, `content-length`,
  `host`, `transfer-encoding`, …), which describe a connection the relay does
  not reuse;
- source-revealing headers — **every** `cf-` header by prefix, plus `cdn-loop`,
  `forwarded`, `x-forwarded-*`, `true-client-ip`, `x-real-ip`, … — which would
  hand the upstream the real client IP and defeat the relay. The prefix rule is
  the rule and the named list is documentation: `cf-pseudo-ipv4` reached a real
  upstream through this Worker because it was added to the platform after the
  list was written, and Cloudflare can introduce another at any time;
- anything under either relay control prefix — `x-egress-relay-` and the retired
  `x-codex-relay-` — so a client cannot forge an envelope field or its result
  attribution. With no ingress credential in front of the Worker, this prefix
  rule is the only thing standing between an open caller and a forged relay
  envelope, and it has to cover both generations for as long as any relay reads
  the old names.

## Redirects

The relay does not follow redirects. A 3xx therefore arrives with the upstream's
own `Location`, which the Worker rewrites onto its own dynamic-target route so a
redirect-following client stays on the relay path:

```text
Location: https://target.example/next
→ Location: https://claude.example.com/target.example/next
```

`Location` is resolved against the original target as base, so relative,
root-relative, and protocol-relative forms all work. Query strings survive;
fragments are dropped because they never reach a server.

A `Location` that could not have been requested directly — non-HTTPS, opaque
scheme, credentials, explicit non-default port, invalid hostname, empty, or
containing CR/LF/tab — returns `502 invalid_upstream_redirect`. It is never
passed through, because that would take the client off the relay path.

## Limits and error mapping

| Condition | Status | `type` |
| --- | --- | --- |
| Invalid target path | `400` | `invalid_target` |
| Unreadable request body | `400` | `upstream_error` |
| Body over the limit | `413` | `request_too_large` |
| Relay config missing or malformed | `502` | `relay_unavailable` |
| Relay call failed | `502` | `relay_unavailable` |
| Unsafe upstream `Location` | `502` | `invalid_upstream_redirect` |
| Unexpected projection exception | `502` | `upstream_error` |
| Relay at capacity | `503` | `relay_busy` |
| Upstream timed out | `504` | `upstream_timeout` |

Every response in this table terminates the current Worker attempt. The Worker
does not retry it and never bypasses the relay. A genuine upstream `4xx` or `5xx`
stamped `result=upstream` is returned unchanged and is not logged as a relay
attribution failure. Attribution changes only failure classification and
presentation; it does not turn a failed upstream attempt into a successful one.

Request-body limit: 10 MiB (`CLAUDE_PROXY_MAX_BODY_BYTES`), matching the relay's
own limit. The relay caps responses at 64 MiB and applies a 30-second
response-header timeout.

Client-facing errors are generic by design. Relay hostnames, the signing secret,
and upstream error text never appear in a response body.

Response bodies stream: SSE events reach the client as they arrive, and
`content-encoding` is preserved because neither the Worker nor the relay
decompresses or re-encodes.

Redirect follow-ups use the original ingress behavior. Local tests exercise actual Worker bindings, mocked relay forwarding and the retained body/header rules. Large JSON bodies can exceed the Cloudflare Workers Free CPU allowance even when the request succeeds. Real upstream, paid models and full CLI/transport equivalence have not been validated.

## Configuration

Required:

```text
EGRESS_RELAY_URL      absolute https:// URL ending in /v1/forward
EGRESS_RELAY_KEY_ID   key id the relay resolves to a secret
EGRESS_RELAY_SECRET   Worker secret; HMAC signing key
```

Optional:

```text
ALLOWED_UPSTREAM_HOSTS    comma-separated upstream hostname allowlist
CLAUDE_PROXY_MAX_BODY_BYTES  request body ceiling in bytes
```

The checked-in allowlist default is empty, permitting any public HTTPS host that
passes the original target and relay checks:

```text
ALLOWED_UPSTREAM_HOSTS = ""
```

Integration tests assert the actual local test bindings have an empty allowlist
and exercise the exported Worker with mocked upstream fetches, alongside
synthetic unit cases. Production deployment bindings were not inspected or
changed. Allowlist enforcement remains covered, so re-narrowing is a one-value
operator decision:

```text
ALLOWED_UPSTREAM_HOSTS = "ps.air-outer.com,.anthropic.com"
```

When a list is set it is matched case-insensitively against the exact hostname;
a leading dot (`.anthropic.com`) also matches subdomains, and the parent domain
itself. There are no wildcards, and a suffix entry cannot match a sibling domain
(`.anthropic.com` does not match `evil-anthropic.com`). The same rule is applied
to upstream redirects, so a redirect cannot reach a host a client could not have
requested directly.

Understand what empty costs: this Worker is reachable by anyone and can be
pointed at any public HTTPS host, with egress attributed to the relay's address.
Set a list before sharing the endpoint.

`wrangler.toml` holds only the non-secret URL and key id, so a deploy cannot
silently lose them. The signing secret is set out of band and appears in no
committed file:

```bash
npx wrangler secret put EGRESS_RELAY_SECRET
```

This **must be the same secret the Codex Worker uses**: both sign against the
relay's `w-20260820` key. The shared key means no relay-side change and no
service restart, at the cost that the relay cannot tell the two Workers apart,
so neither can be revoked or rate-limited independently. Splitting them later
means adding a key to the relay's config and restarting it.

## Development

Requirements: Node.js 22+, npm, Wrangler.

```bash
npm ci
npm run check   # tsc --noEmit && vitest run && wrangler deploy --dry-run
```

CI runs the same `npm ci` + `npm run check` gate as its own job, independent of
the Codex Worker's.

## Deployment

```bash
npx wrangler deploy
```

Deployed as `claude-ingress-relay`. `workers_dev` and `preview_urls` are both
`false` so a deploy cannot resurrect a `workers.dev` hostname or preview URL
alongside the dashboard-managed custom domain.

Deploy order matters when relay changes are involved: relay first, then Workers.
A Worker signing against a key the relay does not yet know fails closed.
