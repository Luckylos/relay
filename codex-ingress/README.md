# codex-ingress

Cloudflare Worker front end for Codex-compatible HTTPS requests. Every upstream
request leaves through a signed HTTPS relay on a VPS, so the upstream sees the
VPS address rather than Cloudflare's.

```text
client → Worker → HTTPS relay (VPS) → dynamic HTTPS upstream:443
```

> **Default profile** · Codex interactive TUI 0.180.0. See [identity and metadata rules](#codex-header-identity-cloaking).
> The relay is a separate Rust service (`codex-https-relay`).
>
> **Package independence:** this directory is a standalone deployment
> artifact. It carries its own copy of the relay pipeline, signing and target
> code, so it installs, tests, builds and deploys without `claude-ingress/` or
> the repository root present. The Claude Worker carries its own copy; the two
> are kept byte-compatible by `protocol/conformance.py`, which drives both
> TypeScript implementations over the same vectors as the Rust relay.
> End-to-end validation against a deployed relay and a real upstream is still
> outstanding — see *Verification status*.

The relay is the **only** egress path. There is no direct-`fetch()` mode and no
proxy mode: an incomplete relay configuration fails the request instead of
falling back, because a fallback would send traffic from Cloudflare's address
space and defeat the reason the relay exists.

## Request URL

The first path segment is the upstream hostname. The remaining path and query
are preserved, and the upstream scheme is always HTTPS:

```text
https://worker.example.com/api.openai.com/v1/responses
→ https://api.openai.com/v1/responses
```

A hostname-only target forwards to `/` through the original signed-relay path, subject to the normal target policy.

Rejected with `400 invalid_target`: non-HTTPS schemes, credentials, explicit
ports, IP literals, `localhost`, malformed hostnames, and a first segment that
disagrees with the parsed hostname. IP literals and loopback names are refused
here as well as by the relay's post-DNS SSRF policy — the edge check keeps
requests that must always fail from consuming relay capacity.

Which upstreams are reachable is governed by the optional
`ALLOWED_UPSTREAM_HOSTS` variable (see Configuration). **The deployed value is
empty by decision**, so any public HTTPS hostname is reachable and the relay's
DNS-time address policy is the only thing preventing private-range egress.

## Client authentication

There is no **Worker-specific** credential. Upstream credentials are forwarded under the original header rules; the Worker does not impose a new CLI authentication scheme. Requests without credentials can reach upstream, which decides their authorization.

```bash
curl --request POST \
  --url 'https://worker.example.com/api.openai.com/v1/responses' \
  --header 'Authorization: Bearer ***' \
  --header 'Content-Type: application/json' \
  --data '{"model":"gpt-5.4","stream":true,"input":[{"role":"user","content":"hi"}],"tools":[]}'
```

The only credential involved is the caller's own upstream key in
`Authorization`, which is forwarded untouched. The Worker holds no shared
upstream key, so a caller can never spend someone else's quota.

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

The retired `x-codex-relay-` prefix named the project's origin rather than the
hop, and v1 still uses it: the relay reads both generations during the migration
window, so the old names remain reserved rather than free.

The canonical request and its encoding are frozen per generation by
language-independent fixtures shared with the Rust relay, so a change on either
side that breaks compatibility fails the other side's tests:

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

`Authorization`, `Content-Type`, `Accept`, and the Codex identity headers are
signed and reach the upstream. Three groups never do:

- request hop-by-hop and framing headers (`connection`, `content-length`,
  `host`, `transfer-encoding`, …), which describe a connection the relay does
  not reuse;
- source-revealing headers — **every** `cf-` header by prefix, plus `cdn-loop`,
  `forwarded`, `x-forwarded-*`, `true-client-ip`, `x-real-ip`, … — which would
  hand the upstream the real client IP and defeat the relay. The prefix rule is
  the rule and the named list is documentation: `cf-pseudo-ipv4` reached a real
  upstream because it was added to the platform after the list was written;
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
→ Location: https://worker.example.com/target.example/next
```

`Location` is resolved against the original target as base, so relative,
root-relative, and protocol-relative forms all work. Query strings survive;
fragments are dropped because they never reach a server.

A `Location` that could not have been requested directly — non-HTTPS, opaque
scheme, credentials, explicit non-default port, invalid hostname, empty, or
containing CR/LF/tab — returns `502 invalid_upstream_redirect`. It is never
passed through, because that would take the client off the relay path.

## Codex header identity cloaking

The default is **Codex interactive TUI 0.180.0**, with originator `codex-tui`:

```text
codex-tui/0.180.0 (Debian 12.0.0; x86_64) xterm-256color (codex-tui; 0.180.0)
```

The configured UA and originator replace the caller's values on every request, including values beginning with `codex-` or `codex_`. Capture evidence is in [the interactive TUI baseline](../docs/baselines/cli-2026-12-23/codex-tui.json). The [earlier exec capture](../docs/baselines/cli-2026-11-16/README.md) documents a different client mode.

Caller-supplied session and thread IDs take precedence, with hyphenated aliases first. A missing session gets a fresh UUIDv7. The thread defaults to the session, the request ID to the thread, and the window to `thread:0`. The generated installation ID is UUIDv4. Turn and context-window IDs are generated per request as UUIDv7. The Worker stores no session state across requests. The default beta is `remote_compaction_v2`.

A nonempty caller `x-codex-turn-metadata` (including `{}`) passes through unchanged. Generated user-turn metadata has 20 base fields. A nonempty string model of at most 512 UTF-16 code units adds one field. Longer values stay in the request body only to limit header growth. Setting `CODEX_PROXY_TURN_AGENT_NAME` adds the optional 22nd field. The HK relay accepts up to 64 KiB (65,536 decoded bytes) of canonical headers. The Worker estimates space while copying headers and recounts large sets in UTF-8. If expanded metadata would exceed its budget, it falls back to the nine core fields. A request that still exceeds the relay limit will fail. Upstreams may have lower limits. Caller headers are never truncated to fit. The sandbox, sandbox mode and workspace defaults can be changed with `CODEX_PROXY_TURN_SANDBOX`, `CODEX_PROXY_TURN_SANDBOX_MODE` and `CODEX_PROXY_TURN_WORKSPACE_KIND`.

JSON objects missing `client_metadata` receive eight entries including `originator`, `root_turn_id` and the same turn string used in the header. Existing metadata of any type, malformed JSON, non-object and non-JSON bodies retain their original bytes. The Worker leaves model, input, stream, tools and cache keys alone. It strips the standalone installation header and `accept-encoding`. It forwards caller-supplied `x-codex-exclude*` and unknown Codex headers without adding exclusion directives.

Routes, methods, media types and upstream credentials are handled by the original ingress/relay path. Header cloaking adds no CLI admission checks or credential/target identity scope. Original relay-envelope HMAC signing and target/security policy remain in force.

All existing `CODEX_PROXY_*` operator overrides remain available, including complete `CODEX_PROXY_USER_AGENT` replacement. Empty strings fall back; values are not trimmed. Overrides are not rejected for differing from the default mode.

## Limits and error mapping

| Condition | Status | `type` |
| --- | --- | --- |
| Invalid target path | `400` | `invalid_target` |
| Unreadable request body | `400` | `upstream_error` |
| Body over the limit | `413` | `request_too_large` |
| Relay config missing or malformed | `502` | `relay_unavailable` |
| Relay call failed | `502` | `relay_unavailable` |
| Unsafe upstream `Location` | `502` | `invalid_upstream_redirect` |
| Unexpected identity/body projection fault | `502` | `upstream_error` |

Every response in this table terminates the current Worker attempt. The Worker
does not retry it and never bypasses the relay. A genuine upstream `4xx` or `5xx`
stamped `result=upstream` is returned unchanged and is not logged as a relay
attribution failure. Attribution changes only failure classification and
presentation; it does not turn a failed upstream attempt into a successful one.

Request-body limit: 10 MiB (`CODEX_PROXY_MAX_BODY_BYTES`), matching the relay's
own limit. The relay caps responses at 64 MiB and applies a 30-second
response-header timeout.

Client-facing errors are generic by design. Relay hostnames, the signing secret,
and upstream error text never appear in a response body.

Response bodies stream: SSE events reach the client as they arrive, and
`content-encoding` is preserved because neither the Worker nor the relay
decompresses or re-encodes.

The Worker cannot reproduce the Rust relay's `aws-lc-rs` JA4 or HTTP/2
fingerprint — Cloudflare controls the Worker's own outbound TLS. That is
irrelevant on this path, because the TLS session the upstream sees is
established by the relay.

## Configuration

Required:

```text
EGRESS_RELAY_URL      absolute https:// URL ending in /v1/forward
EGRESS_RELAY_KEY_ID   key id the relay resolves to a secret
EGRESS_RELAY_SECRET   Worker secret; HMAC signing key
```

Optional:

```text
ALLOWED_UPSTREAM_HOSTS  comma-separated upstream hostname allowlist
```

`EGRESS_RELAY_SECRET` authenticates the Worker to the relay. It is never
accepted from, nor exposed to, a client: the relay control-header strip — both
prefixes — exists so an open caller cannot forge a signed envelope with it.

`ALLOWED_UPSTREAM_HOSTS` is matched case-insensitively against the exact
hostname; a leading dot (`.openai.com`) also matches subdomains, and the parent
domain itself. There are no wildcards, and a suffix entry cannot match a sibling
domain (`.openai.com` does not match `evil-openai.com`). The same rule is applied
to upstream redirects, so a redirect cannot reach a host a client could not have
requested directly.

The checked-in allowlist default is empty, permitting any public HTTPS host that
passes the original target and relay checks:

```text
ALLOWED_UPSTREAM_HOSTS = ""
```

Integration tests assert the actual local test bindings have an empty allowlist
and exercise the exported Worker with mocked upstream fetches, alongside
synthetic unit cases. Production deployment bindings were not inspected or
changed. Allowlist enforcement remains tested, so re-narrowing is a one-value
operator decision:

```text
ALLOWED_UPSTREAM_HOSTS = "ps.air-outer.com,.openai.com"
```

Understand what empty costs: this Worker is reachable by anyone and can be
pointed at any public HTTPS host, with egress attributed to the relay's address.
Set a list before sharing the endpoint.

`wrangler.toml` holds only the non-secret URL and key id, so a deploy cannot
silently lose them. The signing secret is set out of band and appears in no
committed file:

```bash
wrangler secret put EGRESS_RELAY_SECRET
```

Optional identity and limit bindings are listed in `.env.example`.

## Development

Requirements: Node.js 22+, npm, Wrangler.

```bash
npm ci
npm run check   # tsc --noEmit && vitest run && wrangler deploy --dry-run
```

CI runs the same `npm ci` + `npm run check` gate.

## Verification status

Verified:

- `npm run check`: typecheck, full Vitest suite, Wrangler dry-run build;
- relay protocol v1 and v2 signing against the shared fixtures, byte-compatible
  with the Rust implementation;
- open ingress: no Worker credential required (own upstream API key required),
  and a client-supplied control
  header cannot forge the relay envelope under either prefix;
- upstream allowlist: a disallowed target fails `400 invalid_target` with **zero**
  egress calls, checked before the body is read;
- header hygiene: platform and source-revealing headers stripped, relay control
  headers unforgeable, ingress token never forwarded;
- relay egress: signed envelope to the fixed endpoint, identity and body
  projection preserved, response streamed rather than buffered, `413` over the
  body limit, generic `502` on relay failure, and the signing secret absent from
  both client-visible errors and the outbound request;
- fail-closed routing: each missing relay variable yields `502` with no network
  call at all;
- redirect rewriting: relative/absolute/protocol-relative resolution, unsafe
  `Location` refused, and a rewritten `Location` that round-trips back through
  the Worker's own target parser;
- mutation testing on the redirect and target rules: every behaviour-changing
  mutant is detected.

Not yet verified:

- end-to-end request from a deployed Worker through a deployed relay to a real
  upstream API, including SSE, driven by a stock client with no custom headers.

Redirect follow-ups use the original ingress path, including unknown routes. Existing operator overrides retain their original behavior. Local tests cover actual Worker bindings and mocked signed-relay forwarding; they do not establish paid-upstream or full CLI/transport equivalence.

A local adapter is no longer required: it existed only to inject the retired
`X-Codex-Relay-Token`, and clients now need nothing beyond a base URL.

## Deployment

```bash
npx wrangler deploy
```

Deployed as `codex-ingress-relay`. `workers_dev` and `preview_urls` are both
`false` so a deploy cannot resurrect a `workers.dev` hostname or preview URL
alongside the dashboard-managed custom domain.

Deploy order matters when relay changes are involved: relay first, then Workers.
A Worker signing against a key the relay does not yet know fails closed.

## History

Earlier revisions implemented direct Cloudflare `fetch()` egress and a SOCKS5
tunnel built on `cloudflare:sockets` + `startTls()`. Both are removed. The
SOCKS5 path worked on a real workerd runtime, but keeping the client's traffic
inside Cloudflare's address space was the wrong architecture for this service,
and maintaining a hand-rolled HTTP/1.1 client to do it was cost without benefit.
The design decision and rollout plan are recorded in `../docs/`.
