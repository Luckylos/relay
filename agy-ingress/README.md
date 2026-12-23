# agy-ingress

A Cloudflare Worker that presents an **Antigravity CLI** (`agy`, Google Code
Assist) client to `daily-cloudcode-pa.googleapis.com` while forwarding the
caller's own upstream credential.

It is the third ingress in this repository, alongside `codex-ingress/` and
`claude-ingress/`. Like them it is a standalone deployment artifact: it carries
its own copy of the relay pipeline, signing, target and redirect code, so it
installs, tests, builds, deploys and **rolls back on its own**.

```
caller ──► agy-ingress ──signed envelope──► egress-relay (VPS) ──► Google Code Assist
```

## What it impersonates, and how that was established

Not from documentation and not from guesswork: from a captured request set,
`docs/baselines/agy-2026-12-09/`. The capture ran the real `agy` 1.5.27 binary
inside a user+network namespace with a synthetic credential, against a local
TLS terminator that stood in for Code Assist. No request left the machine and the
real credential was never read.

What that measurement found:

- **One identity header.** `user-agent: antigravity/cli/1.5.27 (aidev_client;
  os_type=linux; arch=amd64; cl=1039158183; auth_method=consumer)`. Nothing else.
- **No `x-goog-api-client`, `x-goog-api-key`, `x-goog-user-project`,
  `x-antigravity-csrf-token`, `x-goog-request-reason`** on any captured request,
  even though those strings exist inside the binary. This package therefore
  *strips* them rather than emitting them: a header a real client never sends
  isolates traffic more than a missing one does.
- **One body fingerprint.** Every handshake POST carried
  `metadata: {"ideType": "ANTIGRAVITY"}`.
- **The endpoint family.** `POST /v1internal:{loadCodeAssist,
  fetchAvailableModels, retrieveUserQuotaSummary, fetchAdminControls,
  fetchUserInfo, listExperiments}`, plus `GET /oauth2/v2/userinfo`.

### What is measured and what is static

The baseline covers the handshake only. The generate call
(`/v1internal:streamGenerateContent`) was **not** reached: the CLI validates
`--model` against a model list it populates only after a successful subscription
handshake, and the synthetic responses did not satisfy it. The generate body's
shape is therefore *static* evidence -- the binary's proto descriptor
(`ClientMetadata { ideType, ideVersion, pluginVersion, platform, updateChannel,
duetProject, pluginType }`) -- not a measurement.

This Worker does not act on that static shape. It forwards the generate
envelope exactly as received and shapes only what was actually observed. Any
future tightening of the envelope needs a new capture, not an inference.

## What it shapes

Bounded on purpose, and idempotent so a request crossing more than one hop is
shaped once:

| Surface | Behaviour |
| --- | --- |
| `user-agent` | Rebuilt from one pinned profile on every endpoint |
| Foreign identity headers | Dropped (`x-goog-api-client`, `x-goog-user-project`, `x-stainless-*`, `anthropic-*`, `openai-*`, `x-antigravity-*`, `x-app`) |
| `metadata.ideType` | Set to `ANTIGRAVITY` on `/v1internal:*` JSON bodies; the caller's other metadata keys survive |
| `content-type` | Set to `application/json` on `/v1internal:*` only -- never over a caller's `text/event-stream` |
| `authorization`, `x-goog-api-key`, `x-api-key` | **Never touched.** Upstream authorization is the caller's; this Worker holds none |
| Everything else (prompt content, `project`, `request`, tools) | Forwarded byte-for-byte |

Bodies it cannot parse, or that are not objects, are forwarded untouched rather
than replaced.

## What it does not and cannot do

Transport is out of scope. The relay reaches upstream with rustls over HTTP/2,
so the TLS ClientHello, HTTP/2 settings and resulting JA4 are the relay's, not a
real client's. Header and body work does not change that, and this package does
not pretend otherwise. Prompt content is never rewritten: a relay that changes
what the model is asked is not transparent whatever its headers say.

## Configuration

```
EGRESS_RELAY_URL          relay endpoint (wrangler.toml [vars])
EGRESS_RELAY_KEY_ID       shared key id (wrangler.toml [vars])
EGRESS_RELAY_SECRET       Worker secret; absent => 502, never a direct-egress fallback
ALLOWED_UPSTREAM_HOSTS    "" by default: every public HTTPS host, by decision
AGY_PROXY_MAX_BODY_BYTES  body ceiling in bytes; default 10 MiB
AGY_CLOAK_*               profile overrides -- CLI version, kind, os, arch, client tag,
                          auth method, ideType. Empty value falls back to the pinned
                          default rather than emitting an empty component.
```

## Develop

```bash
npm ci
npm run check     # tsc --noEmit + vitest (workerd) + wrangler deploy --dry-run
```

The shared files (`src/pipeline.ts`, `src/target.ts`, `src/redirect.ts`,
`src/headers.ts`, `src/errors.ts`, `src/relay/*`, the tests for those and the
toolchain config) are byte-identical copies of the other packages' and are
enforced by `protocol/shared_drift.py`. Edit them in every package or the gate
fails -- that failure is the point.
