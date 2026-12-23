# llm-egress-relay

Monorepo for the HTTPS relay: three Cloudflare Worker ingresses and a Rust relay
server that share one versioned wire protocol.

```
llm-egress-relay/
├── codex-ingress/           Cloudflare Worker (TypeScript)  — Codex ingress
├── claude-ingress/          Cloudflare Worker (TypeScript)  — Claude ingress
├── agy-ingress/             Cloudflare Worker (TypeScript)  — Antigravity CLI ingress
├── egress-relay/           Rust binaries                   — VPS egress
├── protocol/               Canonical wire-protocol fixtures + cross-subtree gates
└── docs/                   Design and implementation plans
```

## Why one repository

The Workers and `egress-relay/` implement two halves of the same signed
protocol. Kept in separate repositories, a change to canonicalization or signing
on one side could only be caught by hand-copying a fixture, and nothing turned
red when the copies drifted. Here they share one history, one fixture and one CI
run.

## Three Workers, not one with three entrypoints

`codex-ingress/`, `claude-ingress/` and `agy-ingress/` are separate packages that each carry their
own copy of the relay pipeline, signing, target and redirect code. They are
deployed as three distinct Cloudflare Workers, so each must be installable,
testable, buildable, deployable and **roll-back-able on its own** — a shared
source directory would have made one deploy able to break the other.

The duplication is the cost of that independence: shared authored files are
byte-identical across every package, so a fix has to land in all of them or one
Worker silently keeps the old behaviour. Two gates cover that risk:

- `protocol/shared_drift.py` requires every declared shared file to stay
  byte-identical, and
  requires every file in any package to be classified as shared, deliberately
  divergent (with the reason), or package-local. A new file fails the gate until
  it is classified, so an unguarded copy cannot be added by default.
- `protocol/conformance.py` covers the wire protocol more strongly still,
  driving *every* TypeScript implementation over shared vectors rather than one
  as a proxy for the others.

The files most exposed are the ones carrying security semantics — `pipeline.ts`
(fail-closed ordering), `target.ts` (SSRF policy) and `redirect.ts` (which keeps
callers from bypassing the relay) — where a one-sided edit is a one-sided
security regression.

The intended behavioural differences between them:

| | `codex-ingress/` | `claude-ingress/` | `agy-ingress/` |
| --- | --- | --- |
| Caller identity | **Synthesized.** Callers are not Codex, but the upstream channel expects Codex-shaped traffic, so one resolved identity is projected into `user-agent`, `originator`, `x-codex-*` headers **and** the body's `client_metadata` | **Rebuilt from a pinned profile.** A caller may or may not be Claude Code, so one profile is applied to every request: identity headers and `anthropic-beta` derived from the body. See `claude-ingress/src/cloak/` | **Rebuilt from what the client actually sends.** The Antigravity CLI sends exactly one identity header, so the ingress rebuilds `user-agent` and *drops* `x-goog-api-client` and friends rather than inventing them. See `agy-ingress/src/cloak/` and `docs/baselines/agy-2026-12-09/` |
| Body | May gain `client_metadata` | Forwarded as-is except `metadata.user_id`; prompt content is never altered | Forwarded as-is except `metadata.ideType` on `/v1internal:*` |
| Upstream credential | Caller's `Authorization`, forwarded untouched | Caller's `x-api-key`, forwarded untouched | Caller's `Authorization` or `x-goog-api-key`, forwarded untouched |
| Body ceiling | `CODEX_PROXY_MAX_BODY_BYTES` | `CLAUDE_PROXY_MAX_BODY_BYTES` | `AGY_PROXY_MAX_BODY_BYTES` |

Every projection is bounded the same way: it shapes the request surface and
never the caller's upstream credential. None of these Workers holds a credential
of its own to substitute.

All three deploy with `ALLOWED_UPSTREAM_HOSTS = ""` — every public HTTPS host is
reachable, by decision. Each package's integration test asserts the binding is
empty so the open contract cannot be narrowed by accident, and the enforcement
code and its unit tests stay in place so re-narrowing is a one-value change.

Everything else — mandatory relay egress, signed envelopes, target validation,
header stripping, bounded bodies, redirect rewriting, error mapping — is
identical by design and gated by each package's own tests.

## Subtree independence (a hard constraint)

**No package depends on any other, and none depends on `protocol/` at build or
test time.** Each of `codex-ingress/`, `claude-ingress/`, `agy-ingress/` and
`egress-relay/` can be
extracted on its own and will typecheck, test and build.

Concretely:

- No source, test, config or build file reaches outside its own subtree.
- Each subtree keeps **its own copy** of the protocol fixture, one per live
  protocol generation:
  - `egress-relay/tests/fixtures/relay-protocol-v{1,2}.json`
  - `codex-ingress/test/fixtures/relay-protocol-v{1,2}.json`
  - `claude-ingress/test/fixtures/relay-protocol-v{1,2}.json`
  - `agy-ingress/test/fixtures/relay-protocol-v{1,2}.json`
- `protocol/relay-protocol-v{1,2}.json` are the canonical copies. Byte-identity
  with the four subtree copies is a **gated invariant**, not a filesystem fact.
- v1 is frozen, not retired. Its fixture and signing domain stay exactly as
  shipped because a deployed v1 ingress can still be signing against them while
  the relay is already on v2.

That is the deliberate trade: physical sharing would couple the subtrees, so
consistency is enforced by a check that fails loudly instead.

Verify independence at any time:

```bash
cp -a codex-ingress  /tmp/solo-codex  && (cd /tmp/solo-codex  && npm ci && npm run check)
cp -a claude-ingress /tmp/solo-claude && (cd /tmp/solo-claude && npm ci && npm run check)
```

Note the runtime fail-closed behaviour is a separate matter: a **deployed**
Worker requires relay configuration and returns `502 relay_unavailable` without
it, by design (`docs/https-relay-design-v1.md`). It never falls back to
Cloudflare's own egress. Independent means *the code stands alone*, not *the
deployment silently degrades*.

## Failure response semantics

Relay attribution classifies a response that has already ended the current
upstream attempt; it does not recover or retry that attempt:

- `result=upstream` returns the upstream status, headers and body unchanged,
  including genuine upstream `4xx` and `5xx` responses. That attempt failed at
  the upstream and ends at the Worker.
- `result=error` maps the relay's machine code to the existing client-facing
  failure contract. That attempt also ends at the Worker.
- Missing or invalid attribution fails closed to `502 relay_unavailable`; it is
  not evidence by itself that either the relay or the target upstream caused the
  original failure.

The Worker has no retry or direct-egress fallback. Any whole-request retry or
channel failover belongs to its caller and must use an operation-aware policy.
There is no `599` carrier-status protocol in this repository: preserving failure
provenance across an intermediary would not make the failed attempt succeed, so
such an extension is justified only if measured caller behaviour depends on the
distinction.

## Development

```bash
# Rust relay server
cd egress-relay
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets

# Codex Worker
cd codex-ingress
npm ci
npm run check          # typecheck + vitest (workerd) + wrangler dry-run

# Claude Worker
cd claude-ingress
npm ci
npm run check

# Antigravity CLI Worker
cd agy-ingress
npm ci
npm run check

# Shared-code byte identity across every Worker package (no toolchain needed)
python3 protocol/shared_drift.py
python3 protocol/shared_drift.py --verbose   # list every file and its category

# Cross-language protocol conformance (needs every toolchain)
python3 protocol/conformance.py
```

## The conformance gate

The wire protocol is implemented five times:
`egress-relay/src/protocol/signing.rs`,
`codex-ingress/src/relay/{protocol,signing}.ts`,
`claude-ingress/src/relay/{protocol,signing}.ts`,
`agy-ingress/src/relay/{protocol,signing}.ts`, and
`egress-relay/scripts/relay_probe.py`. `protocol/conformance.py` drives all five
over shared vectors and requires byte-identical canonical requests and HMAC
signatures.

Every vector runs once per live protocol generation, so the table below is
exercised twice — under v1's `codex-relay-v1` signing domain and under v2's
`egress-relay-v2`. A runner that ignored a vector's `version` field would pass v1
while never signing a single v2 byte, which is why the generation is data and not
a global constant.

Vectors target the places where the languages disagree *by default*:

| Vector | Guards against |
| --- | --- |
| `frozen-fixture-parity` | Regression against the committed fixture |
| `ascii-order-hyphen-vs-letter` | Locale collation treating `-` as ignorable, so `localeCompare` disagrees with byte order |
| `ascii-order-digits-before-letters` | Collations that don't sort digits before letters |
| `whitespace-folds-space-and-tab-only` | Folding NBSP/FF/VT — spec §5.2 folds only SPACE and TAB |
| `non-ascii-target-utf8` | Targets signed as anything other than UTF-8 bytes |
| `empty-headers-and-body` | Empty header block / zero-length body encoding |

Two real defects were found and fixed this way: a Worker sorted header names with
`localeCompare` (locale-dependent, spec requires ASCII order), and the Python
probe folded all Unicode whitespace via `str.split()`.

## Request handling

The [Codex Worker](codex-ingress/README.md#codex-header-identity-cloaking) uses the
[interactive TUI 0.180.0 capture](docs/baselines/cli-2026-12-23/codex-tui.json).
It generates UUIDv7 session and turn IDs, preserves caller hints, and fills
missing `client_metadata`. The [Claude](claude-ingress/README.md) and
[Antigravity](agy-ingress/README.md) Workers have their own client profiles.

The relay accepts **64 KiB of decoded canonical headers**. An unpadded
Base64URL block at that limit uses 87,382 bytes on the wire. The default
request body limit remains 10 MiB. Individual upstreams can impose lower
limits. Large requests can exceed the Cloudflare Workers Free CPU allowance
even when forwarding succeeds.

## Deployment

Deploy the Rust relay before enabling the larger header budget on a Worker.
Older relay builds reject canonical header blocks above 32 KiB. Each Worker
is deployed independently. Check the selected Wrangler configuration, domain
and relay URL before deploying. For the default configurations, run only the
command for the intended Worker.

```bash
(cd codex-ingress && npx wrangler deploy)
(cd claude-ingress && npx wrangler deploy)
(cd agy-ingress && npx wrangler deploy)
```

Workers configured with the same relay key ID must use the same
`EGRESS_RELAY_SECRET`. Set it with `npx wrangler secret put EGRESS_RELAY_SECRET`
in the corresponding package and select the same configuration as the deploy.
A shared key prevents per-Worker revocation or rate limiting by key ID.

The [systemd unit](egress-relay/systemd/codex-https-relay.service) uses
`/opt/codex-https-relay`. Adjust the paths to match your installation.
