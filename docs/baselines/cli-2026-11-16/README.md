# CLI identity acquisition — 2026-11-16 UTC

> This folder records the historical Claude Code 2.1.325 and Codex exec 0.169.0 captures. The newer Claude Code 2.1.357 local-gateway capture is [here](../cli-2026-12-23/claude-code.json); Claude defaults now follow that capture.

> **实施范围修正（2026-11-17）。** 本文采集数据和场景观察保留不变；观测到的 CLI 组合用于确定默认身份头，不构成本地路由、认证、model、stream、tools 或 body 准入规则。凡下文将采集子集推导为 strict projection 或 scoped identity 实施要求的结论，均由 [Codex 当前说明](../../../codex-ingress/README.md)和 [Claude 当前说明](../../../claude-ingress/README.md) 取代。

## Status and scope

**Controlled local-gateway acquisition complete for the measured paths; not an
implementation upgrade or full CLI parity claim.** Claude Code 2.1.325's existing
`--print` / API-key Haiku/Sonnet captures were replay-verified, without new Claude
starts. Codex 0.169.0 now has two successful `exec` starts with real TLS/HTTP2
requests. The previous blocker was resolved by the non-reserved custom provider.
No business implementation, package dependency or protocol fixture was changed.
The user additionally authorized only the small glossary/ADR/plan Q10 confirmation
updates for Single Authoritative Projection; these are decisions, not CLI evidence.

Files:

- `installed-artifacts.json`: exact installed native/launcher SHA-256, local
  package metadata, platform/target, static literal offsets and provenance limits.
- `claude-print-sonnet.json`: two real CLI starts, one request each, synthetic
  SSE success, same scratch config/credential, distinct sessions.
- `claude-print-haiku.json`: one real CLI start, model-dependent beta/body case.
- `codex-exec.json`: two successful custom-provider/API-key exec starts; actual
  HTTP/2 headers/body, ClientHello, SETTINGS/window and identity relationships.
- `codex-exec-blocked.json`: historical startup failures and their resolution;
  those failed attempts remain explicitly non-traffic evidence.
- `relay-loopback.json`: independently supplied production-client loopback
  measurement, hash-verified and allowlist-projected; **test CA/resolver hooks**,
  two trusted h2/200 cases and two certificate-rejection cases, not public ingress.
- `verification.json`: resumption checks, corrected trust manifests, source
  classifications, raw-scratch references and failures/skipped tests.
- [../../../tools/client-baseline/](../../../tools/client-baseline/): acquisition
  tool, installation inspector, focused unit/regression tests and rerun instructions.

Raw logs, requests, handshake bytes and TLS private keys exist only in `/opt`
scratch. Committed candidates contain header/body allowlists and identity aliases,
not original UUID/device values, authorization values, prompts, full system
instructions, binaries, PCAPs, or private keys. Header *names* include the
credential header to establish auth mode, but never its value. Fixture identity
aliases preserve relationships inside each file only; `<id-1>` in two different
files does not mean the same underlying identifier.

## Acquisition conditions and sources

- Already globally installed `/usr/bin/codex` Node launcher → official-package
  native target `x86_64-unknown-linux-musl`; wrapper SHA is **not** native SHA.
  Native: `b452ca20f838a8855a88a41050ee4a694033fff4ea3ecdad5633e6e0e8d13f2b`.
  Local npm package metadata identifies `@openai/codex` 0.169.0 and the repository
  `github.com/openai/codex`; no registry/release lookup or install was performed.
- Already installed `/root/.local/bin/claude` →
  `/root/.local/share/claude/versions/2.1.325` native ELF:
  `0dc4f4a9a165fc60746d7ae8489712e5fc352f1e7ad4eb22e7141bd0812eb0cf`.
  Original download URL/signature/install history was not read or verified.
- Version stdout was independently verified by coordinator with empty HOME and
  isolated networking; supplied `/opt/llm-egress-baseline.7TwWeM/global-cli.json`.
  Inspector records static literals separately from runtime observations. This
  does not independently establish that these releases are currently “latest”.
- Host Linux x86_64, kernel `6.1.0-55-amd64`, glibc 2.36. Claude is dynamically
  linked; installed Codex is **static musl**, not a claimed glibc Codex build.
- Every request-capture CLI startup: fresh user+network namespace, only `lo`, no external route,
  env constructed from empty, scratch HOME/XDG/CODEX_HOME/CLAUDE_CONFIG_DIR,
  empty synthetic cwd, explicit fake API keys, no inherited proxies, disabled
  update/telemetry, no real login/session/config reads. Claude `--setting-sources
  ''`, empty settings/MCP config, `--tools ''`, non-terminal stdout, stdin
  DEVNULL, no session persistence. Actual full argv appears in fixtures.
- Preparation-condition deviation: the initial help-only invocations had the
  isolated network, empty config/cwd/environment and telemetry/update knobs,
  but inadvertently omitted explicit fake-key variables. They produced no
  captured request and used no real credentials. All subsequent request-capture
  attempts used explicit fake keys; the help preparation is not represented as
  a fully compliant request-capture run.
- TLS endpoint `https://127.0.0.1:<ephemeral-port>`; direct CLI-to-sink connection,
  not proxy CONNECT. New private CA, correctly signed IP/localhost SAN leaf,
  normal verification through trust-path environment, no verification-disable
  flag. CA fingerprint/server version/cipher policy/minimum TLS are in fixtures.
  The CA public root and server key remain scratch-only; no persistent trust
  configuration was changed. Certificate verification was not negative-tested
  against an untrusted leaf with the official CLIs. Final Codex trust includes
  both official `CODEX_CA_CERTIFICATE` and `SSL_CERT_FILE`. The original collector
  incorrectly claimed the former in its hardcoded manifests despite not setting
  it; old Claude and failure manifests now correct that **condition only**.
  Their request/transport evidence is unchanged. Automatic `--inside` bootstrap
  now uses fresh empty synthetic directories, the same clean fake-key/trust
  environment, and synthetic cwd; internal reuse/populated directories are rejected.
- Local custom endpoint affects application/transport behavior. All successful
  evidence is **local-gateway/API-key**, not direct/default Anthropic/OpenAI or
  subscription behavior. Print and terminal entrypoints are not interchangeable.

## Claude: measured complete combinations

Both cases: CLI `2.1.325`, SDK HTTP header `0.128.0`, runtime header `node` /
`v26.12.1`, Linux/x64, `User-Agent: claude-cli/2.1.325 (external, sdk-cli)`,
`x-app: cli`, `anthropic-version: 2023-06-01`, `X-Stainless-Lang: js`, retry 0,
timeout 600, browser-access true, accept JSON. These are a single observed
combination, **not** a license to combine `sdk-cli` UA with `cli` attribution.
The native artifact also contains the Bun `1.4.4` / Node-compatible `v26.12.1`
literal; runtime header values above come from the real request, not that string.

### Route, content type and body

The only successfully observed route is **POST `/v1/messages?beta=true`**,
`Content-Type: application/json`, `stream: true`. Credential header name:
`x-api-key`; `authorization` absent. Actual top-level key sets:

- Sonnet `claude-sonnet-4-6`: `context_management,max_tokens,messages,metadata,
  model,output_config,stream,system,thinking,tools`.
- Haiku `claude-haiku-4-5-20251001`: same except no `output_config`.

Both send `max_tokens: 32000`, one user message (several built-in reminder text
blocks plus the synthetic user text), three system blocks, no tools. Only
counts/shapes are exported, not prompt/system instructions. Both send
`context_management.edits=[{type:clear_thinking_20251015,keep:all}]`.
Sonnet sends `thinking:{type:adaptive,display:omitted}` and
`output_config:{effort:high}`. Haiku sends
`thinking:{type:enabled,budget_tokens:31999,display:omitted}`.

These are **observed request structures**, not proof of a server's necessary
schema or all accepted routes. A synthetic sink accepts them; no official
upstream validation occurred. Other methods, JSON/non-JSON encodings, malformed
bodies and route rejection behavior were not explored.

### Exact beta strings, in wire order

Sonnet:

```text
claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,thinking-token-count-2026-05-13,effort-2025-11-24
```

Haiku:

```text
interleaved-thinking-2025-05-14,context-management-2025-06-27,claude-code-20250219,thinking-token-count-2026-05-13
```

In these samples Haiku **does** announce `claude-code-20250219`, at a different
position from Sonnet. Neither sample sends `redact-thinking-2026-02-12`, despite
`display: omitted`. This is an observation, not a newly inferred general
redaction rule. No claim about the full registered-beta table is made.

### Metadata, correlation and lifetime

`metadata.user_id` is a JSON **string** with ordered core keys
`device_id,account_uuid,session_id`. Device is 64 lowercase hex, account is the
empty string, session is UUID v4. Within each request,
`x-claude-code-session-id == metadata.user_id.session_id`.

In the two Sonnet starts sharing this fresh synthetic HOME/config and fake key:

| Field | First → second CLI process |
| --- | --- |
| device_id | Same (`<id-2>`); installation/config-level persistence observed |
| session_id | Different (`<id-1>` → `<id-3>`); new process/session observed |
| session header ↔ body | Equal within each respective request |
| account_uuid | Empty in both API-key cases |
| thread/request IDs | No distinct thread/request ID header was observed |

Only one request occurred in each process: within-session/multi-request reuse,
retry-specific request IDs, fork/resume, credential changes under the same
installation, multiple installations with the same key, and OAuth accounts are
not established. Do not turn this into a claim that the key alone determines
installation/device ID. It **does** disprove using one key-derived constant
session as an equivalent of these two CLI starts.

### Attribution

Both models prepend this actual first system block:

```text
x-anthropic-billing-header: cc_version=2.1.325.5b6; cc_entrypoint=sdk-cli;
```

No `cch=` or block-specific `cache_control` was observed. Existing salt
`59cf53e54c78` is present twice in the native artifact. For the exact synthetic
CLI prompt `Reply OFFLINE_OK only. Do not use tools.`, applying the old
SHA-256(salt + UTF-16 samples 4,7,20 + version), first three hex digits, produces
`5b6`, matching this sample. This is **one controlled ASCII sample plus literal
presence**, not complete extraction/verification of the algorithm or Unicode/
multiturn semantics. The first *wire* user text block is an injected reminder,
not the original prompt; applying the old first-block extractor to that block
produces `589`, not `5b6`. Inference: generation likely uses pre-reminder user
text. No general new extraction algorithm is claimed.

## Claude transport observations

Both real cases offered only `http/1.1` even though the sink offered
`h2,http/1.1`; negotiated **TLS 1.3 / HTTP/1.1**, cipher
`TLS_AES_256_GCM_SHA384`. No SNI with the IP-literal endpoint. Header order is
recorded; `accept-encoding` was `gzip, deflate, br, zstd`.

Fixtures include ordered cipher-suite/extension/group/signature/version lists
and key-share **group/length**, excluding randoms/session bytes/key material.
Observed groups include `4588,29,23,24`; key-share lengths `1216,32` for
`4588,29`. These values describe this server/IP/local-gateway condition only.
HTTP/2 SETTINGS and windows are **not applicable/unobserved for these actual
Claude connections**; they are not replaced by guessed defaults. The collector's
in-memory h2 self-test only validates its decoder and synthetic response path.
No Claude h2 runtime connection exists in this acquisition; Codex h2 is measured below.

## Old → observed comparison (read-only implementation references)

| Surface | Current repository | New evidence / consequence |
| --- | --- | --- |
| Claude profile (`src/cloak/profile.ts`) | CLI 2.1.239, SDK 0.112.1, runtime v26.3.0 | Real print combination is 2.1.325 / 0.128.0 / v26.12.1 |
| Claude UA / attribution entrypoint | `external, cli` / `cc_entrypoint=cli` | Print observed `sdk-cli` in **both**; terminal `cli` not measured |
| Session header (`headers.ts`) | Deletes `x-claude-code-session-id`, does not rebuild | Present in both cases; linked to body session |
| Session derivation (`identity.ts`) | Deterministic per API key, one stable session | Two starts/same key/config have different sessions; don't collapse all sessions per credential |
| Metadata shape | JSON string, hex64 device, empty API-key account, UUID-shaped session | Shape supported by observations; device derivation algorithm is **not** proven |
| Thinking (`body.ts:readCapabilities`) | `hasThinking` only for type `enabled` | Sonnet `adaptive` still announces interleaved/thinking-token-count |
| Effort (`body.ts`) | Checks top-level `effort`/`per_message_effort` | Sonnet `output_config.effort` carries effort beta |
| Haiku beta (`beta.ts`) | Suppresses `claude-code-20250219` for any haiku name | Present in measured Haiku sample |
| Beta ordering (`beta.ts`) | One registry ordering | Measured order changes by model; `claude-code` is not always first |
| Redaction | Body extractor treats any defined `thinking.display` as display-present | Both `omitted` samples have no redaction beta; no direct mismatch proven here; do **not** infer one merely from beta helper comments |
| Attribution (`attribution.ts`) | Old salt + three sampled chars, first user text | One original-prompt sample matches; wire first reminder block does not; more cases needed before changing algorithm |
| Prompt semantics | Worker intentionally avoids model instructions/context edits | CLI's system/reminders/clear_thinking must **not** be copied merely to imitate identity |
| Codex application (`src/config.ts`, `identity.ts`) | 0.149.0 / codex-tui pinned; prefix exemption; fills missing metadata | Measured exec is 0.169.0 / codex_exec / dumb; do not combine exec UA with TUI originator |
| Codex turn metadata (`identity.ts`) | Generated UUIDv4 turn, minimal fields, sandbox none, no root_turn_id | Measured new thread/session/turn/context UUIDv7, root_turn=turn; richer exec/read-only metadata; no global sandbox rule inferred |
| Codex body metadata (`identity.ts`) | Existing client_metadata is exempt from projection | Actual client_metadata is string-valued; nested JSON string carries session/turn/window links; strictly managed fields need projection, not an existence exemption |
| Relay transport (`src/egress/tls.rs`) | rustls/aws-lc; offers h2 then HTTP/1.1; comment references Codex 0.145.0 JA4 | Independent production-client loopback comparator now recorded below; same SETTINGS/windows but different groups/key-shares/signatures from Codex 0.169.0; no full parity claim |

Paths in table are under `claude-ingress/`, `codex-ingress/` or `egress-relay/`
as indicated. Preliminary concern that the current implementation necessarily
adds redaction for these exact `display: omitted` samples was corrected by
reading the actual body extractor: it does not. No business code was changed.

## Codex: resolved runtime acquisition

The two old failures in `codex-exec-blocked.json` are preserved. Original stderr
explicitly rejected reserved built-in provider override, then reported model
refresh/WebSocket failures; the endpoint-env attempt never reached the sink.
This does not establish all `OPENAI_BASE_URL` semantics or a destination hostname.
Resumption succeeded with `model_provider="offline-baseline"` and an explicit
`model_providers.offline-baseline` descriptor: loopback verified TLS `base_url`,
`env_key="OPENAI_API_KEY"`, `wire_api="responses"`, `supports_websockets=false`.
`requires_openai_auth` is left at the custom-provider default; no login is read.
One interim controller directory error stopped before CLI launch; a focused
regression now checks repeated preparation of still-empty bootstrap directories.

### Measured headers/body and correlation

`codex-exec.json` is the final capture at **2026-11-16 11:45:33 UTC**, two new
processes, same fresh synthetic config and fake key, stdin DEVNULL/non-TTY,
synthetic text-only SSE/events response. Both exit 0 with `item.completed`
`OFFLINE_OK` and `turn.completed`, one request/connection per start.
This verifies the actual streaming response path; `no_stream` is not measured.

- POST **`/v1/responses`**, `content-type: application/json`,
  `accept: text/event-stream`, authorization header present (value never exported).
- `originator: codex_exec`; exact UA:
  `codex_exec/0.169.0 (Debian 12.0.0; x86_64) dumb (codex_exec; 0.169.0)`.
- `x-codex-beta-features: remote_compaction_v2`. No `OpenAI-Beta`,
  `accept-encoding`, `content-encoding` or header `x-codex-installation-id`
  observed on these turns. Do not add backend-auth request compression to this
  API-key case.
- Body top-level keys:
  `client_metadata,include,input,model,parallel_tool_calls,prompt_cache_key,
  reasoning,store,stream,tool_choice,tools`. `model: gpt-5.4`, `stream: true`,
  `store: false`, `parallel_tool_calls: true`, `tool_choice: auto`,
  `reasoning:{summary:auto}`, `include:[reasoning.encrypted_content]`.
  Input shape/list length 4 and tool shape/list length 9 are exported, not the
  instructions/prompts/function definitions. Built-in tools were advertised but
  none executed; do not copy those definitions as identity.
- `client_metadata` is a **string-valued map** with seven measured keys:
  `root_turn_id,session_id,thread_id,turn_id,x-codex-installation-id,
  x-codex-turn-metadata,x-codex-window-id`.
- In each request: `session-id == thread-id == x-client-request-id ==
  prompt_cache_key == client_metadata.session_id == client_metadata.thread_id`.
  These have UUIDv7 shape, not a random new ID per HTTP request.
  This equality was measured on newly created root exec threads; root-thread
  defaulting on other paths is separate fixed-tag source evidence below.
  Original UUIDv7 48-bit clocks are retained, with random bits redacted,
  in `identity_timestamps_unix_ms`. In the first/second starts respectively:
  thread/session/request clocks **1794829532233 / 1794829532484**, turn/root-turn
  clocks **1794829532257 / 1794829532509**, context-window clocks
  **1794829532237 / 1794829532489**. `turn_started_at_unix_ms` is separately
  **1794829532263 / 1794829532516**, not assumed equal to the ID clock.
  `x-codex-window-id == thread-id + ":0"`; `root_turn_id == turn_id`, UUIDv7.
  Header/body JSON metadata repeat these relationships. Installation ID is
  UUIDv4, body/turn-metadata only, shared across starts; session/thread, turn
  and context-window IDs differ across starts. This establishes lifecycle
  relationships under shared fresh config, **not** an API-key-derived algorithm.
- Turn metadata string includes installation/session/thread/turn/root/window/
  context IDs, `window_number:0`, `request_kind:turn`, `history_initialization:new`,
  `thread_source:user`, `turn_trigger:exec`, `sandbox:seccomp`,
  `sandbox_mode:read-only`, model, capture-time/analytics/review flags. These are
  launch/environment conditions, not constants for every forwarded request.
  `agent_name` is redacted, unknown inner fields excluded. Inner JSON is filtered
  and re-serialized, not byte-exact JSON text. Raw header/body metadata objects
  happen to be equal in **these two samples**, with no body-only tool inventory;
  this is not a universal header/body equality rule.

### Measured TLS/HTTP2

Sink offered `h2,http/1.1`; both Codex clients offered **`h2,http/1.1`** and
negotiated TLS 1.3 / HTTP/2 / `TLS_AES_256_GCM_SHA384`; no SNI with this IP endpoint.
The fixture includes all measured cipher-suite/group/signature/version lists and
key-share group/lengths. Extension order **differs across the two starts**;
never elevate one captured order into a fixed constant.

Client SETTINGS, in event/wire order:

| ID | Parameter | Value |
| --- | --- | ---: |
| 2 | ENABLE_PUSH | 0 |
| 4 | INITIAL_WINDOW_SIZE | 2097152 |
| 5 | MAX_FRAME_SIZE | 16384 |
| 6 | MAX_HEADER_LIST_SIZE | 16384 |

One connection-level `WINDOW_UPDATE(stream_id=0, delta=5177345)` in each capture;
with protocol initial 65535 this yields **5242880** connection receive window.
The measured stream receive window is **2097152**. Unsent SETTINGS such as header
table size are not claimed as explicit wire values. Frame/request events are
from the actual CLI connection, not the collector's synthetic h2 self-test.
No relay test was run by this acquisition writer; the separately supplied
production-client loopback comparator is recorded below. Default-provider WS,
proxy CONNECT, DNS-hostname SNI, resumption and long-transfer window evolution
remain untested.

### Separate fixed-tag source evidence supplied by coordinator

Coordinator's read-only official **`rust-v0.169.0`** source check supports custom
provider fields/defaults, `codex_exec`, HTTP Responses route/Accept/beta, and
metadata relations. Sources (not fetched by this acquisition writer):

- https://github.com/openai/codex/blob/rust-v0.169.0/codex-rs/model-provider-info/src/lib.rs
- https://github.com/openai/codex/blob/rust-v0.169.0/codex-rs/codex-api/src/endpoint/responses.rs
- https://github.com/openai/codex/blob/rust-v0.169.0/codex-rs/core/src/responses_metadata.rs

This is **static-source evidence**, separate from runtime fixtures. It also says
header metadata removes tool inventory while body metadata may contain it;
turn IDs may include `auto-compact-N`; compression is gated on flags/backend auth/
OpenAI provider; compactV2 uses Responses rather than assuming an old compact
route. None of these unexercised branches is promoted to measured traffic here.

## Independent relay loopback comparator (test trust/resolver scope)

Coordinator supplied `/opt/relay-verifier-QNGTACno/attempt-2/measurements.json`;
this writer read and independently checked SHA256
`9476f3680a72271bb803bc2ea0ab98916706440f2aee20583778bf0a72c3d9e6`, then exported
only an allowlisted structure as `relay-loopback.json`. Raw extension/key-share
payloads, HPACK/frame payloads, stdout/stderr, concrete namespace IDs/ports and
private CA/harness paths were **not** copied. The source lacked an intrinsic
capture timestamp; fixture records source filesystem mtime, not an invented one.
No Rust code/harness was changed or executed by this writer.

The independent private harness uses production `tls::build_tls_config` and
`tls::build_egress_client`, with **test CA and resolver injection**. Only loopback
is present; normal certificate verification stays enabled. Two trusted starts
negotiated TLS1.3 / h2 / `TLS_AES_256_GCM_SHA384`, synthetic GET/200. Untrusted CA
failed with **UnknownIssuer**, wrong SAN with **NotValidForName**; neither reached
h2 or an application request. These are **relay-client**, not actual CLI,
certificate-negative tests and do not exercise public SSRF or deployed forwarding.

Both this harness and Codex use verified private loopback IP TLS/no SNI and the
same reported OpenSSL 3.0.22 sink family, but have **different CA/trust paths,
resolver setup, request method and synthetic response** (harness GET/200 versus
CLI POST/SSE). Compare measured transport vectors only, not full-flow parity:

| Surface | Codex 0.169.0 exec | Relay production-client private harness |
| --- | --- | --- |
| Cipher suite order | `1302,1301,1303,c02c,c02b,cca9,c030,c02f,cca8,00ff` | Same observed order |
| Extension set | `0005,000a,000b,000d,0010,0017,0023,002b,002d,0033` | Same observed set; both vary order across starts |
| Signature algorithms | `0503,0403,0603,0807,0806,0805,0804,0601,0501,0401,0904,0905,0906` | Same first ten; no `0904,0905,0906` |
| Supported groups, ordered | `11ec,001d,0017,0018` | `001d,0017,0018,11ec` |
| Key shares (group/bytes) | `11ec/1216`, `001d/32` | `001d/32` only |
| Offered ALPN / negotiated | `h2,http/1.1` / h2 | Same observed offers/selection |
| Initial SETTINGS | `2=0,4=2097152,5=16384,6=16384` | Same explicit frame/event values |
| Connection update / window | delta `5177345` / `5242880` | Same observed values |
| Stream initial window | `2097152` | Same observed value |

Claude's acquired print path offers/uses HTTP1.1 only and has no h2 SETTINGS
sample; do not splice Codex/relay h2 values into that Claude observation. Exact
server policy, DNS/SNI, resumption, long-transfer evolution, public target validation
and entire ingress→relay→upstream path remain outside this comparator.

## Minimal next-stage identity input (not implemented here)

Use the measured profile as a conditional target, not caller-detection or a
prefix/device exemption: Claude 2.1.325 print/API-key UA and SDK surface, literal
billing attribution, Haiku Claude-Code beta, Sonnet adaptive/`output_config.effort`
capabilities, JSON-string `metadata.user_id` with scope-stable device and fresh
unhinted session; Codex 0.169.0 **exec** profile only, string-valued metadata and
nested JSON text with linked thread/session/request/window/turn/root IDs, preserving
UUIDv7 time rather than randomizing all bits. TUI and unexercised endpoint fields
cannot be invented from this acquisition.
The user-confirmed [Single Authoritative Projection ADR](../../adr/0001-single-authoritative-identity-projection.md)
records the compatibility boundary; it is not a new CLI measurement or a business
change by this writer.

## Remaining blockers before claiming full identity upgrade

- Codex TUI/interactive, OAuth/backend auth/default-provider WebSocket,
  within-session requests, retries/resume/fork, credential/config changes,
  tool-inventory header/body differences, compactV2/auto-compact-N, no_stream,
  compression and endpoint-specific branches. Positive exec evidence does not
  authorize an exec/TUI mixed profile.
- Claude terminal/interactive mode, OAuth/subscription, retry/multiturn/session
  resume, tools-enabled/structured output/fast/MCP/1M branches, count_tokens,
  compaction and endpoint-specific header/body conditions.
- Accepted routes/methods and minimally necessary top-level schemas: observed
  samples give positive examples, not exhaustive supported-route/schema proof.
  The implementation's fail-closed contract must not invent support for these
  unmeasured branches or silently fall back.
- Attribution additional prompts, Unicode and conversation layouts; actual
  native generator/extraction logic remains incompletely verified.
- Full relay application/SSRF/deployed forwarding and public upstream behavior.
  The independent comparator above covers production client functions with
  private test CA/resolver hooks only; it is not full reference-vs-relay parity.

## Validation and rerun

See `tools/client-baseline/README.md` for rerun commands. Original Claude
commands are preserved below; resumption replayed scratch evidence rather than
starting those clients again. Final accepted Codex command:

```bash
python3 tools/client-baseline/capture.py --scratch /opt/llm-egress-baseline-claude-final --client claude --repeat 2 --timeout 35
python3 tools/client-baseline/capture.py --scratch /opt/llm-egress-baseline-claude-haiku-final --client claude --variant haiku --timeout 35
python3 tools/client-baseline/capture.py --scratch /opt/llm-egress-baseline-codex-resumed-final-2 --client codex --repeat 2 --timeout 40
python3 tools/client-baseline/inspect_install.py
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -p no:cacheprovider -q tools/client-baseline/test_capture.py
```

Fresh scratch paths are required for reruns. All accepted starts exit 0, return
`OFFLINE_OK`, with no collector exceptions. Resumption checked original Claude
raw allowlist replay, raw ClientHello replay, success outputs, attribution ASCII
case and native/static-literal hashes; no new Claude capture, install or update.
The focused suite passes; details including the initial newly added test's missing
`json` import and the pre-CLI directory bootstrap failure are in `verification.json`.
Original TDD history (initial four tests before collector, collection exit 2)
is preserved as historical evidence, not rerun.

Final active LSP coverage is recorded in `verification.json`; unavailable or
inconclusive primary coverage is **not** a clean bill of health. No business/package
suite was expanded for this tools/docs-only phase. Coordinator separately reports
Worker tests/typechecks, protocol gates and Rust locked tests/clippy/fmt passing;
these are coordinator evidence, not runs performed by this acquisition writer.
