# Isolated installed-CLI baseline collector

**Acquisition only. No ingress/relay implementation changes.** Uses already installed
CLIs; never installs, updates, logs in, calls a real API, or changes global config.
See `docs/baselines/cli-2026-11-16/README.md` for evidence and limits.

## Preconditions

Existing Linux `unshare --user --map-root-user --net`, `ip`, Python 3 with
`cryptography`, `h2`, and `pytest`; the already installed paths pinned in
`capture.py` / `inspect_install.py`. Nothing here downloads dependencies.

Each CLI is executed inside a **new user + network namespace**, whose only
interface is loopback and whose routing table is checked before enabling `lo`.
The namespace controller and CLI environments are constructed from scratch.
Fresh scratch HOME/XDG/CODEX_HOME/CLAUDE_CONFIG_DIR, an empty synthetic cwd,
explicit fake API keys, disabled update/telemetry knobs, and no proxy variables
are used. Automatic `--inside` bootstrap uses the same clean environment and
synthetic cwd; the internal entrypoint rejects other environments, populated
configuration/cwd and reused capture artifacts. CLI trust paths include both
`CODEX_CA_CERTIFICATE` and `SSL_CERT_FILE`; the trust manifest is derived from
actual environment keys. Claude also uses empty setting sources and strict empty MCP config;
Codex uses ignore-user-config/ignore-rules. Do not point this tool at real config.
CLI outputs, raw requests, ClientHello records, and TLS server private keys stay
in newly created mode-0700 `/opt` scratch directories outside the repository.
No model-requested tools are executed; Codex still advertises its built-in tool
inventory. The only synthetic response is text.

A fresh private CA signs a localhost/IP SAN leaf. The clients receive its path
through their normal additional-CA/trust environment. Certificate verification
is **not disabled**. TLS is terminated directly at the local sink, not at a
forward proxy; recorded ClientHello belongs to the CLI. The sink offers
`h2,http/1.1`, collects ordered public ClientHello parameters and negotiated TLS,
and records HTTP/2 SETTINGS/window events **only if h2 is actually negotiated**.
Default endpoint is an IP literal, so SNI is absent; these are not production
hostname/SNI fingerprints. No JA4/full-parity claim is made.

## Reproduce the accepted local-gateway cases

Run from repository root. Use a *new* scratch path each time (the tool refuses
reuse). No installation step is needed:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -p no:cacheprovider -q tools/client-baseline/test_capture.py
python3 tools/client-baseline/inspect_install.py > /opt/<existing-private-scratch>/installed-artifacts.json
python3 tools/client-baseline/capture.py \
  --scratch /opt/<new-private-claude-scratch> --client claude --repeat 2 --timeout 35
python3 tools/client-baseline/capture.py \
  --scratch /opt/<new-private-haiku-scratch> --client claude --variant haiku --timeout 35
python3 tools/client-baseline/capture.py \
  --scratch /opt/<new-private-codex-scratch> --client codex --repeat 2 --timeout 40
python3 tools/client-baseline/capture.py \
  --scratch /opt/<new-private-claude-scratch> --client claude \
  --claude-binary /root/.local/share/claude/versions/<version> --repeat 2 --timeout 35
```

`--repeat 2` means two CLI processes sharing **only this newly created scratch
configuration and fake credential**, not two requests in a single CLI session.
The identity aliases are stable across requests within one capture file; aliases
are **not** comparable across independently generated files. Raw IDs are never
exported. The manifest records actual argv/mode/stdio and observed exits.

`--mode error` serves a synthetic 400 instead of SSE. It is implemented but not
used in the accepted runtime fixtures. `--alpn` is a server-side test condition,
not a claim about the client's offered ALPN. Exit is nonzero on collector error,
CLI failure, timeout, a missing per-start request, or missing synthetic success
text. Inspect the scratch logs on failure;
never add raw logs, binary files, keys, full request bodies, or PCAPs to Git.
Only the allowlisted `sanitized.json` and `inspect_install.py` output are intended
for deliberate review and copying into `docs/baselines/`.

## Codex: resolved, with bounded custom-provider conditions

`codex-exec-blocked.json` preserves the two **previous** failures. The first tried
overriding built-in `openai`, rejected by 0.169.0; the second `OPENAI_BASE_URL`
/default-provider attempt did not reach the disconnected namespace's local sink.
Neither is traffic evidence. Current resumption accepted the explicit
`offline-baseline` provider with loopback base URL, `env_key=OPENAI_API_KEY`,
`wire_api=responses`, and `supports_websockets=false`. No isolation bypass,
install/update, real credential or paid request was needed.

`codex-exec.json` contains two successful `exec` processes sharing only freshly
created synthetic configuration/key. Both emitted a real POST `/v1/responses`
over TLS 1.3 / HTTP/2 and accepted the synthetic SSE/events response. The fixture
records request/connection indices per start. The collector offers h2; the actual
client SETTINGS and connection WINDOW_UPDATE are exported, not unit-test defaults.

The first resumed capture also succeeded using `SSL_CERT_FILE`; the final rerun
additionally sets official `CODEX_CA_CERTIFICATE`. A controller-only directory
initialization failure occurred between them, before any CLI was launched; its
scratch is retained. `verification.json` records this distinction. Old Claude
fixture trust manifests were corrected to stop claiming the previously unset
Codex-specific variable; their actual requests were preserved and replay-checked.

`x-codex-turn-metadata` is a JSON **string** in both headers and body. Its inner
keys are separately allowlisted, agent names/paths redacted, and IDs aliased;
`root_turn_id` is retained. UUIDv7's original 48-bit Unix-ms timestamp is
exported per alias as `identity_timestamps_unix_ms`; random bits stay scratch-only.
Sanitized JSON text is filtered/re-serialized, not a
claim of byte-exact original serialization. Header **names/order** preserve
credential/pseudoheader presence, but authorization and authority values never
export. Aliases are file-local, not shared identity constants.

Do not merge `exec` / `codex_exec` with `codex-tui` or copy forced-HTTP/custom
provider findings to default-provider WebSocket, backend-auth/compression or
subscription paths. `no_stream`, OAuth, TUI, compaction, retries and within-session
multiturn remain unverified. Untrusted-CA rejection by either actual CLI has **not**
been negative-tested; normal trust configuration plus success is not that test.

## Self-check evidence

Previous TDD red/green history is retained in the baseline README. The minimal
suite now has **eleven passing tests**, including allowlist/credential/prompt
exclusion, linked identities, fragmented ClientHello, clean official-CA trust
paths, namespace rejection, synthetic h2 SETTINGS/window/request/response,
accepted-provider command assembly, nested turn-metadata redaction/root-turn
links, per-start success requirements, and clean automatic `--inside` bootstrap
with idempotent empty-directory preparation/rejection of populated config,
and checked-in runtime fixture linkage/beta/HTTP2/UUIDv7-clock invariants.
The synthetic h2 unit test is **not** runtime evidence; the separate Codex
fixture now is. No dependency or framework was added.

## agy (Antigravity CLI) collector

`agy_probe.py` and `agy_run.sh` are the collector used for
`docs/baselines/agy-2026-12-09/`. They differ from `capture.py` in one respect:
`agy` has no base-URL knob for Code Assist, so the interceptor is a local
CONNECT proxy that terminates TLS with a throwaway CA delivered through
`AGY_CA_CERT`/`SSL_CERT_FILE`, rather than an in-process sink. Verification stays
on, the run lives in `unshare --user --map-root-user --net` with loopback only, and
the credential is synthesized from the real file's *key names* -- the file itself
is never read.

The collector is deliberately partial: it reproduces the handshake
(`loadCodeAssist`, `fetchAvailableModels`, quota, admin, userinfo, experiments) and
does **not** reach `streamGenerateContent`, because `agy` validates `--model` against a
list it only fills after a successful subscription handshake. See the baseline
README for what that leaves as static rather than measured evidence.
