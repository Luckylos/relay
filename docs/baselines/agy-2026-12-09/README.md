# agy (Antigravity CLI) request identity — 2026-12-09

Partial, measured capture of the HTTP identity the Antigravity CLI presents to
Google Code Assist. It exists to ground the `agy-ingress/` cloak: the cloak must
be a *measured* client identity, not a guess, which is the rule the other two
packages already follow (`docs/baselines/cli-2026-11-16/`).

## Coverage

| collective | status |
| --- | --- |
| `POST https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist` | measured, two variants |
| `GET https://www.googleapis.com/oauth2/v2/userinfo` | measured |
| `POST /v1internal:fetchAvailableModels` | measured (request only) |
| `POST /v1internal:retrieveUserQuotaSummary` | measured |
| `POST /v1internal:fetchAdminControls` | measured |
| `POST /v1internal:fetchUserInfo` | measured |
| `POST /v1internal:listExperiments` | measured |
| `POST /v1internal:streamGenerateContent` | **not captured** (see Limits) |

## The identity, as measured

```
user-agent: antigravity/cli/1.5.27 (aidev_client; os_type=linux; arch=amd64; cl=1039158183; auth_method=consumer)
```

That is the only identity header. Every other header on the wire is transport
(`host`, `content-length`, `content-type: application/json`,
`accept-encoding: gzip`) or the caller's own credential
(`authorization`). Notably **absent** on every captured request:
`x-goog-api-client`, `x-goog-api-key`, `x-goog-user-project`,
`x-antigravity-csrf-token`, `x-goog-request-reason`, `x-goog-request-params`.
Those strings exist in the binary but are not used on this path — a cloak that
invented them would be less faithful than one that omits them.

Body-level fingerprint: every handshake POST carries
`metadata: {"ideType": "ANTIGRAVITY"}`; project-scoped calls carry
`project: "..."`. `loadCodeAssist` is called twice: once with
`metadata` alone, then again with the resolved `cloudaicompanionProject`.

## How it was measured

`tools/client-baseline/agy_probe.py` is a local CONNECT proxy that terminates
TLS with a throwaway private CA. `tools/client-baseline/agy_run.sh` orchestration:

1. `unshare --user --map-root-user --net`, `lo` up only, no default route —
   the only reachable network is the collector.
2. Fresh synthetic `HOME` (700, deleted afterwards) and a **synthesized**
   token file: the machine's real
   `~/.gemini/antigravity-cli/antigravity-oauth-token` was never read, copied or
   printed. Only its key *names* were inspected, to learn the file schema.
3. Proxy on loopback; `AGY_CA_CERT` + `SSL_CERT_FILE` deliver the throwaway
   CA; certificate verification stays **on**.
4. `HTTPS_PROXY` points the Go client at the collector, so the CONNECT
   authority — and therefore SNI — is the real upstream hostname.
5. `agy -p "say hi" --model ... --settings ...`.

Matching the repo's rule: the client never talks to Google, and no real
credential is involved.

## Limits — what this does not prove

- **`streamGenerateContent` was not reached.** The CLI validates `--model`
  locally against a model list that is populated only after a successful
  subscription handshake; synthesized responses for `fetchAvailableModels`
  did not satisfy it (`error: invalid model selection ... not recognized as a
  known model or custom model in settings`), and a custom model injected via
  `--settings` was likewise not recognised. So the *generate* request body
  shape is **static evidence**, not a measurement: the binary's proto
  descriptor gives `ClientMetadata { ideType, ideVersion, pluginVersion,
  platform, updateChannel, duetProject, pluginType }` and
  `FetchAvailableModelsResponse { models: map<ModelVariantList>, defaultAgentModelId, ... }`.
  Anything built on that shape must be labelled static in the cloak.
- No successful end-to-end turn, so no evidence about response handling,
  streaming (`alt=sse`), retry behaviour, or quota-admission fields.
- TLS ClientHello/JA4 belongs to this collector's terminator, not to the
  client; not measured.
- `play.googleapis.com` was refused by the collector's certificate (it is
  not a Code Assist endpoint and was not in scope); those connections are not
  part of this baseline.

## Reproduce

```
tools/client-baseline/agy_run.sh                     # scratch dir defaults to mktemp
AGY_MODEL=gemini-3.1-pro tools/client-baseline/agy_run.sh
python3 tools/client-baseline/agy_probe.py <out-dir> <port> <seconds>
```

A run with any model takes about 30 seconds and reproduces the handshake below,
then stops at the model-selection error described above. Pass a model `agy`
actually accepts to get past it -- none was found in the time available, which is
exactly why the generate call is unmeasured.

Neither script touches the real credential, writes outside its scratch dirs, or
opens a route to the internet.
