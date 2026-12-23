/**
 * Antigravity CLI ingress.
 *
 * This package is a standalone deployment artifact: it carries its own copy of
 * the relay pipeline, signing and target code, so it installs, tests, builds and
 * deploys without the Codex or Claude package present. The copies are kept in
 * step by `protocol/shared_drift.py` (byte identity) and
 * `protocol/conformance.py` (protocol vectors), because a shared source
 * directory would have coupled the deployments instead.
 *
 * Same egress guarantees as the other two Workers: open to clients, mandatory
 * relay, bounded upstreams. What differs is *which* client this Worker
 * presents -- here the Antigravity CLI, rebuilt from one measured profile rather
 * than forwarded from the caller.
 *
 * The rebuild is bounded on purpose. It never touches `authorization`,
 * `x-goog-api-key` or `x-api-key` -- upstream authorization stays the
 * caller's, and this Worker holds no credential to substitute. It shapes only the
 * request surface: the one identity header the baseline measured, and
 * `metadata.ideType` on `/v1internal:*` bodies. It is idempotent, so a request
 * crossing more than one hop is shaped once, not twice.
 *
 * Transport is out of scope and cannot be brought in: the relay reaches upstream
 * with rustls over HTTP/2, so the TLS and HTTP/2 fingerprints are the relay's.
 * See `docs/baselines/agy-2026-12-09/README.md` for what was measured, and
 * what is static evidence.
 */
import { projectAgyRequest, type CloakEnv } from "./cloak";
import { createRelayHandler, type PipelineEnv } from "./pipeline";

export interface Env extends PipelineEnv, CloakEnv {
  AGY_PROXY_MAX_BODY_BYTES?: string;
}

const worker = createRelayHandler<Env>({
  maxBodyBytes: (env) => env.AGY_PROXY_MAX_BODY_BYTES,
  projectRequest: (request, body, env) => projectAgyRequest(request, body, env),
});

export default worker satisfies ExportedHandler<Env>;
