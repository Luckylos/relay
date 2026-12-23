/**
 * Codex ingress.
 *
 * Projects Codex headers and missing client_metadata from the same identity.
 * The request model is read during the existing JSON pass.
 *
 * Everything else -- the relay envelope, signing, target parsing, bounded body,
 * redirect rewriting -- is the shared pipeline.
 */
import { readIdentityConfig, type IdentityEnv, type IdentityConfig } from "./config";
import { projectRequest, resolveIdentity } from "./identity";
import { createRelayHandler, type PipelineEnv } from "./pipeline";

export interface Env extends IdentityEnv, PipelineEnv {
  CODEX_PROXY_MAX_BODY_BYTES?: string;
}

/**
 * Parsed once per `env` object rather than per request. The Workers runtime
 * reuses the same `env` across requests in an isolate, so this keeps identity
 * config parsing off the hot path without introducing cross-isolate state.
 */
const configCache = new WeakMap<object, IdentityConfig>();

function identityConfig(env: Env): IdentityConfig {
  const existing = configCache.get(env);
  if (existing) {
    return existing;
  }

  const created = readIdentityConfig(env);
  configCache.set(env, created);
  return created;
}

const worker = createRelayHandler<Env>({
  maxBodyBytes: (env) => env.CODEX_PROXY_MAX_BODY_BYTES,
  projectRequest: (request, body, env) => {
    const identity = resolveIdentity(request.headers, identityConfig(env));
    return projectRequest(identity, request.headers, body);
  },
});

export default worker satisfies ExportedHandler<Env>;
