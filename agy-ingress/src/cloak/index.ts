/**
 * Antigravity CLI application-layer cloak.
 *
 * Composes the concerns into one `projectRequest` hook: endpoint, profile, body,
 * headers. The order below is the only one that is correct.
 *
 *   1. classify the endpoint   -- decides whether the body is shaped at all
 *   2. read the profile         -- the pinned client identity
 *   3. transform the body       -- keeps `metadata.ideType` in step with the profile
 *   4. rebuild the headers      -- delete-then-write over the survivors
 *
 * Scope, stated plainly. This shapes the request *envelope*: the one identity
 * header the measurement actually found, and the one body field the capture
 * actually showed. Below the envelope, the relay reaches upstream with rustls
 * over HTTP/2, so the TLS ClientHello, the HTTP/2 settings and the resulting JA4
 * are the relay's, not a real client's -- no amount of header or body work
 * changes that, and this module does not pretend otherwise.
 *
 * The generate-call body layout (`project`, `request`, the full
 * `ClientMetadata` field set) is static evidence from the binary's proto
 * descriptor, not a measured request, so it is forwarded exactly as the caller
 * sends it. Anything stricter would be inventing a schema.
 */
import type { ProjectedRequest } from "../pipeline";
import { classifyEndpoint } from "./endpoint";
import { buildCloakHeaders } from "./headers";
import { transformBody } from "./body";
import { readCloakProfile, type CloakEnv } from "./profile";

export type { CloakEnv, CloakProfile } from "./profile";
export { classifyEndpoint, type AgyEndpoint } from "./endpoint";

/**
 * Shape one request. Idempotent: passing the output back in is a fixed point.
 */
export function projectAgyRequest(
  request: Request,
  body: Uint8Array,
  env: CloakEnv,
): ProjectedRequest {
  const endpoint = classifyEndpoint(new URL(request.url).pathname);
  const profile = readCloakProfile(env);
  return {
    body: transformBody(body, { endpoint, profile }),
    headers: buildCloakHeaders(request.headers, profile, endpoint),
  };
}
