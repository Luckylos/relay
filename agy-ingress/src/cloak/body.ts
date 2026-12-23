/**
 * Request-body handling.
 *
 * The body belongs to the caller and stays that way, with one exception:
 * `metadata.ideType`, the only body-level fingerprint the baseline actually
 * recorded. Every captured handshake POST carried
 * `{"metadata":{"ideType":"ANTIGRAVITY"}}`, so maintaining that field reproduces
 * something observed.
 *
 * What is deliberately not done, and why the line sits there:
 *
 *   - No prompt or instruction text is added. A relay that alters what the model
 *     is asked is not transparent whatever its headers say, and the capture gives
 *     no evidence that Code Assist admission depends on prompt content.
 *   - The generate-call envelope (`project`, `request`, per-field
 *     `ClientMetadata`) is left exactly as received. Its shape is *static*
 *     evidence -- the binary's proto descriptor, not a measured request -- so
 *     rewriting it would be asserting a schema nobody observed. See
 *     `docs/baselines/agy-2026-12-09/README.md`.
 */
import type { AgyEndpoint } from "./endpoint";
import { isObject } from "./json";
import type { CloakProfile } from "./profile";

export interface BodyOptions {
  readonly endpoint: AgyEndpoint;
  readonly profile: CloakProfile;
}

/**
 * Return the body to send upstream.
 *
 * Byte-for-byte for anything this Worker does not recognise: an unparsable or
 * non-object body is forwarded untouched rather than replaced by an empty one,
 * so a caller sending a shape this Worker did not anticipate still reaches
 * upstream intact.
 */
export function transformBody(raw: Uint8Array, options: BodyOptions): Uint8Array {
  if (options.endpoint !== "internal") {
    return raw;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    return raw;
  }

  if (!isObject(parsed)) {
    return raw;
  }

  const body = parsed;
  // Merged, not replaced: the caller's other metadata keys are its own.
  // `ideType` itself is overwritten because that is the field this cloak owns --
  // a caller declaring a different IDE is exactly what the rebuild exists to
  // correct.
  const metadata = isObject(body.metadata) ? body.metadata : {};
  metadata.ideType = options.profile.ideType;
  body.metadata = metadata;

  return new TextEncoder().encode(JSON.stringify(body));
}
