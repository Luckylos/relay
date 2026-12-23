/**
 * Client-identity headers.
 *
 * The rule here is delete-then-rebuild, never merge. A caller that already sends
 * an Antigravity-looking request is the *hard* case, not the easy one: its values
 * describe its own machine and its own CLI build, and forwarding any subset
 * alongside this Worker's produces a client that never shipped. Rebuilding the
 * whole managed set from one pinned profile is what keeps the presented client
 * coherent, and it is also what makes the transform idempotent: the second pass
 * deletes exactly what the first pass wrote and writes it again.
 *
 * What the managed set is *not*. The measurement
 * (`docs/baselines/agy-2026-12-09/`) found exactly one identity header on
 * the wire -- `user-agent`. There is no `x-goog-api-client`, no
 * `x-goog-user-project`, no `x-api-key` substitution. Adding them would make
 * this Worker *more* distinctive, not less, so they are stripped from the
 * caller's request and never re-emitted.
 *
 * Credentials are deliberately not in the managed set. `authorization`,
 * `x-goog-api-key` and `x-api-key` are the caller's own upstream
 * authorization and are forwarded untouched; rewriting them would break the
 * request, and this Worker holds no credential of its own to substitute.
 */
import type { AgyEndpoint } from "./endpoint";
import type { CloakProfile } from "./profile";
import { cloakUserAgent } from "./profile";

/**
 * Credentials. Never rebuilt, never inspected, only forwarded.
 *
 * Exported so the tests can assert the managed set and the forwarded set stay
 * disjoint -- a credential drifting into `MANAGED_HEADERS` would silently strip
 * upstream authorization.
 */
export const CREDENTIAL_HEADERS: readonly string[] = [
  "authorization",
  "x-goog-api-key",
  "x-api-key",
];

/**
 * Header families owned by other clients.
 *
 * `x-stainless-*` is the Anthropic/OpenAI SDK's, `anthropic-*` and
 * `openai-*` name their providers, `x-antigravity-*` is this CLI's own
 * namespace -- kept because a caller replaying a real `agy` request would send
 * it, stripped because this Worker never emits it and a half-replayed identity is
 * worse than none.
 */
const FOREIGN_PREFIXES: readonly string[] = [
  "x-stainless-",
  "anthropic-",
  "openai-",
  "x-antigravity-",
  "x-claude-",
  "x-openai-",
];

/** Exact names that identify a client other than the one this Worker presents. */
const FOREIGN_HEADERS: readonly string[] = [
  "x-goog-api-client",
  "x-goog-user-project",
  "x-goog-request-reason",
  "x-goog-request-params",
  "x-app",
  "x-client-app",
  "anthropic-client-platform",
];

const MANAGED = new Set<string>(["user-agent", ...FOREIGN_HEADERS]);

/**
 * True when a header is rebuilt or dropped rather than forwarded.
 */
export function isManagedCloakHeader(name: string): boolean {
  const lower = name.toLowerCase();
  if (MANAGED.has(lower)) {
    return true;
  }
  return FOREIGN_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

/**
 * Rebuild the identity headers over the caller's remaining ones.
 *
 * `content-type` is set only for the `internal` endpoints, where every
 * captured request carried `application/json`. Setting it unconditionally would
 * overwrite a caller's `text/event-stream` or a token exchange's form encoding
 * with a value this Worker never observed. `accept` and `accept-encoding` are
 * transport, not identity: the caller keeps them.
 */
export function buildCloakHeaders(
  incoming: Headers,
  profile: CloakProfile,
  endpoint: AgyEndpoint,
): Headers {
  const output = new Headers();
  for (const [name, value] of incoming) {
    if (!isManagedCloakHeader(name)) {
      output.set(name, value);
    }
  }

  output.set("user-agent", cloakUserAgent(profile));
  if (endpoint === "internal") {
    output.set("content-type", "application/json");
  }
  return output;
}
