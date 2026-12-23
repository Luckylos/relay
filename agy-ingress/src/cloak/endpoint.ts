/**
 * Which Code Assist endpoint a request is aimed at.
 *
 * The distinction decides how much of the request this Worker is entitled to
 * touch, and the answer is "little". Measured traffic splits into two shapes:
 *
 *   - `internal` -- `/v1internal:<operation>` POSTs (loadCodeAssist,
 *     fetchAvailableModels, streamGenerateContent, ...). These carry the JSON
 *     envelope with `metadata.ideType`, so the cloak maintains that field.
 *   - `oauth` -- the Google OAuth surfaces (`/oauth2/v2/userinfo`, `/token`).
 *     Shape nothing: they are not Code Assist payloads and a body edit there
 *     would corrupt a token exchange.
 *
 * Everything else is `other`, which means "shape nothing". A body this Worker
 * does not recognise is forwarded byte-for-byte -- rewriting an unfamiliar shape
 * risks corrupting a request that would otherwise have worked.
 */
export type AgyEndpoint = "internal" | "oauth" | "other";

/**
 * Classify the *upstream* path.
 *
 * The Worker's own path is `/<hostname>/<upstream-path>`, so the first segment
 * is the routing host and is dropped before matching. The query string is
 * ignored because the real client appends `?alt=sse` to streaming calls, and
 * trailing slashes are tolerated because a caller composing the URL by hand may
 * add one.
 */
export function classifyEndpoint(pathname: string): AgyEndpoint {
  const firstSlash = pathname.indexOf("/", 1);
  const upstreamPath = firstSlash === -1 ? "/" : pathname.slice(firstSlash);
  const query = upstreamPath.indexOf("?");
  const withoutQuery = query === -1 ? upstreamPath : upstreamPath.slice(0, query);
  const normalized = withoutQuery.replace(/\/+$/, "");

  // `/v1internal:<operation>` is a single path segment, so the operation suffix
  // is part of the segment rather than a child path.
  if (normalized.includes("/v1internal:")) {
    return "internal";
  }
  if (normalized.includes("/oauth2/")) {
    return "oauth";
  }
  return "other";
}
