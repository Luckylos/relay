/**
 * Narrowing for parsed JSON.
 *
 * Both exclusions are load-bearing: `typeof null === "object"` and an array is
 * an object too, so a copy that forgot either would admit a value the callers go
 * on to index by key.
 */
export type JsonObject = Record<string, unknown>;

export function isObject(value: unknown): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
