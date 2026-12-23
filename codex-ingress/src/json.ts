export type JsonObject = Record<string, unknown>;

// Workers V8 supports JSON source text and raw values beyond our ES2022 typings.
const json = JSON as JSON & {
  rawJSON(source: string): object;
  isRawJSON(value: unknown): boolean;
};

export function isObject(value: unknown): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value) && !json.isRawJSON(value);
}

export function parseBodyObject(text: string): JsonObject | undefined {
  // Avoid a reviver walk unless an unsafe integer could be present.
  const parsed: unknown = /[0-9]{16}/.test(text)
    ? JSON.parse(text, (_key: string, value: unknown, context?: { source?: string }) => {
        if (typeof value === "number" && !Number.isSafeInteger(value) && context?.source) {
          return json.rawJSON(context.source);
        }
        return value;
      })
    : JSON.parse(text);
  return isObject(parsed) ? parsed : undefined;
}
