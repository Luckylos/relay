import { isObject, parseBodyObject } from "./json";
import { normalizeHeaderValue } from "./relay/protocol";
import type { IdentityConfig } from "./config";

export const IDENTITY_HEADERS = [
  "user-agent",
  "originator",
  "session-id",
  "session_id",
  "thread-id",
  "thread_id",
  "x-client-request-id",
  "x-codex-window-id",
  "x-codex-installation-id",
  "x-codex-beta-features",
  "x-codex-turn-metadata",
  "accept-encoding",
] as const;

export const HOP_BY_HOP_HEADERS = [
  "host",
  "content-length",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "upgrade",
  "proxy-authorization",
  "proxy-connection",
] as const;

export interface IdentityDependencies {
  randomUUID: () => string;
  now: () => number;
}

// UUIDv4 and UUIDv7 share the final 74 random bits and RFC variant.
// Replace only the timestamp and version, preserving the entire suffix.
export function uuidv7(randomUUID: () => string, timestampMs: number): string {
  const time = timestampMs.toString(16).padStart(12, "0");
  return `${time.slice(0, 8)}-${time.slice(8)}-7${randomUUID().slice(15)}`;
}

const runtimeDependencies: IdentityDependencies = {
  randomUUID: () => crypto.randomUUID(),
  now: () => Date.now(),
};

function getHeader(headers: Headers, name: string): string {
  return headers.get(name) ?? "";
}

/// Upstream serializes the turn-metadata blob with `to_ascii_json_string`
/// (codex-rs/utils/string/src/json.rs:46) so it stays parseable JSON while
/// remaining safe for ASCII-only transports such as HTTP headers.
function toAsciiJson(value: unknown): string {
  return JSON.stringify(value).replace(
    /[\u0080-\uffff]/g,
    (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

export class ResolvedIdentity {
  constructor(
    readonly userAgent: string,
    readonly originator: string,
    readonly sessionId: string,
    readonly threadId: string,
    readonly requestId: string,
    readonly windowId: string,
    readonly installationId: string,
    readonly betaFeatures: string,
    readonly turnId: string,
    readonly turnStartedAtUnixMs: number,
    readonly contextWindowId: string,
    readonly turnSandbox: string,
    readonly turnSandboxMode: string,
    readonly turnWorkspaceKind: string,
    readonly turnAgentName: string,
    readonly clientTurnMetadata?: string,
  ) {}

  ensureBodyMetadata(contentType: string | null | undefined, body: Uint8Array): Uint8Array {
    return this.ensureBodyMetadataResult(contentType, body).body;
  }

  // Share the exact serialized metadata with the header on the same request.
  ensureBodyMetadataResult(
    contentType: string | null | undefined,
    body: Uint8Array,
    turnBudget = Infinity,
  ): { body: Uint8Array; turnMetadata?: string } {
    if (!contentType?.toLowerCase().includes("application/json")) {
      return { body };
    }

    let object;
    try {
      object = parseBodyObject(new TextDecoder().decode(body));
    } catch {
      return { body };
    }

    if (!object) return { body };

    // Bound only the optional header copy. ASCII escaping costs up to six
    // bytes per UTF-16 unit and the relay caps all canonical headers at 64 KiB.
    const model = typeof object.model === "string" && object.model.length <= 512
      ? object.model : undefined;
    const turnMetadata = this.turnMetadataJson(model, turnBudget);
    const metadata = object.client_metadata;
    if (isObject(metadata) && typeof metadata["x-codex-turn-metadata"] === "string") {
      // An explicit header wins. Only promote a body-only hint if it fits
      // the remaining budget and can safely travel as an HTTP header.
      const existing = metadata["x-codex-turn-metadata"];
      let turn = turnMetadata;
      if (!this.clientTurnMetadata && existing.length <= Math.min(turnBudget, TURN_BUDGET)
          && /^[\t\x20-\x7e]+$/.test(existing)) {
        turn = normalizeHeaderValue(existing) || turn;
      }
      if (existing === turn) return { body, turnMetadata: turn };
      metadata["x-codex-turn-metadata"] = turn;
      return { body: new TextEncoder().encode(JSON.stringify(object)), turnMetadata: turn };
    }
    if (Object.prototype.hasOwnProperty.call(object, "client_metadata")) {
      return { body, turnMetadata };
    }

    object.client_metadata = this.clientMetadata(turnMetadata);
    return { body: new TextEncoder().encode(JSON.stringify(object)), turnMetadata };
  }

  turnMetadataJson(model?: string, budget = Infinity): string {
    if (this.clientTurnMetadata) {
      return normalizeHeaderValue(this.clientTurnMetadata);
    }

    const number = Number(/:(\d+)$/.exec(this.windowId)?.[1]);
    const fields = {
      installation_id: this.installationId,
      session_id: this.sessionId,
      thread_id: this.threadId,
      turn_id: this.turnId,
      window_id: this.windowId,
      window_number: Number.isSafeInteger(number) ? number : 0,
      context_window_id: this.contextWindowId,
      request_kind: "turn",
      history_initialization: "new",
      root_turn_id: this.turnId,
      thread_source: "user",
      turn_trigger: "user",
      sandbox: this.turnSandbox,
      sandbox_mode: this.turnSandboxMode,
      auto_review_enabled: false,
      node_repl_auto_review_required: false,
      node_repl_disabled: false,
      turn_started_at_unix_ms: this.turnStartedAtUnixMs,
      analytics_enabled: false,
      ...(model ? { model } : {}),
      ...(this.turnAgentName ? { agent_name: this.turnAgentName } : {}),
      workspace_kind: this.turnWorkspaceKind,
    };
    const full = normalizeHeaderValue(toAsciiJson(fields));
    if (full.length <= budget) return full;

    // Keep the original nine core fields when the additional TUI details
    // would overflow the relay block. Never truncate a caller's header.
    return normalizeHeaderValue(toAsciiJson({
      installation_id: fields.installation_id,
      session_id: fields.session_id,
      thread_id: fields.thread_id,
      turn_id: fields.turn_id,
      window_id: fields.window_id,
      request_kind: fields.request_kind,
      thread_source: fields.thread_source,
      sandbox: fields.sandbox,
      turn_started_at_unix_ms: fields.turn_started_at_unix_ms,
    }));
  }

  private clientMetadata(turnMetadata: string): Record<string, unknown> {
    let turnId = this.turnId;
    let rootTurnId = turnId;
    if (this.clientTurnMetadata) {
      // Read only ID hints when filling missing body metadata. Keep the wire string intact.
      let hints: unknown;
      try {
        hints = JSON.parse(turnMetadata);
      } catch {
        // Opaque caller values are supported.
      }
      if (hints && typeof hints === "object") {
        const { turn_id, root_turn_id } = hints as Record<string, unknown>;
        if (typeof turn_id === "string" && turn_id) turnId = turn_id;
        rootTurnId = typeof root_turn_id === "string" && root_turn_id ? root_turn_id : turnId;
      }
    }
    return {
      originator: this.originator,
      "x-codex-window-id": this.windowId,
      session_id: this.sessionId,
      thread_id: this.threadId,
      turn_id: turnId,
      root_turn_id: rootTurnId,
      "x-codex-installation-id": this.installationId,
      "x-codex-turn-metadata": turnMetadata,
    };
  }
}

export function resolveIdentity(
  incoming: Headers,
  config: IdentityConfig,
  dependencies: IdentityDependencies = runtimeDependencies,
): ResolvedIdentity {
  const clientSession = getHeader(incoming, "session-id") || getHeader(incoming, "session_id");
  const clientThread = getHeader(incoming, "thread-id") || getHeader(incoming, "thread_id");
  const clientRequestId = getHeader(incoming, "x-client-request-id");
  const clientWindow = getHeader(incoming, "x-codex-window-id");
  const clientInstallation = getHeader(incoming, "x-codex-installation-id");
  const clientBeta = getHeader(incoming, "x-codex-beta-features");
  const clientTurnMetadata = getHeader(incoming, "x-codex-turn-metadata");

  const userAgent = config.userAgent;
  const originator = config.originator;
  const turnStartedAtUnixMs = dependencies.now();
  const sessionId = clientSession || uuidv7(dependencies.randomUUID, turnStartedAtUnixMs);
  const threadId = clientThread || sessionId;
  const installationId = clientInstallation || config.installationId;
  // Upstream formats the window id from the thread id, not the session id:
  // `Session::current_window_id()` builds `{thread_id}:{window_number}`
  // (codex-rs/core/src/session/mod.rs:3741) and codex-rs/core/tests/responses_headers.rs:109
  // asserts `{thread_id}:0` for a fresh window.
  const windowId = clientWindow || `${threadId}:0`;
  // Upstream sends the thread id as x-client-request-id
  // (codex-rs/codex-api/src/endpoint/responses.rs:89).
  const requestId = clientRequestId || threadId;
  const betaFeatures = clientBeta || config.betaFeatures;

  return new ResolvedIdentity(
    userAgent,
    originator,
    sessionId,
    threadId,
    requestId,
    windowId,
    installationId,
    betaFeatures,
    uuidv7(dependencies.randomUUID, turnStartedAtUnixMs),
    turnStartedAtUnixMs,
    clientTurnMetadata ? "" : uuidv7(dependencies.randomUUID, turnStartedAtUnixMs),
    config.turnSandbox,
    config.turnSandboxMode,
    config.turnWorkspaceKind,
    config.turnAgentName,
    clientTurnMetadata || undefined,
  );
}

export function projectRequest(identity: ResolvedIdentity, incoming: Headers, body: Uint8Array) {
  const { headers, budget } = baseHeaders(identity, incoming);
  const projected = identity.ensureBodyMetadataResult(incoming.get("content-type"), body, budget);
  headers.set("x-codex-turn-metadata", projected.turnMetadata ?? identity.turnMetadataJson(undefined, budget));
  return { headers, body: projected.body };
}

export function projectIdentity(
  identity: ResolvedIdentity,
  incoming: Headers,
  turnMetadata = identity.turnMetadataJson(),
): Headers {
  const { headers: output } = baseHeaders(identity, incoming);
  output.set("x-codex-turn-metadata", turnMetadata);
  return output;
}

// Match MAX_CANONICAL_HEADERS_BYTES in the Rust relay. Canonical lines
// include a colon and LF. Generated turn metadata is ASCII.
const TURN_BUDGET = 64 * 1024 - "x-codex-turn-metadata:\n".length;

function baseHeaders(identity: ResolvedIdentity, incoming: Headers) {
  const output = new Headers();
  let budget = TURN_BUDGET;
  function set(name: string, value: string) {
    output.set(name, value);
    // An upper bound avoids a second header walk and UTF-8 scans on small requests.
    budget -= name.length + 2 + 3 * value.length;
  }

  for (const [name, value] of incoming) {
    if (
      HOP_BY_HOP_HEADERS.includes(name as (typeof HOP_BY_HOP_HEADERS)[number]) ||
      IDENTITY_HEADERS.includes(name as (typeof IDENTITY_HEADERS)[number])
    ) {
      continue;
    }
    set(name, value);
  }

  set("user-agent", identity.userAgent);
  set("originator", identity.originator);
  set("session-id", identity.sessionId);
  set("thread-id", identity.threadId);
  set("x-client-request-id", identity.requestId);
  set("x-codex-window-id", identity.windowId);
  set("x-codex-beta-features", identity.betaFeatures);

  // Recount only large requests. Caller-provided metadata always passes through.
  if (budget < TURN_BUDGET / 2 && !identity.clientTurnMetadata) {
    budget = TURN_BUDGET;
    for (const [name, value] of output) {
      const bytes = /[^\x00-\x7f]/.test(value) ? new TextEncoder().encode(value).length : value.length;
      budget -= name.length + 2 + bytes;
    }
  }
  return { headers: output, budget };
}
