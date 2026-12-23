import { describe, expect, it } from "vitest";
import {
  DEFAULT_BETA_FEATURES,
  DEFAULT_ORIGINATOR,
  DEFAULT_UA_VERSION,
  buildDefaultUserAgent,
  readIdentityConfig,
} from "../src/config";
import {
  HOP_BY_HOP_HEADERS,
  IDENTITY_HEADERS,
  ResolvedIdentity,
  projectIdentity,
  projectRequest,
  resolveIdentity,
  uuidv7,
} from "../src/identity";

const FIXED_INSTALLATION = "11111111-1111-1111-1111-111111111111";
const CONFIG_ENV = {
  CODEX_PROXY_INSTALLATION_ID: FIXED_INSTALLATION,
};

function config() {
  return readIdentityConfig(CONFIG_ENV, () => "unused");
}

function deterministicIdentity(incoming: Headers = new Headers()) {
  const ids = [
    "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa",
    "bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb",
    "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
  ];
  return resolveIdentity(incoming, config(), {
    randomUUID: () => ids.shift() ?? "unexpected-id",
    now: () => 1700000000000,
  });
}

describe("identity projection data safety", () => {
  it("preserves unsafe integers when adding client metadata", () => {
    const identity = deterministicIdentity();
    const raw = new TextEncoder().encode('{"value":9007199254740993}');
    const projected = identity.ensureBodyMetadata("application/json", raw);
    expect(new TextDecoder().decode(projected)).toContain("9007199254740993");
  });

  it.each([
    ["{}", '{"workspace":"QA  Team"}', '{"workspace":"QA Team"}'],
    ['{"model":"QA  Team"}', "", "QA Team"],
    ['{"client_metadata":{"x-codex-turn-metadata":"body"}}', "caller  header", "caller header"],
    ['{"client_metadata":{"x-codex-turn-metadata":"  body  value  "}}', "", "body value"],
  ])("shares the canonical turn for %s", (raw, header, expected) => {
    const incoming = new Headers({ "content-type": "application/json" });
    if (header) incoming.set("x-codex-turn-metadata", header);
    const result = projectRequest(deterministicIdentity(incoming), incoming, new TextEncoder().encode(raw));
    const turn = result.headers.get("x-codex-turn-metadata");
    expect(turn).toContain(expected);
    expect(JSON.parse(new TextDecoder().decode(result.body)).client_metadata["x-codex-turn-metadata"]).toBe(turn);
  });

  it.each(["bad\nheader", "非ASCII", "x".repeat(66000)])("keeps unsafe or oversized body values out of headers", (value) => {
    const incoming = new Headers({ "content-type": "application/json" });
    const raw = JSON.stringify({ client_metadata: { "x-codex-turn-metadata": value, other: true } });
    const result = projectRequest(deterministicIdentity(incoming), incoming, new TextEncoder().encode(raw));
    const turn = result.headers.get("x-codex-turn-metadata");
    expect(turn).not.toBe(value);
    expect(JSON.parse(new TextDecoder().decode(result.body)).client_metadata).toEqual({
      "x-codex-turn-metadata": turn, other: true,
    });
  });

  it("keeps caller keys and values separate from integer literals", () => {
    const raw = String.raw`{"value":{},"stringify":true,"\u005f_relay_raw_integer_0__":"\u005f_relay_raw_integer_0__","ids":[9007199254740993,-9007199254740995]}`;
    const result = deterministicIdentity().ensureBodyMetadata("application/json", new TextEncoder().encode(raw));
    const text = new TextDecoder().decode(result);
    expect(text).toContain('"ids":[9007199254740993,-9007199254740995]');
    expect(JSON.parse(text)).toMatchObject({
      value: {}, stringify: true, __relay_raw_integer_0__: "__relay_raw_integer_0__", client_metadata: expect.any(Object),
    });
  });
});

describe("identity configuration", () => {
  it("keeps operator overrides and empty fallback without trimming", () => {
    const custom = readIdentityConfig({ CODEX_PROXY_UA_VERSION: "custom", CODEX_PROXY_ORIGINATOR: " custom ", CODEX_PROXY_UA_OS: "OS", CODEX_PROXY_UA_TERMINAL: "tty", CODEX_PROXY_BETA_FEATURES: " custom beta ", CODEX_PROXY_INSTALLATION_ID: " custom installation " });
    expect(custom.userAgent).toBe(" custom /custom (OS) tty ( custom ; custom)");
    expect(custom.originator).toBe(" custom ");
    expect(custom.betaFeatures).toBe(" custom beta ");
    expect(custom.installationId).toBe(" custom installation ");
    expect(readIdentityConfig({ CODEX_PROXY_USER_AGENT: " full override " }).userAgent).toBe(" full override ");
    const blank = readIdentityConfig({ CODEX_PROXY_USER_AGENT: "", CODEX_PROXY_ORIGINATOR: "", CODEX_PROXY_UA_VERSION: "", CODEX_PROXY_UA_OS: "", CODEX_PROXY_UA_TERMINAL: "", CODEX_PROXY_BETA_FEATURES: "", CODEX_PROXY_INSTALLATION_ID: "" }, () => "generated");
    expect(blank.userAgent).toBe("codex-tui/0.180.0 (Debian 12.0.0; x86_64) xterm-256color (codex-tui; 0.180.0)");
    expect(blank.betaFeatures).toBe(DEFAULT_BETA_FEATURES);
    expect(blank.installationId).toBe("generated");
    expect(readIdentityConfig({ CODEX_PROXY_USER_AGENT: " " }).userAgent).toBe(" ");
  });

  it("builds the captured Codex user-agent shape", () => {
    expect(buildDefaultUserAgent("codex-tui", "0.149.0", "Debian 12.0.0; x86_64", "unknown")).toBe(
      "codex-tui/0.149.0 (Debian 12.0.0; x86_64) unknown (codex-tui; 0.149.0)",
    );
  });

  it("uses the frozen defaults", () => {
    expect(DEFAULT_UA_VERSION).toBe("0.180.0");
    expect(DEFAULT_ORIGINATOR).toBe("codex-tui");
    const value = readIdentityConfig({ CODEX_PROXY_INSTALLATION_ID: FIXED_INSTALLATION }, () => "id");
    expect(value.userAgent).toBe("codex-tui/0.180.0 (Debian 12.0.0; x86_64) xterm-256color (codex-tui; 0.180.0)");
    expect(value.originator).toBe(DEFAULT_ORIGINATOR);
    expect(value.betaFeatures).toBe(DEFAULT_BETA_FEATURES);
    expect(value.installationId).toBe(FIXED_INSTALLATION);
  });
});

describe("uuidv7", () => {
  const fixed = (value: string, at: number) => uuidv7(() => value, at);

  it("lays out the millisecond clock, version and variant bits", () => {
    const id = fixed("aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa", 1700000000000);
    expect(id).toBe("018bcfe5-6800-7aaa-aaaa-aaaaaaaaaaaa");
    expect(id[14]).toBe("7");
    expect(["8", "9", "a", "b"]).toContain(id[19]);
    expect(parseInt(id.replace(/-/g, "").slice(0, 12), 16)).toBe(1700000000000);
  });

  it("keeps all 74 random bits after the v4 version nibble", () => {
    expect(fixed("00000000-0000-4000-8000-000000000000", 0)).toBe("00000000-0000-7000-8000-000000000000");
    expect(fixed("ffffffff-ffff-4fff-bfff-ffffffffffff", 0xffffffffffff)).toBe("ffffffff-ffff-7fff-bfff-ffffffffffff");
  });

  it("orders lexicographically by timestamp for identical entropy", () => {
    const entropy = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const ids = [1, 2, 999].map(offset => fixed(entropy, 1700000000000 + offset));
    expect([...ids].sort()).toEqual(ids);
  });

  it("keeps the installation id on v4 while dynamic ids move to v7", () => {
    const identity = resolveIdentity(new Headers(), readIdentityConfig({}));
    expect(identity.installationId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(identity.sessionId[14]).toBe("7");
    expect(identity.turnId[14]).toBe("7");
    expect(identity.contextWindowId[14]).toBe("7");
  });

  it("passes caller-supplied session and thread ids through untouched", () => {
    const identity = resolveIdentity(
      new Headers({ "session-id": "client-session", "thread-id": "client-thread" }),
      config(),
      { randomUUID: () => "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa", now: () => 1700000000000 },
    );
    expect(identity.sessionId).toBe("client-session");
    expect(identity.threadId).toBe("client-thread");
  });
});

describe("projectIdentity", () => {
  it.each(["codex-tui/old", "codex_exec/old", "curl/8"])("covers caller fixed headers regardless of prefix: %s", userAgent => {
    const incoming = new Headers({ "user-agent": userAgent, originator: userAgent, "x-codex-custom": "keep-me" });
    const profile = readIdentityConfig({ CODEX_PROXY_ORIGINATOR: "operator", CODEX_PROXY_USER_AGENT: "operator-UA" });
    const headers = projectIdentity(resolveIdentity(incoming, profile), incoming);
    expect(headers.get("user-agent")).toBe("operator-UA");
    expect(headers.get("originator")).toBe("operator");
    expect(headers.get("x-codex-custom")).toBe("keep-me");
  });

  it("synthesizes one coherent identity for a non-Codex client", () => {
    const identity = deterministicIdentity(new Headers({ "user-agent": "curl/8.0" }));
    const headers = projectIdentity(identity, new Headers({ "user-agent": "curl/8.0" }));
    const session = headers.get("session-id");

    expect(headers.get("user-agent")).toBe(config().userAgent);
    expect(headers.get("originator")).toBe(DEFAULT_ORIGINATOR);
    expect(session).toBe("018bcfe5-6800-7aaa-aaaa-aaaaaaaaaaaa");
    expect(headers.get("thread-id")).toBe(session);
    expect(headers.get("x-client-request-id")).toBe(session);
    expect(headers.get("x-codex-window-id")).toBe(`${session}:0`);
    // A real main `/responses` turn carries neither of these as HTTP headers.
    expect(headers.has("accept-encoding")).toBe(false);
    expect(headers.has("x-codex-installation-id")).toBe(false);

    const turnMetadata = JSON.parse(headers.get("x-codex-turn-metadata") ?? "{}");
    expect(turnMetadata).toMatchObject({
      installation_id: FIXED_INSTALLATION,
      session_id: session,
      thread_id: session,
      turn_id: "018bcfe5-6800-7bbb-bbbb-bbbbbbbbbbbb",
      window_id: `${session}:0`,
      request_kind: "turn",
      thread_source: "user",
      sandbox: "seccomp",
      sandbox_mode: "workspace-write",
      workspace_kind: "projectless",
      window_number: 0,
      context_window_id: "018bcfe5-6800-7ccc-8ccc-cccccccccccc",
      history_initialization: "new",
      root_turn_id: "018bcfe5-6800-7bbb-bbbb-bbbbbbbbbbbb",
      turn_trigger: "user",
      auto_review_enabled: false,
      node_repl_auto_review_required: false,
      node_repl_disabled: false,
      analytics_enabled: false,
      turn_started_at_unix_ms: 1700000000000,
    });
    // No request model or operator-supplied agent name in this fixture.
    expect(turnMetadata).not.toHaveProperty("model");
    expect(turnMetadata).not.toHaveProperty("agent_name");
    // Field order is part of the observable fingerprint.
    expect(Object.keys(turnMetadata)).toEqual([
      "installation_id",
      "session_id",
      "thread_id",
      "turn_id",
      "window_id",
      "window_number",
      "context_window_id",
      "request_kind",
      "history_initialization",
      "root_turn_id",
      "thread_source",
      "turn_trigger",
      "sandbox",
      "sandbox_mode",
      "auto_review_enabled",
      "node_repl_auto_review_required",
      "node_repl_disabled",
      "turn_started_at_unix_ms",
      "analytics_enabled",
      "workspace_kind",
    ]);
  });

  it("replaces caller Codex UA and originator while preserving dynamic fields", () => {
    const incoming = new Headers({
      "user-agent": "codex-tui/0.145.0 (Ubuntu 24.04; x86_64) WezTerm (codex-tui; 0.145.0)",
      originator: "codex-tui",
      "session-id": "client-session",
      "thread-id": "client-thread",
      "x-client-request-id": "client-request",
      "x-codex-window-id": "client-window",
      "x-codex-installation-id": "client-installation",
      "x-codex-beta-features": "client-beta",
      "x-codex-turn-metadata": '{"client":true}',
    });

    const identity = deterministicIdentity(incoming);
    const headers = projectIdentity(identity, incoming);

    expect(headers.get("user-agent")).toBe(config().userAgent);
    expect(headers.get("originator")).toBe(config().originator);
    expect(headers.get("session-id")).toBe("client-session");
    expect(headers.get("thread-id")).toBe("client-thread");
    expect(headers.get("x-client-request-id")).toBe("client-request");
    expect(headers.get("x-codex-window-id")).toBe("client-window");
    expect(headers.has("x-codex-installation-id")).toBe(false);
    expect(headers.get("x-codex-beta-features")).toBe("client-beta");
    expect(headers.get("x-codex-turn-metadata")).toBe('{"client":true}');
  });

  it("derives window id and client request id from the thread id, not the session id", () => {
    const incoming = new Headers({
      "session-id": "client-session",
      "thread-id": "client-thread",
    });

    const headers = projectIdentity(deterministicIdentity(incoming), incoming);

    expect(headers.get("session-id")).toBe("client-session");
    expect(headers.get("thread-id")).toBe("client-thread");
    expect(headers.get("x-client-request-id")).toBe("client-thread");
    expect(headers.get("x-codex-window-id")).toBe("client-thread:0");

    const turnMetadata = JSON.parse(headers.get("x-codex-turn-metadata") ?? "{}");
    expect(turnMetadata.window_id).toBe("client-thread:0");
    expect(turnMetadata.session_id).toBe("client-session");
    expect(turnMetadata.thread_id).toBe("client-thread");
  });

  it("prefers hyphenated aliases and emits exactly one canonical identity header", () => {
    const incoming = new Headers();
    incoming.set("session_id", "underscore-session");
    incoming.set("session-id", "hyphen-session");
    incoming.set("thread_id", "underscore-thread");
    incoming.set("thread-id", "hyphen-thread");

    const headers = projectIdentity(deterministicIdentity(incoming), incoming);

    expect(headers.get("session-id")).toBe("hyphen-session");
    expect(headers.get("thread-id")).toBe("hyphen-thread");
    expect(headers.has("session_id")).toBe(false);
    expect(headers.has("thread_id")).toBe(false);
    const projectedIdentityNames = Array.from(headers.keys()).filter((name) =>
      IDENTITY_HEADERS.includes(name as (typeof IDENTITY_HEADERS)[number]),
    );
    expect(projectedIdentityNames).toHaveLength(8);
    expect(new Set(projectedIdentityNames).size).toBe(8);
  });

  it("passes through ordinary headers and strips request hop-by-hop headers", () => {
    const incoming = new Headers({
      authorization: "Bearer sk-test",
      "content-type": "application/json",
      host: "relay.example",
      connection: "keep-alive",
      "proxy-authorization": "Basic secret",
      "transfer-encoding": "chunked",
    });

    const headers = projectIdentity(deterministicIdentity(incoming), incoming);

    expect(headers.get("authorization")).toBe("Bearer sk-test");
    expect(headers.get("content-type")).toBe("application/json");
    for (const name of HOP_BY_HOP_HEADERS) {
      expect(headers.has(name)).toBe(false);
    }
  });
});

describe("identity body projection", () => {
  it("injects metadata into a JSON object and keeps it coherent with headers", () => {
    const identity = deterministicIdentity();
    const body = new TextEncoder().encode('{"model":"gpt-5.6-terra","stream":true}');
    const projected = identity.ensureBodyMetadataResult("application/json", body);
    const value = JSON.parse(new TextDecoder().decode(projected.body));
    const headers = projectIdentity(identity, new Headers(), projected.turnMetadata);
    const turnMetadata = JSON.parse(headers.get("x-codex-turn-metadata") ?? "{}");

    expect(value).toMatchObject({ model: "gpt-5.6-terra", stream: true });
    expect(value.client_metadata).toMatchObject({
      "x-codex-installation-id": FIXED_INSTALLATION,
      "x-codex-window-id": headers.get("x-codex-window-id"),
      thread_id: headers.get("thread-id"),
      session_id: headers.get("session-id"),
      turn_id: turnMetadata.turn_id,
      root_turn_id: turnMetadata.turn_id,
      originator: headers.get("originator"),
      "x-codex-turn-metadata": headers.get("x-codex-turn-metadata"),
    });
  });

  it("keeps the installation id in the body even though no header is sent", () => {
    const identity = deterministicIdentity();
    const headers = projectIdentity(identity, new Headers());
    const body = new TextEncoder().encode('{"model":"m"}');
    const value = JSON.parse(
      new TextDecoder().decode(identity.ensureBodyMetadata("application/json", body)),
    );

    expect(headers.has("x-codex-installation-id")).toBe(false);
    expect(value.client_metadata["x-codex-installation-id"]).toBe(FIXED_INSTALLATION);
  });

  it("escapes non-ASCII turn metadata so it stays a valid header value", () => {
    // Upstream serializes this blob with to_ascii_json_string
    // (codex-rs/utils/string/src/json.rs:46) precisely so it survives an
    // ASCII-only transport. Built directly rather than through a non-ASCII
    // request header, which is a separate concern.
    const identity = new ResolvedIdentity(
      "codex-tui/0.149.0 (Debian 12.0.0; x86_64) unknown (codex-tui; 0.149.0)",
      "codex-tui",
      "session",
      "t\u00e9st-\u4e2d\u6587",
      "request",
      "window",
      FIXED_INSTALLATION,
      "beta",
      "turn",
      1700000000000,
      "context",
      "seccomp",
      "workspace-write",
      "projectless",
      "",
    );

    const raw = identity.turnMetadataJson();

    expect(raw).toMatch(/^[\u0000-\u007f]*$/);
    expect(raw).toContain("\\u00e9");
    expect(raw).not.toContain("\u00e9");
    expect(JSON.parse(raw).thread_id).toBe("t\u00e9st-\u4e2d\u6587");
  });

  it("takes the turn-metadata model from the body when it is projected", () => {
    const identity = deterministicIdentity();
    const body = new TextEncoder().encode('{"model":"gpt-5.6-terra","stream":true}');
    const projected = identity.ensureBodyMetadataResult("application/json", body);
    const headers = projectIdentity(identity, new Headers(), projected.turnMetadata);

    expect(projected.turnMetadata).toBe(headers.get("x-codex-turn-metadata"));
    const turnMetadata = JSON.parse(headers.get("x-codex-turn-metadata") ?? "{}");
    expect(turnMetadata.model).toBe("gpt-5.6-terra");
    expect(turnMetadata.workspace_kind).toBe("projectless");
  });

  it("uses the operator profile and shares one serialized turn with the body", () => {
    const profile = readIdentityConfig({
      CODEX_PROXY_TURN_SANDBOX: "custom", CODEX_PROXY_TURN_SANDBOX_MODE: "read-only",
      CODEX_PROXY_TURN_WORKSPACE_KIND: "project", CODEX_PROXY_TURN_AGENT_NAME: "agent",
    });
    const identity = resolveIdentity(new Headers(), profile);
    const input = new TextEncoder().encode(JSON.stringify({ model: "模型".repeat(256) }));
    const projected = identity.ensureBodyMetadataResult("application/json", input);
    const turn = projectIdentity(identity, new Headers(), projected.turnMetadata).get("x-codex-turn-metadata")!;
    const metadata = JSON.parse(new TextDecoder().decode(projected.body)).client_metadata;
    expect(Object.keys(metadata)).toHaveLength(8);
    expect(metadata["x-codex-turn-metadata"]).toBe(turn);
    expect(Object.keys(JSON.parse(turn))).toHaveLength(22);
    expect(JSON.parse(turn)).toMatchObject({
      sandbox: "custom", sandbox_mode: "read-only", workspace_kind: "project",
      agent_name: "agent", model: "模型".repeat(256),
    });
  });

  it("keeps numbered windows consistent with the caller hint", () => {
    const identity = deterministicIdentity(new Headers({ "x-codex-window-id": "thread:2" }));
    expect(JSON.parse(identity.turnMetadataJson())).toMatchObject({ window_id: "thread:2", window_number: 2 });
  });

  it.each([
    ['{"turn_id":"child","root_turn_id":"root"}', "child", "root"],
    ['{"turn_id":"child"}', "child", "child"],
    ["not-json", undefined, undefined],
  ])("honors supplied turn IDs without rewriting %s", (raw, turn, root) => {
    const identity = deterministicIdentity(new Headers({ "x-codex-turn-metadata": raw }));
    const body = identity.ensureBodyMetadata("application/json", new TextEncoder().encode("{}"));
    const metadata = JSON.parse(new TextDecoder().decode(body)).client_metadata;
    expect(metadata["x-codex-turn-metadata"]).toBe(raw);
    expect(metadata.turn_id).toBe(turn ?? identity.turnId);
    expect(metadata.root_turn_id).toBe(root ?? identity.turnId);
  });

  it("preserves an explicit empty JSON turn in both locations", () => {
    const headers = new Headers({ "x-codex-turn-metadata": "{}" });
    const identity = deterministicIdentity(headers);
    const result = identity.ensureBodyMetadataResult("application/json", new TextEncoder().encode('{"model":"m"}'));
    expect(projectIdentity(identity, headers, result.turnMetadata).get("x-codex-turn-metadata")).toBe("{}");
    expect(JSON.parse(new TextDecoder().decode(result.body)).client_metadata["x-codex-turn-metadata"]).toBe("{}");
  });

  it("leaves an existing client_metadata body byte-for-byte unchanged", () => {
    const identity = deterministicIdentity();
    const original = new TextEncoder().encode(
      '{ "model": "m", "client_metadata": {"x-codex-installation-id":"real"} }',
    );

    expect(identity.ensureBodyMetadata("application/json", original)).toEqual(original);
  });

  it.each([
    ["text/plain", "not json"],
    ["application/json", "{bad"],
    ["application/json", "[1,2,3]"],
    ["application/json", "42"],
    [undefined, '{"model":"m"}'],
  ])("leaves non-object or non-JSON body %j unchanged", (contentType, raw) => {
    const identity = deterministicIdentity();
    const original = new TextEncoder().encode(raw);
    expect(identity.ensureBodyMetadata(contentType, original)).toEqual(original);
  });
});
