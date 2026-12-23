/**
 * Antigravity ingress, end to end through the shared pipeline.
 *
 * The cloak's own behaviour is covered in `cloak.test.ts`; this file asserts the
 * things that only hold when the Worker is wired together -- that the projection
 * runs *before* egress and that the egress guarantees the architecture depends on
 * (mandatory relay, bounded body) still hold with the cloak in place.
 *
 * The credential is deliberately asserted verbatim: this Worker holds no Google
 * credential of its own, so a request that reaches the relay without the caller's
 * `authorization` is broken no matter how convincing its user agent looks.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";
import worker, { type Env } from "../src/index";
import { asUpstream } from "./support/relay-stub";

const MEASURED_USER_AGENT =
  "antigravity/cli/1.5.27 (aidev_client; os_type=linux; arch=amd64; cl=1039158183; auth_method=consumer)";

const ENV: Env = {
  EGRESS_RELAY_URL: "https://relay.internal.example/v1/forward",
  EGRESS_RELAY_KEY_ID: "key-1",
  EGRESS_RELAY_SECRET: "integration-test-secret",
  ALLOWED_UPSTREAM_HOSTS: "",
};

// `vi.spyOn` returns the existing spy when `fetch` is already spied, so call counts
// would otherwise accumulate across tests and every `toHaveBeenCalledTimes(1)`
// assertion after the first would fail for the wrong reason.
beforeEach(() => {
  vi.restoreAllMocks();
});

function context(): ExecutionContext {
  return {
    waitUntil: vi.fn(),
    passThroughOnException: vi.fn(),
  } as unknown as ExecutionContext;
}

function captureRelay(response = new Response('{"ok":true}', { status: 200 })) {
  return vi.spyOn(globalThis, "fetch").mockResolvedValue(asUpstream(response));
}

function sentRequest(spy: ReturnType<typeof captureRelay>): Request {
  return spy.mock.calls[0]?.[0] as Request;
}

/** Base64url → bytes, without pulling in a dependency for four lines. */
function decodeBase64Url(encoded: string): Uint8Array {
  const base64 = encoded.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
}

/**
 * The headers the Worker asked the relay to send upstream.
 *
 * They do not travel as HTTP headers on the Worker→relay hop: the projected set
 * is canonicalized, base64url-encoded and carried in the signed envelope, so it
 * has to be decoded before it can be asserted. Reading it from the envelope is
 * also a check in its own right -- identity that never reaches the envelope never
 * reaches upstream.
 */
function relayedHeaders(sent: Request): Headers {
  const encoded = sent.headers.get("x-egress-relay-headers");
  expect(encoded).not.toBeNull();
  const canonical = new TextDecoder().decode(decodeBase64Url(encoded as string));
  const headers = new Headers();
  for (const line of canonical.split("\n")) {
    const separator = line.indexOf(":");
    if (separator > 0) {
      headers.set(line.slice(0, separator).trim(), line.slice(separator + 1).trim());
    }
  }
  return headers;
}

function upstreamRequest(
  path = "daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
  body = '{"metadata":{"ideType":"VSCODE"}}',
): Request {
  return new Request("https://worker.example/" + path, {
    method: "POST",
    headers: {
      authorization: "Bearer caller-token",
      "content-type": "application/json",
      "accept-encoding": "gzip",
      "x-goog-api-client": "gl-node/22.0.0",
    },
    body,
  });
}

describe("agy ingress", () => {
  it("projects the measured identity before egress", async () => {
    const spy = captureRelay();
    const response = await worker.fetch(upstreamRequest(), ENV, context());

    expect(response.status).toBe(200);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(relayedHeaders(sentRequest(spy)).get("user-agent")).toBe(MEASURED_USER_AGENT);
  });

  it("forwards the caller's credential untouched", async () => {
    const spy = captureRelay();
    await worker.fetch(upstreamRequest(), ENV, context());
    expect(relayedHeaders(sentRequest(spy)).get("authorization")).toBe("Bearer caller-token");
  });

  it("drops the identity headers a foreign client sent", async () => {
    const spy = captureRelay();
    await worker.fetch(upstreamRequest(), ENV, context());
    expect(relayedHeaders(sentRequest(spy)).get("x-goog-api-client")).toBeNull();
  });

  it("replaces the caller's ideType in the relayed body", async () => {
    const spy = captureRelay();
    await worker.fetch(upstreamRequest(), ENV, context());
    const sent = JSON.parse(await sentRequest(spy).text());
    expect(sent.metadata.ideType).toBe("ANTIGRAVITY");
  });

  it("leaves an unrecognised endpoint's body alone", async () => {
    const spy = captureRelay();
    const body = '{"metadata":{"ideType":"VSCODE"}}';
    await worker.fetch(
      upstreamRequest("daily-cloudcode-pa.googleapis.com/v1/unknown", body),
      ENV,
      context(),
    );
    expect(await sentRequest(spy).text()).toBe(body);
  });

  it("fails closed when the relay is not configured", async () => {
    const spy = captureRelay();
    const response = await worker.fetch(upstreamRequest(), {} as Env, context());
    expect(response.status).toBeGreaterThanOrEqual(500);
    expect(spy).not.toHaveBeenCalled();
  });

  it("rejects a body over the configured ceiling without reaching the relay", async () => {
    const spy = captureRelay();
    const response = await worker.fetch(
      upstreamRequest("daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", "123456789"),
      { ...ENV, AGY_PROXY_MAX_BODY_BYTES: "8" },
      context(),
    );
    expect(response.status).toBe(413);
    expect(spy).not.toHaveBeenCalled();
  });

  it("accepts a body exactly at the ceiling", async () => {
    const spy = captureRelay();
    const response = await worker.fetch(
      upstreamRequest("daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", "12345678"),
      { ...ENV, AGY_PROXY_MAX_BODY_BYTES: "8" },
      context(),
    );
    expect(response.status).toBe(200);
    expect(spy).toHaveBeenCalledTimes(1);
  });
});
