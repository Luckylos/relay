/**
 * The Antigravity CLI cloak.
 *
 * What these tests are allowed to assert, and what they are not. The pinned
 * values come from a real capture (`docs/baselines/agy-2026-12-09/`), so
 * asserting them is asserting a measurement. The *behaviour* assertions --
 * rebuild rather than merge, credentials untouched, idempotency, endpoint
 * classification, no invented headers -- hold whatever the pinned values become,
 * and those are the ones that would catch a regression.
 *
 * One test deserves its own note: the absence of `x-goog-api-client` and
 * friends. The binary contains those strings, and it would be easy to add them
 * "because a real Googler client sends them". The capture says otherwise, so the
 * test pins the absence -- a cloak that emits headers the real client never sends
 * is a fingerprint, not a disguise.
 */
import { describe, expect, it } from "vitest";
import { transformBody } from "../src/cloak/body";
import { classifyEndpoint } from "../src/cloak/endpoint";
import {
  buildCloakHeaders,
  CREDENTIAL_HEADERS,
  isManagedCloakHeader,
} from "../src/cloak/headers";
import { projectAgyRequest } from "../src/cloak/index";
import {
  cloakUserAgent,
  DEFAULT_CLOAK_PROFILE,
  readCloakProfile,
} from "../src/cloak/profile";

/** Verbatim from docs/baselines/agy-2026-12-09/agy-codeassist-handshake.json. */
const MEASURED_USER_AGENT =
  "antigravity/cli/1.5.27 (aidev_client; os_type=linux; arch=amd64; cl=1039158183; auth_method=consumer)";

const UPSTREAM = "https://worker.example/daily-cloudcode-pa.googleapis.com";

function headersOf(entries: string[][]): Headers {
  return new Headers(entries.map(([name, value]) => [name, value] as [string, string]));
}

describe("profile", () => {
  it("rebuilds the exact user agent the baseline measured", () => {
    expect(cloakUserAgent(DEFAULT_CLOAK_PROFILE)).toBe(MEASURED_USER_AGENT);
  });

  it("defaults every component to the measured value", () => {
    expect(readCloakProfile({})).toEqual(DEFAULT_CLOAK_PROFILE);
  });

  it("uses an override when it is set", () => {
    const profile = readCloakProfile({
      AGY_CLOAK_CLI_VERSION: "1.5.28",
      AGY_CLOAK_CLIENT_TAG: "42",
      AGY_CLOAK_IDE_TYPE: "ANTIGRAVITY_INSIDERS",
    });
    expect(cloakUserAgent(profile)).toBe(
      MEASURED_USER_AGENT.replace("1.5.27", "1.5.28").replace("1039158183", "42"),
    );
    expect(profile.ideType).toBe("ANTIGRAVITY_INSIDERS");
  });

  it("treats a blank override as absent rather than as an empty component", () => {
    const profile = readCloakProfile({
      AGY_CLOAK_CLI_VERSION: "",
      AGY_CLOAK_OS: "   ",
      AGY_CLOAK_AUTH_METHOD: "",
    });
    expect(cloakUserAgent(profile)).toBe(MEASURED_USER_AGENT);
  });

  it("trims surrounding whitespace from an override", () => {
    const profile = readCloakProfile({ AGY_CLOAK_ARCH: "  x86  " });
    expect(profile.arch).toBe("x86");
  });
});

describe("classifyEndpoint", () => {
  it("classifies the `/v1internal:` operations as internal", () => {
    for (const operation of [
      "loadCodeAssist",
      "fetchAvailableModels",
      "retrieveUserQuotaSummary",
      "streamGenerateContent",
    ]) {
      expect(classifyEndpoint(`/daily-cloudcode-pa.googleapis.com/v1internal:` + operation)).toBe(
        "internal",
      );
    }
  });

  it("ignores the query string the streaming calls carry", () => {
    expect(
      classifyEndpoint(
        "/daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse",
      ),
    ).toBe("internal");
  });

  it("classifies the userinfo surface as oauth", () => {
    expect(classifyEndpoint("/www.googleapis.com/oauth2/v2/userinfo")).toBe("oauth");
  });

  it("classifies the token host as other, which also shapes nothing", () => {
    // `/token` carries no oauth marker in its *path*: the host does, and the
    // classification only sees the path after the routing segment. The result is
    // "other", which forwards the body untouched -- exactly what "oauth" would
    // have done, so nothing downstream depends on telling them apart.
    expect(classifyEndpoint("/oauth2.googleapis.com/token")).toBe("other");
  });

  it("tolerates a trailing slash", () => {
    expect(classifyEndpoint("/daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist/")).toBe(
      "internal",
    );
  });

  it("classifies anything it does not recognise as other", () => {
    expect(classifyEndpoint("/daily-cloudcode-pa.googleapis.com/v1/unknown")).toBe("other");
    expect(classifyEndpoint("/")).toBe("other");
    expect(classifyEndpoint("")).toBe("other");
  });
});

describe("body", () => {
  const options = { endpoint: "internal" as const, profile: DEFAULT_CLOAK_PROFILE };

  it("declares the measured ideType on an internal request", () => {
    const out = transformBody(new TextEncoder().encode(`{"project":"p"}`), options);
    const body = JSON.parse(new TextDecoder().decode(out));
    expect(body.metadata).toEqual({ ideType: "ANTIGRAVITY" });
    expect(body.project).toBe("p");
  });

  it("overwrites a caller's ideType instead of forwarding it", () => {
    const out = transformBody(
      new TextEncoder().encode(`{"metadata":{"ideType":"VSCODE","other":1}}`),
      options,
    );
    expect(JSON.parse(new TextDecoder().decode(out)).metadata).toEqual({
      ideType: "ANTIGRAVITY",
      other: 1,
    });
  });

  it("leaves the generate envelope alone", () => {
    const request = { model: "gemini-3.1-pro", project: "p", request: { contents: [] } };
    const out = transformBody(
      new TextEncoder().encode(JSON.stringify({ metadata: { ideType: "ANTIGRAVITY" }, ...request })),
      options,
    );
    const body = JSON.parse(new TextDecoder().decode(out));
    expect(body.request).toEqual(request.request);
    expect(body.model).toBe(request.model);
    expect(body.project).toBe(request.project);
  });

  it("forwards a body it cannot parse byte-for-byte", () => {
    const raw = new TextEncoder().encode("not json at all");
    expect(transformBody(raw, options)).toEqual(raw);
  });

  it("forwards a JSON body that is not an object", () => {
    const raw = new TextEncoder().encode("[1,2,3]");
    expect(transformBody(raw, options)).toEqual(raw);
  });

  it("shapes nothing on the oauth and unknown endpoints", () => {
    const raw = new TextEncoder().encode(`{"metadata":{"ideType":"VSCODE"}}`);
    for (const endpoint of ["oauth", "other"] as const) {
      expect(transformBody(raw, { endpoint, profile: DEFAULT_CLOAK_PROFILE })).toEqual(raw);
    }
  });
});

describe("headers", () => {
  const profile = DEFAULT_CLOAK_PROFILE;

  function incoming(): Headers {
    return headersOf([
      ["authorization", "Bearer caller-token"],
      ["x-goog-api-key", "caller-key"],
      ["x-api-key", "caller-anthropic-key"],
      ["content-type", "application/json; charset=utf-8"],
      ["accept", "text/event-stream"],
      ["accept-encoding", "gzip"],
      ["user-agent", "some-other-client/9.9"],
      ["x-goog-api-client", "gl-node/22.0.0"],
      ["x-goog-user-project", "caller-project"],
      ["x-stainless-lang", "js"],
      ["anthropic-version", "2023-06-01"],
    ]);
  }

  it("presents the measured user agent and drops the caller's", () => {
    const out = buildCloakHeaders(incoming(), profile, "internal");
    expect(out.get("user-agent")).toBe(MEASURED_USER_AGENT);
  });

  it("forwards every caller credential untouched", () => {
    const out = buildCloakHeaders(incoming(), profile, "internal");
    expect(out.get("authorization")).toBe("Bearer caller-token");
    expect(out.get("x-goog-api-key")).toBe("caller-key");
    expect(out.get("x-api-key")).toBe("caller-anthropic-key");
  });

  it("never emits a header the measured client does not send", () => {
    const out = buildCloakHeaders(incoming(), profile, "internal");
    for (const name of [
      "x-goog-api-client",
      "x-goog-user-project",
      "x-goog-request-reason",
      "x-goog-request-params",
      "x-stainless-lang",
      "anthropic-version",
      "x-app",
    ]) {
      expect(out.get(name)).toBeNull();
    }
  });

  it("keeps the caller's transport headers", () => {
    const out = buildCloakHeaders(incoming(), profile, "internal");
    expect(out.get("accept")).toBe("text/event-stream");
    expect(out.get("accept-encoding")).toBe("gzip");
  });

  it("sets the measured content type only on internal requests", () => {
    expect(buildCloakHeaders(incoming(), profile, "internal").get("content-type")).toBe(
      "application/json",
    );
    expect(buildCloakHeaders(incoming(), profile, "oauth").get("content-type")).toBe(
      "application/json; charset=utf-8",
    );
  });

  it("sets the user agent on every endpoint, including oauth", () => {
    expect(buildCloakHeaders(incoming(), profile, "oauth").get("user-agent")).toBe(
      MEASURED_USER_AGENT,
    );
  });

  it("keeps the managed and forwarded sets disjoint", () => {
    for (const credential of CREDENTIAL_HEADERS) {
      expect(isManagedCloakHeader(credential)).toBe(false);
    }
  });

  it("manages the caller's user agent whatever its casing", () => {
    expect(isManagedCloakHeader("User-Agent")).toBe(true);
    expect(isManagedCloakHeader("X-Goog-Api-Client")).toBe(true);
    expect(isManagedCloakHeader("X-Stainless-Arch")).toBe(true);
  });
});

describe("projectAgyRequest", () => {
  function request(body: string, path = "/v1internal:loadCodeAssist"): Request {
    return new Request(`` + UPSTREAM + path, {
      method: "POST",
      headers: {
        authorization: "Bearer caller-token",
        "content-type": "application/json",
        "x-goog-api-client": "gl-node/22.0.0",
      },
      body,
    });
  }

  it("is idempotent across a second pass", async () => {
    const first = projectAgyRequest(
      request(`{"project":"p"}`),
      new TextEncoder().encode(`{"project":"p"}`),
      {},
    );
    const second = projectAgyRequest(
      request(`{"project":"p"}`),
      first.body,
      {},
    );
    expect([...second.headers]).toEqual([...first.headers]);
    expect(new TextDecoder().decode(second.body)).toBe(
      new TextDecoder().decode(first.body),
    );
  });

  it("rebuilds identity and credentials in one pass", async () => {
    const projected = projectAgyRequest(
      request("{}"),
      new TextEncoder().encode("{}"),
      {},
    );
    expect(projected.headers.get("user-agent")).toBe(MEASURED_USER_AGENT);
    expect(projected.headers.get("authorization")).toBe("Bearer caller-token");
    expect(projected.headers.get("x-goog-api-client")).toBeNull();
    expect(JSON.parse(new TextDecoder().decode(projected.body)).metadata).toEqual({
      ideType: "ANTIGRAVITY",
    });
  });
});
