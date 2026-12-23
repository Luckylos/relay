/**
 * Default identity headers follow the measured Claude 2.1.357 sdk-cli profile
 * and its embedded SDK 0.128.0/runtime v26.12.1. Capture evidence lives under
 * docs/baselines/cli-2026-11-16 in the parent repository. The existing body
 * attribution uses this same profile; beta and body processing keep their
 * original rules. Operator overrides retain the original trim/fallback rules.
 */

/**
 * Overrides, so a version bump is a variable change rather than a redeploy.
 *
 * Deliberately *not* caller-controlled: these are operator variables read from
 * the environment. Letting a request choose its own version fields would let any
 * caller invent an inconsistent client, which is the exact failure this module
 * exists to prevent.
 */
export interface CloakProfileEnv {
  CLAUDE_CLOAK_CLI_VERSION?: string;
  CLAUDE_CLOAK_SDK_VERSION?: string;
  CLAUDE_CLOAK_RUNTIME_VERSION?: string;
  CLAUDE_CLOAK_OS?: string;
  CLAUDE_CLOAK_ARCH?: string;
  CLAUDE_CLOAK_TIMEOUT_SECONDS?: string;
  /** Domain separator for derived identity. See identity.ts. */
  CLAUDE_CLOAK_IDENTITY_SALT?: string;
}

export interface CloakProfile {
  readonly cliVersion: string;
  readonly sdkVersion: string;
  readonly runtimeVersion: string;
  readonly os: string;
  readonly arch: string;
  readonly entrypoint: string;
  readonly anthropicVersion: string;
  /**
   * Seconds, as the string the SDK puts on the wire.
   *
   * `X-Stainless-Timeout` is `String(Math.trunc(options.timeout / 1000))`, and the
   * CLI constructs its client with `timeout: API_TIMEOUT_MS ?? 600000`, so the
   * default is `"600"`. Kept as a string because that is what is sent; deriving it
   * from a number here would only invite a rounding difference.
   */
  readonly timeoutSeconds: string;
  readonly identitySalt: string;
}

/**
 * Captured from CLI 2.1.239 (build 2026-08-21T04:40:30Z, git
 * 9bf8e9521fe06414183309865310e27c9b8db3dd).
 *
 * `os`/`arch` claim Linux/x64 because that is what the egress host actually is.
 * The `X-Stainless-*` pair is derived from `process.platform`/`process.arch` in a
 * real client, so a request leaving a Linux VPS while claiming `MacOS`/`arm64`
 * asserts a machine that is not there. Consistency is the goal, not exoticism.
 *
 * `anthropicVersion` is the SDK's hardcoded API version, unrelated to the CLI
 * release, which is why it is not bumped alongside the others.
 */
export const DEFAULT_CLOAK_PROFILE: CloakProfile = {
  cliVersion: "2.1.357",
  sdkVersion: "0.128.0",
  runtimeVersion: "v26.12.1",
  os: "Linux",
  arch: "x64",
  entrypoint: "sdk-cli",
  anthropicVersion: "2023-06-01",
  timeoutSeconds: "600",
  identitySalt: "claude-worker-relay/v1",
};

/**
 * Non-empty override or the pinned default.
 *
 * An empty string is treated as absent rather than as an instruction to send an
 * empty header: a blank variable is how an operator unsets a value, and emitting
 * `X-Stainless-Arch: ` would be a unique fingerprint of this Worker.
 */
function override(raw: string | undefined, fallback: string): string {
  const trimmed = raw?.trim();
  return trimmed ? trimmed : fallback;
}

export function readCloakProfile(env: CloakProfileEnv): CloakProfile {
  return {
    cliVersion: override(env.CLAUDE_CLOAK_CLI_VERSION, DEFAULT_CLOAK_PROFILE.cliVersion),
    sdkVersion: override(env.CLAUDE_CLOAK_SDK_VERSION, DEFAULT_CLOAK_PROFILE.sdkVersion),
    runtimeVersion: override(
      env.CLAUDE_CLOAK_RUNTIME_VERSION,
      DEFAULT_CLOAK_PROFILE.runtimeVersion,
    ),
    os: override(env.CLAUDE_CLOAK_OS, DEFAULT_CLOAK_PROFILE.os),
    arch: override(env.CLAUDE_CLOAK_ARCH, DEFAULT_CLOAK_PROFILE.arch),
    entrypoint: DEFAULT_CLOAK_PROFILE.entrypoint,
    anthropicVersion: DEFAULT_CLOAK_PROFILE.anthropicVersion,
    timeoutSeconds: override(
      env.CLAUDE_CLOAK_TIMEOUT_SECONDS,
      DEFAULT_CLOAK_PROFILE.timeoutSeconds,
    ),
    identitySalt: override(
      env.CLAUDE_CLOAK_IDENTITY_SALT,
      DEFAULT_CLOAK_PROFILE.identitySalt,
    ),
  };
}

/**
 * `claude-cli/<version> (external, <entrypoint>)`.
 *
 * The real builder can append `, agent-sdk/...`, `, client-app/...` and
 * `, workload/...` when the corresponding environment variables are set in the
 * client. None are appended here: those suffixes advertise an SDK embedding this
 * Worker is not, and the bare CLI form is the common case.
 */
export function cloakUserAgent(profile: CloakProfile): string {
  return `claude-cli/${profile.cliVersion} (external, ${profile.entrypoint})`;
}
