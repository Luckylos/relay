/**
 * The client profile this Worker presents.
 *
 * Measured, not chosen. `docs/baselines/agy-2026-12-09/` captured what the
 * Antigravity CLI (`agy` 1.5.27) puts on the wire against Google Code Assist.
 * That capture is the whole justification for this file's numbers: on every
 * captured request the CLI sent exactly *one* identity header -- a user agent --
 * and no `x-goog-api-client`, `x-goog-user-project` or `x-antigravity-csrf-token`.
 * Those strings exist in the binary but are not used on this path, so a cloak that
 * emitted them would be less faithful than one that omits them.
 *
 * `osType`/`arch` claim linux/amd64 because that is what the egress host
 * actually is. A real client derives them from its own platform, so a request
 * leaving a Linux VPS while claiming `darwin`/`arm64` asserts a machine that is
 * not there. Consistency is the goal, not exoticism.
 *
 * `clientTag` (the `cl=` component) is reproduced verbatim. Its meaning is not
 * established: it is not the CLI version, it did not change between runs, and
 * nothing in the binary or the capture explains it. Naming it honestly as a tag
 * is better than inventing a derivation for it.
 */
export interface CloakEnv {
  readonly AGY_CLOAK_CLI_VERSION?: string;
  readonly AGY_CLOAK_CLIENT_KIND?: string;
  readonly AGY_CLOAK_OS?: string;
  readonly AGY_CLOAK_ARCH?: string;
  readonly AGY_CLOAK_CLIENT_TAG?: string;
  readonly AGY_CLOAK_AUTH_METHOD?: string;
  readonly AGY_CLOAK_IDE_TYPE?: string;
}

export interface CloakProfile {
  readonly cliVersion: string;
  readonly clientKind: string;
  readonly osType: string;
  readonly arch: string;
  readonly clientTag: string;
  readonly authMethod: string;
  /**
   * The `metadata.ideType` value the CLI declares in its request bodies.
   *
   * Measured on every captured handshake POST:
   * `{"metadata":{"ideType":"ANTIGRAVITY"}}`. It is a body field rather than a
   * header, which is why it lives beside the header profile instead of beside the
   * body transform.
   */
  readonly ideType: string;
}

/**
 * Pinned to what the capture recorded. Changing a value here without a new
 * baseline asserts a client nobody has observed.
 */
export const DEFAULT_CLOAK_PROFILE: CloakProfile = {
  cliVersion: "1.5.27",
  clientKind: "aidev_client",
  osType: "linux",
  arch: "amd64",
  clientTag: "1039158183",
  authMethod: "consumer",
  ideType: "ANTIGRAVITY",
};

/**
 * Non-empty override or the pinned default.
 *
 * An empty string is treated as absent rather than as an instruction to send an
 * empty value: a blank variable is how an operator unsets a value, and an
 * antigravity/cli/ user agent with empty components would be a unique fingerprint
 * of this Worker.
 */
function override(raw: string | undefined, fallback: string): string {
  const value = raw?.trim();
  return value ? value : fallback;
}

export function readCloakProfile(env: CloakEnv): CloakProfile {
  return {
    cliVersion: override(env.AGY_CLOAK_CLI_VERSION, DEFAULT_CLOAK_PROFILE.cliVersion),
    clientKind: override(env.AGY_CLOAK_CLIENT_KIND, DEFAULT_CLOAK_PROFILE.clientKind),
    osType: override(env.AGY_CLOAK_OS, DEFAULT_CLOAK_PROFILE.osType),
    arch: override(env.AGY_CLOAK_ARCH, DEFAULT_CLOAK_PROFILE.arch),
    clientTag: override(env.AGY_CLOAK_CLIENT_TAG, DEFAULT_CLOAK_PROFILE.clientTag),
    authMethod: override(env.AGY_CLOAK_AUTH_METHOD, DEFAULT_CLOAK_PROFILE.authMethod),
    ideType: override(env.AGY_CLOAK_IDE_TYPE, DEFAULT_CLOAK_PROFILE.ideType),
  };
}

/**
 * `antigravity/cli/<version> (<kind>; os_type=<os>; arch=<arch>; cl=<tag>; auth_method=<method>)`
 *
 * Built by concatenation rather than interpolation so the exact measured string
 * is readable in one line, next to the baseline artifact that recorded it.
 */
export function cloakUserAgent(profile: CloakProfile): string {
  return (
    "antigravity/cli/" + profile.cliVersion +
    " (" + profile.clientKind +
    "; os_type=" + profile.osType +
    "; arch=" + profile.arch +
    "; cl=" + profile.clientTag +
    "; auth_method=" + profile.authMethod + ")"
  );
}
