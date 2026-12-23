#!/bin/bash
# Orchestration for agy_probe.py: capture what the Antigravity CLI sends.
#
# Usage:
#   tools/client-baseline/agy_run.sh [work-dir]      # scratch dir defaults to mktemp
#
# Environment:
#   AGY_BIN            binary to run            (default: the installed magpie copy)
#   AGY_MODEL          optional --model value
#   AGY_PROBE_SECONDS  collector lifetime       (default: 40)
#
# What it guarantees:
#   * the run happens inside `unshare --user --map-root-user --net⟧ with loopback
#     only, so the collector is the only reachable network;
#   * the HOME is fresh and disposable, and the credential in it is SYNTHESIZED --
#     the machine's real `~/.gemini/antigravity-cli/antigravity-oauth-token⟧ is never
#     read, copied or printed;
#   * the throwaway CA reaches the client through `AGY_CA_CERT`/`SSL_CERT_FILE` and
#     certificate verification stays ON;
#   * nothing is written outside the work dir.
#
# `AGY_MODEL` is optional because `agy` validates `--model` against a list it fills only
# after a successful subscription handshake. With an unrecognised model the run
# still produces the full handshake capture and stops before
# `streamGenerateContent`; see docs/baselines/agy-2026-12-09/README.md. A
# `--settings` custom-model entry was tried and was likewise not recognised, so this
# script does not pretend that route works.
set -u
BIN="${AGY_BIN:-/root/.local/share/magpie-agy-cli/agy}"
HERE="$(cd "$(dirname "$0")" && pwd)"
DIR="${1:-$(mktemp -d /tmp/agy-capture-XXXXXX)}"
PROBE_SECONDS="${AGY_PROBE_SECONDS:-40}"

H="$DIR/home"; DD="$H/.gemini/antigravity-cli"
rm -rf "$DIR/tls" "$H" "$DIR/agy.out" "$DIR/probe.out"
mkdir -p "$DD"; chmod 700 "$DIR" "$H"
python3 - "$DD" <<'PY'
import json, sys
dd = sys.argv[1]
# Shape taken from the real file's key names/types only; values are invented.
token = {"token": {"access_token": "synthetic-access-token", "token_type": "Bearer",
                   "refresh_token": "synthetic-refresh-token",
                   "expiry": "2099-01-01T00:00:00Z", "expires_in": 3599},
         "auth_method": "consumer", "id_token_email": "synthetic@example.invalid"}
open(dd + "/antigravity-oauth-token", "w").write(json.dumps(token))
PY
chmod 600 "$DD/antigravity-oauth-token"

export DIR H BIN PROBE_SECONDS HERE
export HOME="$H"
export AGY_CLI_DISABLE_AUTO_UPDATE=1 AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1
export SSL_CERT_FILE="$DIR/tls/ca.pem" AGY_CA_CERT="$DIR/tls/ca.pem"
OUT="$DIR/agy.out"

unshare --user --map-root-user --net bash -c '
set -u
ip link set lo up 2>/dev/null
python3 "$HERE/agy_probe.py" "$DIR/tls" 0 "$PROBE_SECONDS" > "$DIR/probe.out" 2>&1 &
for _ in $(seq 60); do [ -s "$DIR/tls/port" ] && break; sleep 0.2; done
PORT=$(cat "$DIR/tls/port" 2>/dev/null)
echo "proxy_port=$PORT"
export HTTPS_PROXY="http://127.0.0.1:$PORT" https_proxy="http://127.0.0.1:$PORT"
MODEL_ARGS=()
if [ -n "${AGY_MODEL:-}" ]; then MODEL_ARGS=(--model "$AGY_MODEL"); fi
timeout $((PROBE_SECONDS - 2)) "$BIN" -p "say hi" "${MODEL_ARGS[@]}" --output-format text
echo "agy_rc=$?"
wait
' > "$OUT" 2>&1

grep -vE "accounts.google.com|Waiting for auth|paste the|^\$" "$OUT" | tail -8
echo "work_dir=$DIR"
