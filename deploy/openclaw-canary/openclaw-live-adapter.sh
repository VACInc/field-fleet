#!/usr/bin/env bash
set -euo pipefail
umask 077

CANARY_HOME="${FIELD_CANARY_HOME:-/home/crabbox/field-canary}"
OPENCLAW_STATE="${FIELD_CANARY_OPENCLAW_STATE:-/home/crabbox/.openclaw}"
OPENCLAW_BIN="${FIELD_CANARY_OPENCLAW_BIN:-/home/crabbox/.openclaw/bin/openclaw}"
NODE_BIN="${FIELD_CANARY_NODE_BIN:-/home/crabbox/.openclaw/tools/node-v22.22.2/bin}"
FIXTURE_DRIVER="${FIELD_CANARY_FIXTURE_DRIVER:-$CANARY_HOME/bin/fixture-driver}"
SECRET_FILE="${FIELD_CANARY_MINIMAX_KEY_FILE:-$OPENCLAW_STATE/secrets/minimax-api-key-m3.txt}"
EXPECTED_VERSION_FILE="$CANARY_HOME/state/expected-version"

phase=""
state_dir=""
artifact_dir=""
output=""
member=""
track=""
cycle=""
lane=""
engine=""
model=""
quantization=""
tool_calling=""

while (($#)); do
  case "$1" in
    --phase) phase="$2"; shift 2 ;;
    --state) state_dir="$2"; shift 2 ;;
    --artifact-dir) artifact_dir="$2"; shift 2 ;;
    --output) output="$2"; shift 2 ;;
    --member) member="$2"; shift 2 ;;
    --track) track="$2"; shift 2 ;;
    --cycle) cycle="$2"; shift 2 ;;
    --lane) lane="$2"; shift 2 ;;
    --engine) engine="$2"; shift 2 ;;
    --model) model="$2"; shift 2 ;;
    --quantization) quantization="$2"; shift 2 ;;
    --tool-calling) tool_calling="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

for value in "$phase" "$state_dir" "$artifact_dir" "$output" "$member" "$track" "$cycle"; do
  [[ -n "$value" ]] || { echo "missing required adapter argument" >&2; exit 2; }
done
[[ -x "$OPENCLAW_BIN" && -x "$FIXTURE_DRIVER" && -r "$SECRET_FILE" ]] || {
  echo "canary runtime is incomplete" >&2
  exit 1
}

export HOME=/home/crabbox
export PATH="$NODE_BIN:$OPENCLAW_STATE/bin:/usr/local/bin:/usr/bin:/bin"
install -d -m 0700 "$CANARY_HOME/cache/node-compile-cache"
export NODE_COMPILE_CACHE="$CANARY_HOME/cache/node-compile-cache"
unset OPENCLAW_HOME
export MINIMAX_API_KEY="$(<"$SECRET_FILE")"

expected_version=""
if [[ -r "$EXPECTED_VERSION_FILE" ]]; then
  expected_version="$(<"$EXPECTED_VERSION_FILE")"
fi
installed_version="$($OPENCLAW_BIN --version | awk '{print $2}')"

case "$phase" in
  upgrade)
    [[ -n "$expected_version" && "$installed_version" == "$expected_version" ]] || {
      echo "installed OpenClaw version does not match the release under test" >&2
      exit 1
    }
    "$OPENCLAW_BIN" config validate
    ;;
  smoke)
    "$OPENCLAW_BIN" config validate
    "$OPENCLAW_BIN" secrets audit --check
    ;;
  provider)
    [[ "$engine" == "hosted" && "$model" == "MiniMax-M3" && "$quantization" == "provider-managed" && "$tool_calling" == "native" ]] || {
      echo "unexpected hosted provider identity" >&2
      exit 1
    }
    response="$artifact_dir/openclaw-minimax-m3.json"
    stderr_log="$artifact_dir/openclaw-minimax-m3.stderr"
    session_version="${expected_version//[^0-9A-Za-z._-]/-}"
    "$OPENCLAW_BIN" agent --local --agent field-canary \
      --session-key "release-${session_version}-cycle-${cycle}" \
      --model minimax/MiniMax-M3 --thinking adaptive \
      --message "This is a synthetic release canary. Call session_status exactly once, then reply with exactly FIELD_CANARY_OK." \
      --json >"$response" 2>"$stderr_log"
    jq -e '
      .payloads[0].text == "FIELD_CANARY_OK" and
      .meta.agentMeta.provider == "minimax" and
      .meta.agentMeta.model == "MiniMax-M3" and
      .meta.toolSummary.calls == 1 and
      .meta.toolSummary.failures == 0 and
      .meta.toolSummary.tools == ["session_status"] and
      .meta.executionTrace.fallbackUsed == false
    ' "$response" >/dev/null
    ;;
  soak)
    "$OPENCLAW_BIN" models list --provider minimax | grep -F 'minimax/MiniMax-M3' >/dev/null
    ;;
  *) echo "unsupported phase: $phase" >&2; exit 2 ;;
esac

exec "$FIXTURE_DRIVER" \
  --phase "$phase" --state "$state_dir" --output "$output" \
  --member "$member" --track "$track" --cycle "$cycle" \
  --lane "$lane" --engine "$engine" --model "$model" \
  --quantization "$quantization" --tool-calling "$tool_calling"
