#!/usr/bin/env bash
set -euo pipefail
umask 077

CANARY_HOME="${FIELD_CANARY_HOME:-/home/crabbox/field-canary}"
OPENCLAW_STATE="${FIELD_CANARY_OPENCLAW_STATE:-/home/crabbox/.openclaw}"
NODE_BIN="${FIELD_CANARY_NODE_BIN:-/home/crabbox/.openclaw/tools/node-v22.22.2/bin}"
OPENCLAW_BIN="$OPENCLAW_STATE/bin/openclaw"
NPM_BIN="$NODE_BIN/npm"
FLEET_BIN="$CANARY_HOME/bin/field-fleet"
CONFIG="$CANARY_HOME/config/field-fleet.json"
STATE="$CANARY_HOME/state"
FORCE=false
[[ "${1:-}" == "--force" ]] && FORCE=true

export HOME=/home/crabbox
export PATH="$NODE_BIN:$OPENCLAW_STATE/bin:/usr/local/bin:/usr/bin:/bin"
install -d -m 0700 "$STATE" "$STATE/tested" "$STATE/attempts"
exec 9>"$STATE/release-monitor.lock"
flock -n 9 || { echo "release monitor already running"; exit 0; }

latest="$($NPM_BIN view openclaw version)"
[[ "$latest" =~ ^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$ ]] || {
  echo "npm returned an invalid OpenClaw version" >&2
  exit 1
}
marker="$STATE/tested/$latest"
if [[ -e "$marker" && "$FORCE" != true ]]; then
  echo "OpenClaw $latest already tested"
  exit 0
fi

attempt="$STATE/attempts/$latest/$(date -u +%Y%m%dT%H%M%SZ)"
install -d -m 0700 "$attempt"
installed="$($OPENCLAW_BIN --version | awk '{print $2}')"
if [[ "$installed" != "$latest" ]]; then
  "$NPM_BIN" install -g --prefix "$OPENCLAW_STATE" "openclaw@$latest" >"$attempt/install.stdout" 2>"$attempt/install.stderr"
fi

actual="$($OPENCLAW_BIN --version | awk '{print $2}')"
[[ "$actual" == "$latest" ]] || { echo "OpenClaw update did not install $latest" >&2; exit 1; }
printf '%s\n' "$latest" >"$STATE/expected-version.new"
chmod 0600 "$STATE/expected-version.new"
mv "$STATE/expected-version.new" "$STATE/expected-version"

"$OPENCLAW_BIN" config validate >"$attempt/config-validate.log" 2>&1
"$OPENCLAW_BIN" secrets audit --check >"$attempt/secrets-audit.log" 2>&1
"$FLEET_BIN" validate --config "$CONFIG" >"$attempt/fleet-validate.json"
"$FLEET_BIN" enroll --config "$CONFIG" --member openclaw-stable --execute >"$attempt/enroll.json"
"$FLEET_BIN" run --config "$CONFIG" --member openclaw-stable --execute >"$attempt/run-receipt.json"
jq -e '
  .schemaVersion == "fieldfleet.run.receipt.v1" and
  .summary.total == 4 and
  .summary.statuses.PASS == 4 and
  .summary.proof.requiredMissing == 0 and
  .summary.proof.requiredFailed == 0
' "$attempt/run-receipt.json" >/dev/null

receipt_sha="$(sha256sum "$attempt/run-receipt.json" | awk '{print $1}')"
printf 'testedAt=%s\nversion=%s\nreceiptSHA256=%s\n' "$(date -u +%FT%TZ)" "$latest" "$receipt_sha" >"$marker"
chmod 0600 "$marker"
echo "OpenClaw $latest passed Field Fleet with MiniMax M3"
