# OpenClaw release canary

This deployment profile watches the stable `openclaw` npm release, upgrades an
isolated standing canary, and runs one Field Fleet cycle only when a release has
not already passed. The live provider lane requires MiniMax M3 to call only
`session_status` and return the fixed synthetic canary token.

The OpenClaw agent has no channels and an allowlist containing only
`session_status`. Its MiniMax credential is expected at
`~/.openclaw/secrets/minimax-api-key-m3.txt` as a `0600` file and is exported
only into the short-lived adapter process. Public Field Fleet reports omit the
credential, raw model response, command arguments, and environment.

The systemd timer checks every six hours with randomized delay. Existing
per-version success markers prevent model calls when there is no new release.
Failed releases remain unmarked and are retried at the next timer run.
