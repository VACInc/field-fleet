# Field Fleet MVP plan

## Product boundary

Field Fleet owns long-lived state continuity and recurring field evidence for
stable, beta, and dev OpenClaw tracks. Kova remains the disposable scenario,
comparison, and release-gate system; Crabline remains the deterministic channel
mock. Field Fleet consumes both contracts and emits Kova-compatible evidence.

Credit for the upstream foundations and recovered design goes to **Shakker** and
**Eisenh0rn40**.

## Implemented slice

1. Strict JSON configuration and redacted discovery plan.
2. One-time enrollment with atomically published append-only marker, immutable
   recovery canary, and a pinned first-cycle state fingerprint.
3. Fail-closed path validation, member locks, recoverable immutable state-side
   pending-intent anchors, and complete state-tree SHA-256 fingerprints before
   and after each cycle.
4. Ordered argv-only execution with explicit opt-in, process-group timeouts,
   sterile environment, bounded private stdout/stderr, and no-follow,
   nonblocking phase-pinned contract files.
5. Kova report/receipt, Crabline result, and local-provider receipt adapters.
6. Mock/live channel evidence and Ollama/vLLM/llama.cpp/hosted model, quantization, and
   tool-calling matrix identity.
7. Atomically published pending/final hash-chained cycle events, digest-bound
   retained-artifact manifests with tree-hashed degraded failure receipts,
   canonical reviewed `kova.report.v1` output with `fieldFleet` extension,
   compact/Markdown/dark-HTML views, and bounded portable artifact indexes.
8. Hermetic fixture driver and two-cycle E2E proof of state accumulation,
   migration continuity, adapter coverage, and ambient-secret isolation.
9. Kova-aligned `INCOMPLETE`/`FAIL`/`BLOCKED` evidence semantics, upstream-pinned
   fixture compatibility, and history-only support for immutable legacy reports.

## Deliberate non-goals

- No scheduler installation or mutation.
- No direct OpenClaw, channel, provider, service, container, or port control.
- No rollback or lifecycle operation that can destroy persistent member state.
- No credential resolution; an operator adapter owns explicit secret injection
  without placing values in argv or public evidence.
- No Kova gate replacement or report publication transport.

## Next production increments

- Supply and separately review the real OpenClaw adapter executable.
- Add platform-specific lock support if the fleet moves beyond Unix.
- Add signed evidence manifests and external retention/replication.
- Add policy thresholds comparing fingerprints, migrations, channel health, and
  provider cells across tracks before GA promotion.
