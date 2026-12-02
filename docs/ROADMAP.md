# ARES — shipped capability map

This document describes implemented behavior, not aspirations.

## Core
- Explicit include/exclude scope rules, private-IP protections and redirect guard.
- Active plugins require a valid, target-bound authorization and explicit approval.
- Discovered filesystem plugins run in killable child processes with CPU, address-space,
  file-size and open-file limits. This is process isolation, **not** a hardened OS sandbox.
- Inline injected adapters (for tests/embedding) remain in-process; their timeout cannot
  terminate a running Python thread.
- Dependency-aware orchestration, rate limiting, SQLite persistence and event bus.
- Hash-chained audit journal with startup verification and fsync.

## Intelligence
- Normalization and deterministic deduplication.
- Snapshot change detection.
- Evidence records with SHA-256 provenance.
- Persistent asset relationship graph (SQLite).
- Explainable heuristic asset prioritization.
- Human-gated recon planner that only proposes passive tasks; it does not execute them.
- Optional local Ollama summarizer, loopback-only.

## Interfaces
- CLI: plugin discovery, scoped scan, assets, JSON/HTML export, plan, local API.
- Read-only FastAPI API and static dashboard. API is optional and should remain bound to
  127.0.0.1; no remote scan/command-execution endpoint is provided.

## Built-in network plugins
- crt.sh Certificate Transparency discovery (passive third-party source).
- DNS A/AAAA resolution through the system resolver (passive observation).
- Internet Archive CDX historical URL discovery (passive third-party source).

## Explicit limitations
- Process isolation is not equivalent to bubblewrap/seccomp/container isolation. Treat
  third-party plugins as untrusted and run ARES in a dedicated unprivileged OS account.
- API/dashboard are local read-only views; no multi-user auth or remote deployment.
- No claim of vulnerability confirmation: AI and prioritization are triage only.
- External passive sources require internet access and may rate-limit or change formats.
- Active scanning is intentionally not bundled as a default capability.
