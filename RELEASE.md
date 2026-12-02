# ARES Complete 1.0.0 — release verification

This archive is a rebuilt, tested release based on the supplied ARES v0.2 archive.
It includes functional core, scope and authorization controls, process-run plugin execution,
asset graph, prioritization, evidence-oriented reasoning, a human-gated passive planner,
CLI, read-only local API, static dashboard and JSON/HTML reporting.

## Verification performed for this archive
- `python -m pytest -q`: 87 passed.
- `python -m compileall -q .`: passed.
- Plugin discovery: crt.sh, DNS A/AAAA and Internet Archive CDX discovered.
- FastAPI TestClient smoke: health, project assets, graph and dashboard root passed.
- Wheel build and packaged-file inspection: passed.

## Operational caveats
- The process runner requires POSIX `fork` (Kali/Linux). It gives plugins killable processes,
  resource limits and process-group cleanup, but is not a complete OS sandbox: no seccomp,
  network namespace or filesystem allowlist is installed.
- API is read-only, has no user authentication, and must remain bound to `127.0.0.1`.
- Active plugin execution is gated by target-bound authorization and human approval, but
  this release does not ship active vulnerability-scanning plugins.
- Passive public sources need internet connectivity and may rate-limit or change responses.
- Ollama is optional and must be installed/run locally by the operator.
