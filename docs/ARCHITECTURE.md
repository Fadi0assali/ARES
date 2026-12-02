# ARES architecture

```text
CLI ───────────────┐
Read-only API ──────┼──> AresEngine
Dashboard (static) ┘        │
                            ├── Scope Manager + Policy Engine
                            │      ├── project scope
                            │      ├── target-bound authorization
                            │      └── human approval
                            ├── Orchestrator
                            │      ├── dependency resolver / workflows
                            │      ├── process runner (filesystem plugins)
                            │      └── event bus + rate limiter
                            ├── Plugin SDK / Registry
                            │      └── passive discovery + DNS plugins
                            ├── SQLite storage + asset graph
                            ├── Intelligence
                            │      ├── deduplication / change detection
                            │      ├── evidence / relationships / prioritization
                            │      └── human-gated next-action planner
                            └── Reports + optional local Ollama reasoning
```

## Trust boundaries

1. Scope and policy are evaluated in the parent process before a plugin receives targets.
2. Filesystem-discovered plugins execute in child processes with killable timeouts and
   resource limits. The current runner does not provide network namespaces, seccomp,
   filesystem allowlists or syscall filtering; do not treat it as a complete sandbox.
3. Plugin results are rechecked against scope in the parent before they enter the asset pool.
4. AI output is treated as untrusted narrative. It cannot directly invoke plugins or approve
   active work. The planner emits proposals and marks them as requiring approval.
5. The HTTP API is read-only and intended for local use. It has no authentication layer and
   must not be exposed to an untrusted network.

## Data flow

A seed is scope-checked, then passed to plugins according to manifest input types and
workflow dependencies. Each returned asset is persisted with provenance. Only in-scope
assets enter subsequent plugin waves. Parent/resolve metadata creates graph edges. Evidence
and findings are stored separately from heuristic asset scores.
