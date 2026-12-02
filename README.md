# ARES Complete

ARES is a scope-first, modular reconnaissance and attack-surface inventory platform.
It is designed for authorized bug-bounty programs and defensive asset discovery.

## Safety model
- No target is processed unless it matches the project's explicit scope.
- Exclusions always override inclusions; private, loopback and link-local IPs are blocked by default.
- Out-of-scope discoveries are recorded but never reintroduced as scan targets.
- Active plugins require a time-valid written authorization with explicit target bindings,
  plus human approval. Passive-only is the default policy.
- Discovered filesystem plugins execute in killable child processes with basic resource limits.
  This is process isolation, not a complete OS sandbox.
- The API is read-only and intended for loopback use only.

## Install (Kali / Linux)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev,api]'
pytest -q
```

## First run
Create `scope.txt`:
```text
example.com
*.example.com
!admin.example.com
```
Then:
```bash
python cli.py plugins
python cli.py scan --project demo --scope scope.txt
python cli.py assets --project demo
python cli.py plan --project demo
python cli.py analyze --project demo
# optional local model: python cli.py analyze --project demo --ollama --model qwen2.5:7b
python cli.py export --project demo --out data/exports/demo.json
python cli.py export-html --project demo --out data/exports/demo.html
```

## Local dashboard / API
```bash
python cli.py api --port 8765
```
Open `http://127.0.0.1:8765/health` for the API health check. Serve `dashboard/public/`
through the same local origin or a local static server configured to proxy `/projects/*`
to the API. The API exposes read-only assets, findings, reports and graph endpoints.

## Local AI (optional)
Install Ollama separately, pull a local model, then:
```python
from ai.runtime import OllamaClient
from ai.reasoning.evidence_reasoner import EvidenceReasoner
reasoner = EvidenceReasoner(OllamaClient(model="qwen2.5:7b"))
```
The Ollama adapter accepts loopback endpoints only. Model output is an interpretation of
provided evidence, never a confirmed vulnerability finding.

## Authorization file for controlled active plugins
The authorization JSON must contain explicit `targets`, e.g.:
```json
[
  {
    "program": "Example security program",
    "authorized_by": "security@example.com",
    "valid_from": "2026-01-01T00:00:00Z",
    "valid_until": "2027-01-01T00:00:00Z",
    "reference": "program-policy-url-or-ticket",
    "targets": ["example.com", "*.example.com"]
  }
]
```
A valid time window alone is insufficient. The target must be covered by the written
authorization and by the project's scope, and a human approval is still required.

## Plugin development
Create a directory containing `manifest.yaml` and `plugin.py`. Use `BasePlugin`,
`PluginContext`, `Asset`, and `PluginResult` from `sdk`. Plugins must declare passive/active
mode, input/output asset types, timeout and dependencies. The orchestrator rechecks scope
before passing targets and before ingesting discoveries.

## Included subsystems
- Scope parser, validator, IP policy and redirect guard
- Policy engine and target-bound authorization store
- Plugin SDK, registry, loader and process runner
- Dependency-aware orchestrator, event bus, scheduler-ready workflow definitions
- SQLite assets/findings/runs and persistent asset graph
- Deduplication, change detection, evidence store, prioritization
- Human-gated planning agent and optional local Ollama reasoning adapter
- JSON/HTML reporting, CLI, optional read-only API and dashboard
- Passive plugins: crt.sh, DNS A/AAAA, Internet Archive CDX

See `docs/ROADMAP.md` for exact capabilities and limitations.
