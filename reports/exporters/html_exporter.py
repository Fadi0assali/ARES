from __future__ import annotations
import html, json
from pathlib import Path
from reports.exporters.json_exporter import build_report

def export_html(db, project, path):
    data=build_report(db,project); assets=data['assets']; findings=data['findings']
    rows=''.join(f"<tr><td>{html.escape(a['kind'])}</td><td>{html.escape(a['value'])}</td><td>{'in scope' if a['in_scope'] else 'out of scope'}</td></tr>" for a in assets)
    frows=''.join(f"<tr><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(str(f.get('asset_value') or ''))}</td></tr>" for f in findings)
    doc=f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>ARES report — {html.escape(project)}</title><style>body{{font:15px system-ui;max-width:1100px;margin:40px auto;padding:0 18px;color:#172033}}table{{border-collapse:collapse;width:100%;margin:16px 0 32px}}td,th{{border-bottom:1px solid #ddd;padding:9px;text-align:left}}.muted{{color:#667}}</style><h1>ARES — {html.escape(project)}</h1><p class="muted">Generated {data['generated_at']:.0f} · Evidence-based reconnaissance report</p><h2>Assets ({len(assets)})</h2><table><tr><th>Kind</th><th>Value</th><th>Scope</th></tr>{rows}</table><h2>Findings ({len(findings)})</h2><table><tr><th>Severity</th><th>Title</th><th>Asset</th></tr>{frows}</table><h2>Run history</h2><pre>{html.escape(json.dumps(data['runs'],indent=2))}</pre></html>'''
    out=Path(path); out.parent.mkdir(parents=True,exist_ok=True); out.write_text(doc,encoding='utf-8'); return out
