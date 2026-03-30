"""
HTML reporter — generates a self-contained HTML report.
Uses Jinja2 templating with inline CSS for portability.
"""
from __future__ import annotations

import json
from typing import Any, Dict

from tqr.models import Severity, TQRReport
from tqr.reporters.json_reporter import report_to_dict
from tqr.utils.stats import format_ms

try:
    from jinja2 import Environment, BaseLoader
    HAS_JINJA = True
except ImportError:
    HAS_JINJA = False


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TQR — Top Query Report — {{ data.meta.db_type | upper }}</title>
<style>
  :root {
    --bg: #0d1117; --fg: #c9d1d9; --border: #30363d;
    --accent: #58a6ff; --green: #3fb950; --yellow: #d29922;
    --red: #f85149; --orange: #e3b341; --purple: #bc8cff;
    --card-bg: #161b22; --code-bg: #1c2128; --muted: #8b949e;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--fg); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", monospace; font-size: 14px; line-height: 1.6; }
  .container { max-width: 1400px; margin: 0 auto; padding: 24px; }
  h1 { font-size: 1.8em; color: var(--accent); margin-bottom: 4px; }
  h2 { font-size: 1.3em; color: var(--accent); margin: 24px 0 12px; border-bottom: 1px solid var(--border); padding-bottom: 8px; }
  h3 { font-size: 1.1em; color: var(--fg); margin: 12px 0 6px; }
  .meta { color: var(--muted); font-size: 0.85em; margin-bottom: 20px; }
  .card { background: var(--card-bg); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 16px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.78em; font-weight: bold; margin-right: 4px; }
  .badge-critical { background: #3d1c1c; color: var(--red); border: 1px solid var(--red); }
  .badge-high     { background: #2f2a1c; color: var(--orange); border: 1px solid var(--orange); }
  .badge-medium   { background: #2b2a1c; color: var(--yellow); border: 1px solid var(--yellow); }
  .badge-low      { background: #1c2b2f; color: var(--accent); border: 1px solid var(--accent); }
  .badge-info     { background: #1e2430; color: var(--muted); border: 1px solid var(--muted); }
  table { width: 100%; border-collapse: collapse; font-size: 0.9em; }
  thead tr { background: #1c2128; }
  th { padding: 8px 12px; text-align: left; color: var(--muted); font-weight: 600; border-bottom: 1px solid var(--border); }
  td { padding: 7px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
  tr:last-child td { border-bottom: none; }
  tr:hover td { background: rgba(56,139,253,0.05); }
  .number { text-align: right; font-family: monospace; }
  .slow { color: var(--red); }
  .medium-speed { color: var(--yellow); }
  .fast { color: var(--green); }
  .collscan { color: var(--red); font-weight: bold; }
  code { background: var(--code-bg); border: 1px solid var(--border); border-radius: 4px; padding: 2px 6px; font-size: 0.85em; font-family: monospace; color: var(--purple); }
  pre { background: var(--code-bg); border: 1px solid var(--border); border-radius: 6px; padding: 12px; overflow-x: auto; font-size: 0.85em; color: var(--fg); white-space: pre-wrap; margin: 8px 0; }
  .suggestion { border-left: 3px solid var(--border); padding: 8px 12px; margin: 8px 0; border-radius: 0 4px 4px 0; background: rgba(255,255,255,0.02); }
  .suggestion.CRITICAL { border-color: var(--red); }
  .suggestion.HIGH     { border-color: var(--orange); }
  .suggestion.MEDIUM   { border-color: var(--yellow); }
  .suggestion.LOW      { border-color: var(--accent); }
  .suggestion-title { font-weight: bold; margin-bottom: 4px; }
  .suggestion-detail { color: var(--muted); font-size: 0.9em; margin-bottom: 4px; }
  .suggestion-rec { color: var(--green); font-size: 0.9em; }
  .rank { font-size: 1.2em; font-weight: bold; color: var(--accent); min-width: 32px; display: inline-block; }
  .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin: 16px 0; }
  .summary-cell { background: var(--card-bg); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }
  .summary-cell .label { color: var(--muted); font-size: 0.8em; text-transform: uppercase; letter-spacing: 0.05em; }
  .summary-cell .value { font-size: 1.6em; font-weight: bold; color: var(--fg); margin-top: 4px; }
  .pct-bar { height: 6px; background: var(--border); border-radius: 3px; margin-top: 4px; }
  .pct-bar-fill { height: 100%; background: var(--accent); border-radius: 3px; }
  .tabs { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; }
  .tab { cursor: pointer; padding: 6px 14px; border: 1px solid var(--border); border-radius: 4px; font-size: 0.85em; color: var(--muted); }
  .tab.active { border-color: var(--accent); color: var(--accent); background: rgba(88,166,255,0.1); }
  details { margin: 6px 0; }
  summary { cursor: pointer; color: var(--accent); font-size: 0.9em; padding: 4px 0; }
  summary:hover { text-decoration: underline; }
  .redundant-tag { color: var(--red); font-size: 0.8em; }
  .unused-tag    { color: var(--yellow); font-size: 0.8em; }
  a { color: var(--accent); }
</style>
</head>
<body>
<div class="container">

  <h1>TQR &mdash; Top Query Report</h1>
  <div class="meta">
    <strong>Database:</strong> {{ data.meta.db_type | upper }} &nbsp;|&nbsp;
    <strong>Source:</strong> {{ data.meta.source_file or 'stdin' }} &nbsp;|&nbsp;
    <strong>Generated:</strong> {{ data.meta.generated_at }}
  </div>

  <!-- Summary -->
  <h2>Summary</h2>
  <div class="summary-grid">
    <div class="summary-cell">
      <div class="label">Queries Parsed</div>
      <div class="value">{{ data.meta.total_queries_parsed | format_num }}</div>
    </div>
    <div class="summary-cell">
      <div class="label">Unique Patterns</div>
      <div class="value">{{ data.meta.total_unique_fingerprints | format_num }}</div>
    </div>
    <div class="summary-cell">
      <div class="label">Total Query Time</div>
      <div class="value">{{ data.meta.total_duration_ms | fmt_ms }}</div>
    </div>
    <div class="summary-cell">
      <div class="label">Indexes Analyzed</div>
      <div class="value">{{ data.indexes | length }}</div>
    </div>
    <div class="summary-cell">
      <div class="label">Redundant Indexes</div>
      <div class="value" style="color:{% if data.redundant_indexes %}var(--red){% else %}var(--green){% endif %}">
        {{ data.redundant_indexes | length }}
      </div>
    </div>
    <div class="summary-cell">
      <div class="label">Global Suggestions</div>
      <div class="value" style="color:{% if data.global_suggestions %}var(--yellow){% else %}var(--green){% endif %}">
        {{ data.global_suggestions | length }}
      </div>
    </div>
  </div>

  <!-- Top Queries -->
  <h2>Top {{ data.top_queries | length }} Queries (by total time)</h2>
  {% for q in data.top_queries %}
  <div class="card">
    <div style="display:flex; align-items:baseline; gap:12px; margin-bottom:12px;">
      <span class="rank">#{{ q.rank }}</span>
      <span style="font-size:1.1em; font-weight:bold;">{{ q.operation | upper }} &nbsp;<code>{{ q.collection or 'unknown' }}</code></span>
      <span style="color:var(--muted); font-size:0.8em;">fingerprint: {{ q.fingerprint }}</span>
      {% if q.full_scan_pct > 50 %}<span class="badge badge-critical">COLLSCAN {{ q.full_scan_pct | round | int }}%</span>{% endif %}
    </div>

    <table style="margin-bottom:12px;">
      <thead>
        <tr>
          <th>Count</th><th>Total Time</th><th>Avg</th><th>Max</th>
          <th>P95</th><th>P99</th><th>Time Share</th>
          <th>Avg Examined</th><th>Avg Returned</th><th>Selectivity</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td class="number">{{ q.count | format_num }}</td>
          <td class="number {{ q.total_duration_ms | speed_class }}">{{ q.total_duration_ms | fmt_ms }}</td>
          <td class="number {{ q.avg_duration_ms | speed_class }}">{{ q.avg_duration_ms | fmt_ms }}</td>
          <td class="number {{ q.max_duration_ms | speed_class }}">{{ q.max_duration_ms | fmt_ms }}</td>
          <td class="number {{ q.p95_duration_ms | speed_class }}">{{ q.p95_duration_ms | fmt_ms }}</td>
          <td class="number {{ q.p99_duration_ms | speed_class }}">{{ q.p99_duration_ms | fmt_ms }}</td>
          <td class="number">
            {{ q.time_share_pct }}%
            <div class="pct-bar"><div class="pct-bar-fill" style="width:{{ [q.time_share_pct,100]|min }}%"></div></div>
          </td>
          <td class="number">{{ q.avg_docs_examined | round | int | format_num }}</td>
          <td class="number">{{ q.avg_returned | round | int | format_num }}</td>
          <td class="number {{ '' if q.selectivity_ratio > 0.1 else 'slow' }}">
            {{ (q.selectivity_ratio * 100) | round(2) }}%
          </td>
        </tr>
      </tbody>
    </table>

    {% if q.plan_summaries %}
    <div style="margin-bottom:8px;">
      <strong>Plans:</strong>
      {% for plan, cnt in q.plan_summaries.items() %}
        <span class="badge {{ 'badge-critical' if 'COLLSCAN' in plan or 'Seq Scan' in plan or plan == 'ALL' else 'badge-low' }}">
          {{ plan[:50] }} &times;{{ cnt }}
        </span>
      {% endfor %}
    </div>
    {% endif %}

    {% if q.sample_query %}
    <details>
      <summary>Sample query</summary>
      <pre>{{ q.sample_query }}</pre>
      {% if q.sample_filter %}<pre><strong>Filter:</strong> {{ q.sample_filter | tojson(indent=2) }}</pre>{% endif %}
      {% if q.sample_sort %}<pre><strong>Sort:</strong> {{ q.sample_sort | tojson(indent=2) }}</pre>{% endif %}
      {% if q.sample_project %}<pre><strong>Projection:</strong> {{ q.sample_project | tojson(indent=2) }}</pre>{% endif %}
    </details>
    {% endif %}

    {% if q.suggestions %}
    <h3>Suggestions ({{ q.suggestions | length }})</h3>
    {% for s in q.suggestions %}
    <div class="suggestion {{ s.severity }}">
      <div class="suggestion-title">
        <span class="badge badge-{{ s.severity | lower }}">{{ s.severity }}</span>
        {{ s.title }}
      </div>
      <div class="suggestion-detail">{{ s.detail }}</div>
      <div class="suggestion-rec">&#8594; {{ s.recommendation }}</div>
      {% if s.example %}<pre>{{ s.example }}</pre>{% endif %}
      {% if s.doc_url %}<div style="font-size:0.8em;margin-top:4px;"><a href="{{ s.doc_url }}" target="_blank">&#128279; Documentation</a></div>{% endif %}
    </div>
    {% endfor %}
    {% endif %}
  </div>
  {% endfor %}

  <!-- Index Analysis -->
  {% if data.indexes %}
  <h2>Index Analysis</h2>
  <table>
    <thead>
      <tr>
        <th>#</th><th>Name</th><th>Collection</th><th>Fields</th>
        <th>Type</th><th>Unique</th><th>Partial</th><th>Usage</th><th>Size</th><th>Status</th>
      </tr>
    </thead>
    <tbody>
    {% for idx in data.indexes %}
    {% set is_redundant = data.redundant_indexes | selectattr('redundant', 'equalto', idx.name) | list | length > 0 %}
    {% set is_unused = data.unused_indexes | selectattr('name', 'equalto', idx.name) | list | length > 0 %}
    <tr>
      <td>{{ loop.index }}</td>
      <td><code>{{ idx.name }}</code>
        {% if is_redundant %}<span class="redundant-tag"> &#9888; redundant</span>{% endif %}
        {% if is_unused %}<span class="unused-tag"> &#9711; unused</span>{% endif %}
      </td>
      <td>{{ idx.collection }}</td>
      <td><code>{{ idx.fields | map(attribute='field') | join(', ') }}</code></td>
      <td>{{ idx.type }}</td>
      <td>{{ 'Yes' if idx.is_unique else 'No' }}</td>
      <td>{{ 'Yes' if idx.is_partial else 'No' }}</td>
      <td class="number">{{ idx.usage_count if idx.usage_count is not none else '?' }}</td>
      <td class="number">{{ (idx.size_bytes / 1048576) | round(1) ~ 'MB' if idx.size_bytes else '?' }}</td>
      <td>
        {% if is_redundant %}<span style="color:var(--red)">Redundant</span>
        {% elif is_unused %}<span style="color:var(--yellow)">Unused</span>
        {% else %}<span style="color:var(--green)">OK</span>{% endif %}
      </td>
    </tr>
    {% endfor %}
    </tbody>
  </table>

  {% if data.redundant_indexes %}
  <h3 style="color:var(--red);margin-top:20px;">Redundant Indexes ({{ data.redundant_indexes | length }})</h3>
  {% for r in data.redundant_indexes %}
  <div class="suggestion HIGH" style="margin:8px 0;">
    <div class="suggestion-title">&#9888; <code>{{ r.redundant }}</code> is covered by <code>{{ r.covered_by }}</code></div>
    <div class="suggestion-detail">{{ r.reason }}</div>
    <pre>{{ r.drop_command }}</pre>
    {% if r.savings %}<div style="color:var(--muted);font-size:0.85em;">Space savings: {{ r.savings }}</div>{% endif %}
  </div>
  {% endfor %}
  {% endif %}
  {% endif %}

  <!-- Global Suggestions -->
  {% if data.global_suggestions %}
  <h2>Global Suggestions</h2>
  {% for s in data.global_suggestions %}
  <div class="suggestion {{ s.severity }}">
    <div class="suggestion-title">
      <span class="badge badge-{{ s.severity | lower }}">{{ s.severity }}</span> {{ s.title }}
    </div>
    <div class="suggestion-detail">{{ s.detail }}</div>
    <div class="suggestion-rec">&#8594; {{ s.recommendation }}</div>
    {% if s.example %}<pre>{{ s.example }}</pre>{% endif %}
    {% if s.doc_url %}<div style="font-size:0.8em;margin-top:4px;"><a href="{{ s.doc_url }}" target="_blank">&#128279; Documentation</a></div>{% endif %}
  </div>
  {% endfor %}
  {% endif %}

  <hr style="border-color:var(--border);margin:32px 0 16px;">
  <div style="color:var(--muted);font-size:0.8em;text-align:center;">
    TQR &mdash; Top Query Report &bull;
    <a href="https://github.com/mukeshmodiindia/TQR_Mongo_MySQL_PG">GitHub</a>
  </div>

</div>
</body>
</html>
"""


def _fmt_ms(ms):
    return format_ms(float(ms) if ms else 0)


def _format_num(n):
    try:
        return f"{int(n):,}"
    except (TypeError, ValueError):
        return str(n)


def _speed_class(ms):
    ms = float(ms) if ms else 0
    if ms > 1000:
        return "slow"
    if ms > 100:
        return "medium-speed"
    return "fast"


def save_html(report: TQRReport, path: str):
    html = render_html(report)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)


def render_html(report: TQRReport) -> str:
    if not HAS_JINJA:
        return (
            "<html><body><pre>Jinja2 not installed. "
            "Run: pip install jinja2\n\n"
            "Install all dependencies: pip install -r requirements.txt"
            "</pre></body></html>"
        )

    data = report_to_dict(report)
    env = Environment(loader=BaseLoader())
    env.filters["fmt_ms"] = _fmt_ms
    env.filters["format_num"] = _format_num
    env.filters["speed_class"] = _speed_class
    env.filters["tojson"] = lambda v, indent=None: json.dumps(v, indent=indent, default=str)

    template = env.from_string(_HTML_TEMPLATE)
    return template.render(data=data)
