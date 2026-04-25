"""RAG citation report rendering."""

from __future__ import annotations

from html import escape
from pathlib import Path

from agentic_rag_security_lab.rag_citation.verifier import VerificationReport


def render_html_report(report: VerificationReport) -> str:
    """Render a simple standalone HTML report."""
    rows = []
    for claim in report.claims:
        rows.append(
            "<tr>"
            f"<td>{escape(claim.status)}</td>"
            f"<td>{escape(claim.claim)}</td>"
            f"<td>{escape(', '.join(claim.supporting_sources) or '-')}</td>"
            f"<td>{escape(', '.join(claim.contradicting_sources) or '-')}</td>"
            f"<td>{escape(claim.reason)}</td>"
            "</tr>"
        )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>RAG Citation Verification Report</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      margin: 32px;
      color: #182026;
    }}
    h1 {{ font-size: 24px; margin-bottom: 4px; }}
    .status {{ display: inline-block; padding: 4px 8px; border-radius: 4px; background: #eef2f7; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 24px; }}
    th, td {{ border: 1px solid #d8dee8; padding: 8px; text-align: left; vertical-align: top; }}
    th {{ background: #f6f8fb; }}
  </style>
</head>
<body>
  <h1>RAG Citation Verification Report</h1>
  <p>Overall status: <span class="status">{escape(report.overall_status)}</span></p>
  <table>
    <thead>
      <tr>
        <th>Status</th>
        <th>Claim</th>
        <th>Supporting Sources</th>
        <th>Contradicting Sources</th>
        <th>Reason</th>
      </tr>
    </thead>
    <tbody>
      {''.join(rows)}
    </tbody>
  </table>
</body>
</html>
"""


def write_html_report(report: VerificationReport, output_path: Path) -> None:
    """Write an HTML verification report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report(report), encoding="utf-8")
