#!/usr/bin/env python3
"""Host orchestrator for DroidTriage."""

from __future__ import annotations

import argparse
import html
import json
import os
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_IMAGE = "droidtriage:latest"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SCOPE_ORDER = {"application": 0, "unknown": 1, "third_party": 2}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run DroidTriage static analysis against an Android APK."
    )
    parser.add_argument("apk", type=Path, help="Path to the target .apk file.")
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        help="Directory where results.json and report.html will be written.",
    )
    parser.add_argument(
        "--image",
        default=DEFAULT_IMAGE,
        help=f"Docker image tag to build/run. Default: {DEFAULT_IMAGE}",
    )
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Skip docker build and use an already built image.",
    )
    parser.add_argument(
        "--docker",
        default="docker",
        help="Docker executable to use. Default: docker",
    )
    return parser.parse_args()


def run_command(command: list[str], cwd: Path) -> None:
    printable = " ".join(command)
    print(f"[droidtriage] {printable}")
    try:
        subprocess.run(command, cwd=cwd, check=True)
    except FileNotFoundError as exc:
        raise SystemExit(
            "Docker was not found. Install Docker Desktop or pass --docker with a valid executable."
        ) from exc
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"Command failed with exit code {exc.returncode}: {printable}") from exc


def validate_apk(apk_path: Path) -> Path:
    resolved = apk_path.expanduser().resolve()
    if not resolved.exists():
        raise SystemExit(f"APK not found: {resolved}")
    if not resolved.is_file():
        raise SystemExit(f"APK path is not a file: {resolved}")
    if resolved.suffix.lower() != ".apk":
        raise SystemExit(f"Expected an .apk file, got: {resolved.name}")
    return resolved


def default_output_dir(project_root: Path, apk_path: Path) -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_name = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in apk_path.stem)
    return project_root / "reports" / f"{safe_name}_{timestamp}"


def build_image(docker: str, image: str, project_root: Path) -> None:
    run_command([docker, "build", "-t", image, "."], cwd=project_root)


def run_container(
    docker: str,
    image: str,
    apk_path: Path,
    output_dir: Path,
    project_root: Path,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    command = [
        docker,
        "run",
        "--rm",
        "--network",
        "none",
        "--user",
        current_uid_gid(),
        "-v",
        f"{apk_path}:/workspace/input.apk:ro",
        "-v",
        f"{output_dir}:/workspace/output",
        image,
    ]
    run_command(command, cwd=project_root)


def current_uid_gid() -> str:
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        return f"{os.getuid()}:{os.getgid()}"
    return "10001:10001"


def read_results(results_path: Path) -> dict[str, Any]:
    if not results_path.exists():
        raise SystemExit(f"Container finished, but no results were produced at: {results_path}")
    with results_path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def severity_sort_key(finding: dict[str, Any]) -> tuple[int, int, str, str]:
    severity = str(finding.get("severity", "info")).lower()
    scope = str(finding.get("scope", "unknown")).lower()
    return (
        SCOPE_ORDER.get(scope, 99),
        SEVERITY_ORDER.get(severity, 99),
        str(finding.get("category", "")),
        str(finding.get("file", "")),
    )


def render_badge(value: str, label: str | None = None) -> str:
    css_value = html.escape(value.lower().replace("_", "-"))
    text = label if label is not None else value.replace("_", " ").upper()
    label_text = html.escape(text)
    return f'<span class="badge {css_value}">{label_text}</span>'


def scope_label(scope: str) -> str:
    labels = {
        "application": "Application",
        "third_party": "Third Party",
        "unknown": "Unknown Scope",
    }
    return labels.get(scope, scope.replace("_", " ").title())


def enrich_results(results: dict[str, Any], apk_path: Path) -> dict[str, Any]:
    metadata = results.setdefault("metadata", {})
    metadata["apk_name"] = apk_path.name
    return results


def rewrite_results(results: dict[str, Any], output_dir: Path) -> None:
    results_path = output_dir / "results.json"
    results_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")


def render_html_report(results: dict[str, Any]) -> str:
    metadata = results.get("metadata", {})
    summary = results.get("summary", {})
    findings = sorted(results.get("findings", []), key=severity_sort_key)
    decompilation = results.get("decompilation", {})
    warnings = metadata.get("warnings", [])

    generated = html.escape(str(metadata.get("generated_at_utc", "")))
    apk_name = html.escape(str(metadata.get("apk_name", "unknown.apk")))
    package_name = html.escape(str(metadata.get("package_name") or "unknown package"))
    total = int(summary.get("total_findings", len(findings)))
    app_findings = [item for item in findings if item.get("scope") == "application"]
    third_party_findings = [item for item in findings if item.get("scope") == "third_party"]
    unknown_findings = [
        item for item in findings if item.get("scope") not in {"application", "third_party"}
    ]

    severity_counts = Counter(str(item.get("severity", "info")).lower() for item in findings)
    category_counts = Counter(str(item.get("category", "Other")) for item in findings)
    scope_counts = Counter(str(item.get("scope", "unknown")).lower() for item in findings)

    severity_cards = "\n".join(
        f"""
        <div class="metric">
          <span>{html.escape(severity.title())}</span>
          <strong>{severity_counts.get(severity, 0)}</strong>
        </div>
        """
        for severity in ("critical", "high", "medium", "low", "info")
    )
    scope_cards = "\n".join(
        f"""
        <div class="metric">
          <span>{html.escape(scope_label(scope))}</span>
          <strong>{scope_counts.get(scope, 0)}</strong>
        </div>
        """
        for scope in ("application", "third_party")
    )

    category_rows = "\n".join(
        f"<tr><td>{html.escape(category)}</td><td>{count}</td></tr>"
        for category, count in sorted(category_counts.items())
    )
    if not category_rows:
        category_rows = '<tr><td colspan="2">No findings.</td></tr>'

    scope_rows = "\n".join(
        f"<tr><td>{html.escape(scope_label(scope))}</td><td>{count}</td></tr>"
        for scope, count in sorted(scope_counts.items())
    )
    if not scope_rows:
        scope_rows = '<tr><td colspan="2">No findings.</td></tr>'

    decompilation_rows = "\n".join(
        f"""
        <tr>
          <td>{html.escape(tool)}</td>
          <td>{render_badge(str(info.get("status", "unknown")))}</td>
          <td><code>{html.escape(str(info.get("exit_code", "n/a")))}</code></td>
        </tr>
        """
        for tool, info in sorted(decompilation.items())
    )
    if not decompilation_rows:
        decompilation_rows = '<tr><td colspan="3">No decompilation status available.</td></tr>'

    warning_html = ""
    if warnings:
        items = "".join(f"<li>{html.escape(str(warning))}</li>" for warning in warnings)
        warning_html = f'<section class="panel warning"><h2>Warnings</h2><ul>{items}</ul></section>'

    app_section = render_finding_section(
        "Application Findings",
        app_findings,
        "No application-owned findings were detected by the configured rules.",
    )
    third_party_section = render_collapsible_finding_section(
        "Third-Party / Framework Findings",
        third_party_findings,
        "No third-party or framework findings were detected.",
    )
    unknown_section = render_collapsible_finding_section(
        "Unknown Scope Findings",
        unknown_findings,
        "No unknown-scope findings were detected.",
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>DroidTriage Report - {apk_name}</title>
  <style>
    :root {{
      color-scheme: light;
      --bg: #f6f7f9;
      --panel: #ffffff;
      --text: #17202a;
      --muted: #64748b;
      --line: #d8dee8;
      --critical: #9f1239;
      --high: #b45309;
      --medium: #0369a1;
      --low: #4d7c0f;
      --info: #475569;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont,
        "Segoe UI", sans-serif;
      line-height: 1.5;
    }}
    header {{
      background: #111827;
      color: white;
      padding: 32px max(24px, calc((100vw - 1120px) / 2));
    }}
    main {{
      max-width: 1120px;
      margin: 0 auto;
      padding: 24px;
    }}
    h1, h2, h3 {{ margin: 0; }}
    h1 {{ font-size: 32px; }}
    h2 {{ font-size: 20px; margin-bottom: 16px; }}
    h3 {{ font-size: 17px; }}
    .subtle {{ color: #cbd5e1; margin: 8px 0 0; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .metric, .panel, .finding {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      box-shadow: 0 1px 2px rgb(15 23 42 / 0.04);
    }}
    .metric {{ padding: 16px; }}
    .metric span {{ display: block; color: var(--muted); font-size: 13px; }}
    .metric strong {{ display: block; font-size: 26px; margin-top: 4px; }}
    .panel {{ padding: 20px; margin-bottom: 20px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    td, th {{
      border-top: 1px solid var(--line);
      padding: 10px 8px;
      text-align: left;
      vertical-align: top;
    }}
    tr:first-child td {{ border-top: 0; }}
    code {{
      background: #eef2f7;
      border: 1px solid #d8dee8;
      border-radius: 5px;
      padding: 1px 5px;
      overflow-wrap: anywhere;
    }}
    .finding {{
      padding: 18px;
      margin-bottom: 12px;
    }}
    .finding header {{
      display: flex;
      justify-content: space-between;
      gap: 16px;
      align-items: flex-start;
      background: transparent;
      color: var(--text);
      padding: 0;
    }}
    .meta {{
      color: var(--muted);
      font-size: 13px;
      margin: 10px 0;
      overflow-wrap: anywhere;
    }}
    .evidence {{
      background: #0f172a;
      color: #e2e8f0;
      border-radius: 6px;
      padding: 12px;
      overflow-x: auto;
      white-space: pre-wrap;
    }}
    .badge {{
      border-radius: 999px;
      color: white;
      display: inline-block;
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0;
      line-height: 1;
      padding: 6px 9px;
      white-space: nowrap;
    }}
    .badge.critical {{ background: var(--critical); }}
    .badge.high {{ background: var(--high); }}
    .badge.medium {{ background: var(--medium); }}
    .badge.low {{ background: var(--low); }}
    .badge.info, .badge.success, .badge.unknown {{ background: var(--info); }}
    .badge.application {{ background: #166534; }}
    .badge.third-party {{ background: #334155; }}
    .badge.unknown-scope {{ background: #64748b; }}
    .badge.failed {{ background: var(--critical); }}
    .warning {{ border-color: #f59e0b; }}
    .empty {{ color: var(--muted); }}
    .finding-badges {{
      display: flex;
      gap: 8px;
      justify-content: flex-end;
      flex-wrap: wrap;
    }}
    .finding-group {{
      margin-top: 24px;
    }}
    .finding-group > summary {{
      cursor: pointer;
      font-size: 20px;
      font-weight: 700;
      list-style-position: inside;
      margin-bottom: 16px;
    }}
    .finding-group[open] > summary {{
      margin-bottom: 16px;
    }}
  </style>
</head>
<body>
  <header>
    <h1>DroidTriage Report</h1>
    <p class="subtle">
      APK: {apk_name} | Package: {package_name} | Generated UTC: {generated} | Findings: {total}
    </p>
  </header>
  <main>
    <section class="grid" aria-label="Severity summary">
      {severity_cards}
      {scope_cards}
    </section>

    {warning_html}

    <section class="panel">
      <h2>Decompilation</h2>
      <table>
        <tbody>
          {decompilation_rows}
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h2>Finding Categories</h2>
      <table>
        <tbody>
          {category_rows}
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h2>Finding Scope</h2>
      <table>
        <tbody>
          {scope_rows}
        </tbody>
      </table>
    </section>

    {app_section}
    {third_party_section}
    {unknown_section}
  </main>
</body>
</html>
"""


def render_finding_section(
    title: str,
    findings: list[dict[str, Any]],
    empty_message: str,
) -> str:
    rows = "\n".join(render_finding(finding) for finding in findings)
    if not rows:
        rows = f"""
        <article class="finding empty">
          <h3>No findings detected</h3>
          <p>{html.escape(empty_message)}</p>
        </article>
        """
    return f"""
    <section>
      <h2>{html.escape(title)} ({len(findings)})</h2>
      {rows}
    </section>
    """


def render_collapsible_finding_section(
    title: str,
    findings: list[dict[str, Any]],
    empty_message: str,
) -> str:
    rows = "\n".join(render_finding(finding) for finding in findings)
    if not rows:
        rows = f"""
        <article class="finding empty">
          <h3>No findings detected</h3>
          <p>{html.escape(empty_message)}</p>
        </article>
        """
    return f"""
    <details class="finding-group">
      <summary>{html.escape(title)} ({len(findings)})</summary>
      {rows}
    </details>
    """


def render_finding(finding: dict[str, Any]) -> str:
    title = html.escape(str(finding.get("title", "Untitled finding")))
    severity = html.escape(str(finding.get("severity", "info")).lower())
    category = html.escape(str(finding.get("category", "Other")))
    file_name = html.escape(str(finding.get("file", "unknown file")))
    line = html.escape(str(finding.get("line", "n/a")))
    rule_id = html.escape(str(finding.get("rule_id", "unknown_rule")))
    description = html.escape(str(finding.get("description", "")))
    recommendation = html.escape(str(finding.get("recommendation", "")))
    evidence = html.escape(str(finding.get("evidence", "")))
    scope = str(finding.get("scope", "unknown")).lower()
    badges = f"{render_badge(scope, scope_label(scope))} {render_badge(severity)}"

    recommendation_html = (
        f"<p><strong>Recommendation:</strong> {recommendation}</p>" if recommendation else ""
    )

    return f"""
    <article class="finding">
      <header>
        <div>
          <h3>{title}</h3>
          <div class="meta">{category} | <code>{rule_id}</code> | {file_name}:{line}</div>
        </div>
        <div class="finding-badges">{badges}</div>
      </header>
      <p>{description}</p>
      {recommendation_html}
      <pre class="evidence">{evidence}</pre>
    </article>
    """


def write_html_report(results: dict[str, Any], output_dir: Path) -> Path:
    report_path = output_dir / "report.html"
    report_path.write_text(render_html_report(results), encoding="utf-8")
    return report_path


def print_summary(results: dict[str, Any], output_dir: Path, report_path: Path) -> None:
    summary = results.get("summary", {})
    total = summary.get("total_findings", len(results.get("findings", [])))
    by_severity = summary.get("by_severity", {})
    by_scope = summary.get("by_scope", {})
    parts = [f"{severity}={count}" for severity, count in sorted(by_severity.items())]
    scope_parts = [f"{scope}={count}" for scope, count in sorted(by_scope.items())]
    print("\n[droidtriage] Analysis complete")
    print(f"[droidtriage] Findings: {total}" + (f" ({', '.join(parts)})" if parts else ""))
    if scope_parts:
        print(f"[droidtriage] Scope: {', '.join(scope_parts)}")
    print(f"[droidtriage] JSON: {output_dir / 'results.json'}")
    print(f"[droidtriage] HTML: {report_path}")


def main() -> int:
    args = parse_args()
    project_root = Path(__file__).resolve().parent
    apk_path = validate_apk(args.apk)
    output_dir = (
        args.output_dir or default_output_dir(project_root, apk_path)
    ).expanduser().resolve()

    if not args.no_build:
        build_image(args.docker, args.image, project_root)

    run_container(args.docker, args.image, apk_path, output_dir, project_root)

    results = enrich_results(read_results(output_dir / "results.json"), apk_path)
    rewrite_results(results, output_dir)
    report_path = write_html_report(results, output_dir)
    print_summary(results, output_dir, report_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
