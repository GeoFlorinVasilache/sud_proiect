#!/usr/bin/env python3
"""Static rule scanner used inside the DroidTriage container."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


DEFAULT_EXCLUDES = [
    "**/.git/**",
    "**/build/**",
    "**/dist/**",
    "**/*.png",
    "**/*.jpg",
    "**/*.jpeg",
    "**/*.gif",
    "**/*.webp",
    "**/*.dex",
    "**/*.so",
    "**/*.jar",
    "**/*.zip",
]
MAX_EVIDENCE_LENGTH = 320
SCOPE_APPLICATION = "application"
SCOPE_THIRD_PARTY = "third_party"
SCOPE_UNKNOWN = "unknown"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Scan decompiled APK artifacts with JSON rules.")
    parser.add_argument("--apk", type=Path, help="Original APK path.", default=None)
    parser.add_argument(
        "--workdir", type=Path, required=True, help="Workspace with decompiled files."
    )
    parser.add_argument(
        "--rules-dir", type=Path, required=True, help="Directory containing rule JSON files."
    )
    parser.add_argument("--output", type=Path, required=True, help="Path to write results.json.")
    return parser.parse_args()


def load_rules(rules_dir: Path) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for path in sorted(rules_dir.glob("*.json")):
        with path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        entries = payload.get("rules", payload) if isinstance(payload, dict) else payload
        for entry in entries:
            entry["source_file"] = path.name
            rules.append(entry)
    return rules


def scan_roots(workdir: Path) -> list[Path]:
    candidates = [workdir / "apktool", workdir / "jadx"]
    roots = [path for path in candidates if path.exists()]
    return roots or [workdir]


def detect_package_name(workdir: Path) -> str | None:
    candidates = [
        workdir / "apktool" / "AndroidManifest.xml",
        workdir / "jadx" / "resources" / "AndroidManifest.xml",
    ]
    for path in candidates:
        if not path.exists():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = re.search(r"<manifest[^>]*\bpackage=[\"']([^\"']+)[\"']", text)
        if match:
            return match.group(1)
    return None


def classify_scope(relative_file: str, package_name: str | None) -> str:
    if relative_file.endswith("AndroidManifest.xml"):
        return SCOPE_APPLICATION
    if relative_file.startswith(("apktool/res/", "apktool/assets/")):
        return SCOPE_APPLICATION

    if not package_name:
        return SCOPE_UNKNOWN

    package_path = package_name.replace(".", "/")
    if package_path and package_path in relative_file:
        return SCOPE_APPLICATION

    return SCOPE_THIRD_PARTY


def rg_available() -> bool:
    return shutil.which("rg") is not None


def build_rg_command(rule: dict[str, Any], roots: list[Path]) -> list[str]:
    command = [
        "rg",
        "--json",
        "--line-number",
        "--column",
        "--hidden",
        "-I",
        "-U",
        "--regexp",
        str(rule["pattern"]),
    ]

    for glob in rule.get("include_globs", ["**/*"]):
        command.extend(["--glob", glob])
    for glob in rule.get("exclude_globs", DEFAULT_EXCLUDES):
        command.extend(["--glob", f"!{glob}"])

    command.extend(str(root) for root in roots)
    return command


def run_rg(
    rule: dict[str, Any],
    roots: list[Path],
    workdir: Path,
    package_name: str | None,
) -> tuple[list[dict[str, Any]], str | None]:
    command = build_rg_command(rule, roots)
    completed = subprocess.run(command, text=True, capture_output=True, check=False)
    if completed.returncode not in (0, 1):
        return [], completed.stderr.strip() or f"ripgrep failed for {rule['id']}"

    findings: list[dict[str, Any]] = []
    for line in completed.stdout.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if event.get("type") != "match":
            continue
        data = event.get("data", {})
        file_path = Path(data.get("path", {}).get("text", ""))
        line_number = int(data.get("line_number", 0))
        text = data.get("lines", {}).get("text", "").rstrip("\n")
        if should_ignore_match(rule, text):
            continue
        finding = make_finding(rule, file_path, line_number, text, workdir, package_name)
        if rule.get("application_only") and finding["scope"] != SCOPE_APPLICATION:
            continue
        findings.append(finding)
        if len(findings) >= int(rule.get("max_findings", 100)):
            break
    return findings, None


def iter_text_files(roots: Iterable[Path]) -> Iterable[Path]:
    for root in roots:
        if root.is_file():
            yield root
            continue
        for current_root, _, files in os.walk(root):
            for name in files:
                path = Path(current_root) / name
                if should_skip(path):
                    continue
                yield path


def should_skip(path: Path) -> bool:
    normalized = path.as_posix()
    return any(fnmatch.fnmatch(normalized, pattern) for pattern in DEFAULT_EXCLUDES)


def python_regex_scan(
    rule: dict[str, Any],
    roots: list[Path],
    workdir: Path,
    package_name: str | None,
) -> tuple[list[dict[str, Any]], str | None]:
    try:
        pattern = re.compile(str(rule["pattern"]))
    except re.error as exc:
        return [], f"Invalid regex for {rule['id']}: {exc}"

    findings: list[dict[str, Any]] = []
    include_globs = rule.get("include_globs", ["**/*"])
    for path in iter_text_files(roots):
        relative = safe_relative(path, workdir)
        if not any(fnmatch.fnmatch(relative, glob) for glob in include_globs):
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for line_number, text in enumerate(lines, 1):
            if pattern.search(text):
                if should_ignore_match(rule, text):
                    continue
                finding = make_finding(rule, path, line_number, text, workdir, package_name)
                if rule.get("application_only") and finding["scope"] != SCOPE_APPLICATION:
                    continue
                findings.append(finding)
                if len(findings) >= int(rule.get("max_findings", 100)):
                    return findings, None
    return findings, None


def should_ignore_match(rule: dict[str, Any], text: str) -> bool:
    for pattern in rule.get("ignore_patterns", []):
        try:
            if re.search(pattern, text):
                return True
        except re.error:
            continue
    return False


def safe_relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def collapse_text(text: str) -> str:
    collapsed = re.sub(r"\s+", " ", text).strip()
    if len(collapsed) <= MAX_EVIDENCE_LENGTH:
        return collapsed
    return collapsed[: MAX_EVIDENCE_LENGTH - 3] + "..."


def mask_value(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


def sanitize_evidence(text: str, mask: bool) -> str:
    collapsed = collapse_text(text)
    if not mask:
        return collapsed

    assignment_pattern = re.compile(r"([:=]\s*[\"']?)([^\"'\s,;]{6,})([\"']?)")
    return assignment_pattern.sub(
        lambda match: match.group(1) + mask_value(match.group(2)) + match.group(3),
        collapsed,
    )


def make_finding(
    rule: dict[str, Any],
    path: Path,
    line_number: int,
    evidence: str,
    workdir: Path,
    package_name: str | None,
) -> dict[str, Any]:
    relative_file = safe_relative(path, workdir)
    sanitized = sanitize_evidence(evidence, bool(rule.get("mask_evidence", False)))
    scope = classify_scope(relative_file, package_name)
    digest = hashlib.sha1(
        f"{rule['id']}:{relative_file}:{line_number}:{sanitized}".encode("utf-8")
    ).hexdigest()[:12]

    return {
        "id": digest,
        "rule_id": rule["id"],
        "category": rule.get("category", "Other"),
        "severity": str(rule.get("severity", "info")).lower(),
        "title": rule.get("title", rule["id"]),
        "description": rule.get("description", ""),
        "recommendation": rule.get("recommendation", ""),
        "file": relative_file,
        "line": line_number,
        "scope": scope,
        "evidence": sanitized,
    }


def deduplicate(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, int, str]] = set()
    unique: list[dict[str, Any]] = []
    for finding in findings:
        key = (
            finding["rule_id"],
            finding["file"],
            int(finding["line"]),
            finding["evidence"],
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def read_exit_code(path: Path) -> int | None:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def tail_log(path: Path, lines: int = 20) -> list[str]:
    try:
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return content[-lines:]


def decompilation_status(workdir: Path) -> dict[str, dict[str, Any]]:
    status: dict[str, dict[str, Any]] = {}
    log_dir = workdir / "logs"
    for tool in ("apktool", "jadx"):
        exit_code = read_exit_code(log_dir / f"{tool}.exit")
        if exit_code is None:
            tool_status = "not_run"
        elif exit_code == 0:
            tool_status = "success"
        else:
            tool_status = "failed"
        status[tool] = {
            "status": tool_status,
            "exit_code": exit_code,
            "log_tail": tail_log(log_dir / f"{tool}.log"),
        }
    return status


def summarize(findings: list[dict[str, Any]]) -> dict[str, Any]:
    by_severity = Counter(finding["severity"] for finding in findings)
    by_category = Counter(finding["category"] for finding in findings)
    by_scope = Counter(finding.get("scope", SCOPE_UNKNOWN) for finding in findings)
    by_rule = Counter(finding["rule_id"] for finding in findings)
    return {
        "total_findings": len(findings),
        "application_findings": by_scope.get(SCOPE_APPLICATION, 0),
        "third_party_findings": by_scope.get(SCOPE_THIRD_PARTY, 0),
        "by_severity": dict(sorted(by_severity.items())),
        "by_category": dict(sorted(by_category.items())),
        "by_scope": dict(sorted(by_scope.items())),
        "by_rule": dict(sorted(by_rule.items())),
    }


def main() -> int:
    args = parse_args()
    rules = load_rules(args.rules_dir)
    roots = scan_roots(args.workdir)
    package_name = detect_package_name(args.workdir)
    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    use_rg = rg_available()

    if not use_rg:
        warnings.append("ripgrep was not available; Python regex fallback was used.")
    if not roots:
        warnings.append("No decompiled artifacts were found to scan.")

    for rule in rules:
        matches, error = (
            run_rg(rule, roots, args.workdir, package_name)
            if use_rg
            else python_regex_scan(rule, roots, args.workdir, package_name)
        )
        findings.extend(matches)
        if error:
            warnings.append(error)

    findings = deduplicate(findings)
    generated_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    results = {
        "metadata": {
            "tool": "DroidTriage",
            "scanner_version": "0.1.0",
            "apk_name": args.apk.name if args.apk else None,
            "package_name": package_name,
            "generated_at_utc": generated_at,
            "rules_loaded": len(rules),
            "warnings": warnings,
        },
        "decompilation": decompilation_status(args.workdir),
        "summary": summarize(findings),
        "findings": findings,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
