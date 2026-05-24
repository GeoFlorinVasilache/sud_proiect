# DroidTriage

DroidTriage is an automated static-analysis pipeline for Android APK triage. It runs apktool,
JADX, and ripgrep inside a Docker container, then writes a consolidated JSON and HTML report.

## Features

- Containerized Android decompilation with apktool and JADX
- Regex-based static scanning for permissions, secrets, endpoints, and suspicious code
- JSON report for automation
- HTML report for quick review
- Non-root container user and network-disabled analysis run

## Project layout

```text
.
├── analyze.py
├── Dockerfile
├── container/
│   ├── decompile.sh
│   ├── entrypoint.sh
│   └── scan.py
├── rules/
│   ├── android_permissions.json
│   ├── network.json
│   ├── secrets.json
│   └── suspicious_code.json
├── reports/
└── tests/
```

## Requirements

- Docker Desktop or Docker Engine
- Python 3.11+ on the host

The host Python code uses only the standard library. Analysis dependencies are installed in the
Docker image.

Optional developer tooling:

```bash
python3 -m pip install -r requirements-dev.txt
pre-commit install
```

## Usage

Run a full analysis:

```bash
python3 analyze.py path/to/app.apk
```

Use a custom output directory:

```bash
python3 analyze.py path/to/app.apk --output-dir reports/my_run
```

Reuse an already built image:

```bash
python3 analyze.py path/to/app.apk --no-build
```

The output directory contains:

- `results.json` - structured findings and decompilation status
- `report.html` - human-readable triage report

The report separates findings from application-owned files and third-party/framework files.
Application findings are derived from the manifest, decoded resources, and paths matching the
APK package name.

## Rule format

Rules are JSON files under `rules/`. Each rule has an ID, category, severity, regex pattern,
file globs, and remediation text.

Example:

```json
{
  "id": "network.cleartext_url",
  "category": "Network",
  "severity": "medium",
  "title": "Hardcoded cleartext URL",
  "pattern": "http://...",
  "include_globs": ["**/*.java"]
}
```

## Local smoke test

The scanner can be tested without Docker against the included fake decompilation fixture:

```bash
python3 container/scan.py \
  --workdir tests/fixtures/sample_workspace \
  --rules-dir rules \
  --output /tmp/droidtriage-results.json
```

## Notes

This tool is meant for initial triage. Findings should be reviewed by a human analyst before
being treated as confirmed vulnerabilities.
