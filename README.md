# vulntriage

`vulntriage` is a lightweight post-processing CLI that converts noisy scanner output into a clean, deduplicated, prioritized report.

## ⚠️ Legal / Ethical Scope
Use this tool **only** against targets you own, labs/CTFs, or systems where you have explicit written permission to test.

## Features (v1)
- Parse `nuclei` JSONL output
- Optional `httpx` JSONL enrichment (status, title, technologies)
- Optional generic JSONL input already matching the normalized schema
- Normalize + deduplicate findings
- Severity-based prioritization
- Export:
  - `findings.json` (machine-readable)
  - `findings.md` (human-readable)

## Install (standalone CLI)
```bash
cd vulntriage
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

> This installs a shell command: `vulntriage`

## Usage
```bash
vulntriage \
  --nuclei ../recon/out/raw_nuclei.jsonl \
  --httpx ../recon/out/raw_httpx.jsonl \
  --out out/triage
```

You can also pass normalized JSONL files:
```bash
vulntriage --generic normalized_findings.jsonl --out out/triage
```

## Normalized finding schema
```json
{
  "target": "https://app.example.com/login",
  "issue": "Missing Security Headers",
  "severity": "low",
  "confidence": "high",
  "source": "nuclei",
  "template_id": "missing-security-headers",
  "evidence": "X-Frame-Options not set",
  "remediation": "Set X-Frame-Options and CSP headers"
}
```

## Output
- `<out>/findings.json`
- `<out>/findings.md`

## Example
```bash
vulntriage --nuclei sample/nuclei.jsonl --out out/triage
```

The Markdown report includes:
- scope disclaimer
- severity summary counts
- prioritized findings table
- remediation notes

## Package entry points
- `vulntriage` (installed CLI)
- `python -m vulntriage` (module mode)
- `python vulntriage.py` (backward-compatible launcher)
