from __future__ import annotations

import argparse
from pathlib import Path

from .core import (
    deduplicate,
    enrich_with_httpx,
    load_httpx_index,
    parse_generic,
    parse_nuclei,
    sort_findings,
    write_json,
    write_markdown,
)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Normalize and triage vulnerability scanner findings")
    p.add_argument("--nuclei", type=Path, help="Path to nuclei JSONL output")
    p.add_argument("--httpx", type=Path, help="Path to httpx JSONL output (optional enrichment)")
    p.add_argument("--generic", type=Path, nargs="*", default=[], help="Normalized finding JSONL files")
    p.add_argument("--out", type=Path, required=True, help="Output directory")
    return p.parse_args()


def main() -> int:
    args = parse_args()

    findings = []
    if args.nuclei:
        findings.extend(parse_nuclei(args.nuclei))

    for g in args.generic:
        findings.extend(parse_generic(g))

    if not findings:
        print("[error] no findings parsed. Provide --nuclei and/or --generic input.")
        return 1

    raw_count = len(findings)
    findings = deduplicate(findings)
    dedup_count = len(findings)

    httpx_index = load_httpx_index(args.httpx)
    if httpx_index:
        enrich_with_httpx(findings, httpx_index)

    findings = sort_findings(findings)

    args.out.mkdir(parents=True, exist_ok=True)
    json_out = args.out / "findings.json"
    md_out = args.out / "findings.md"

    write_json(json_out, findings)
    write_markdown(md_out, findings)

    print("[ok] vulntriage completed")
    print(f"[ok] input findings: {raw_count}")
    print(f"[ok] deduplicated findings: {dedup_count}")
    print(f"[ok] report: {md_out}")
    print(f"[ok] json: {json_out}")
    return 0
