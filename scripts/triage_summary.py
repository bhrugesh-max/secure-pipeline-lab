#!/usr/bin/env python3
"""First-pass triage of scanner results.

Reads every SARIF file in a folder (Semgrep, Trivy, Gitleaks all emit SARIF),
normalizes severity, removes duplicates that two scanners report for the same
file and line, writes a Markdown summary, and decides whether the build fails.

Exit codes: 0 = no blocking findings, 1 = blocking findings, 2 = bad input.

Usage:
    python triage_summary.py --sarif-dir results/ --fail-on HIGH \
        --summary "$GITHUB_STEP_SUMMARY"
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SECRET_TOOLS = {"gitleaks"}


@dataclass(frozen=True)
class Finding:
    tool: str
    rule_id: str
    severity: str
    path: str
    line: int
    message: str

    @property
    def location_key(self) -> tuple[str, int, str]:
        # Two scanners flagging the same line for the same class of issue is
        # one problem for a developer, not two.
        return (self.path, self.line, self.category)

    @property
    def category(self) -> str:
        rid = self.rule_id.lower()
        if self.tool in SECRET_TOOLS or "secret" in rid or "aws-access" in rid:
            return "secret"
        if "sql" in rid:
            return "sqli"
        if "subprocess" in rid or "command" in rid or "shell" in rid:
            return "cmdi"
        return rid


def severity_from(result: dict, rule: dict, tool: str) -> str:
    if tool in SECRET_TOOLS:
        return "CRITICAL"  # a committed secret is always urgent: rotate first, then fix
    props = {**rule.get("properties", {}), **result.get("properties", {})}
    score = props.get("security-severity")
    if score is not None:
        try:
            s = float(score)
        except (TypeError, ValueError):
            s = -1
        if s >= 9.0:
            return "CRITICAL"
        if s >= 7.0:
            return "HIGH"
        if s >= 4.0:
            return "MEDIUM"
        if s > 0:
            return "LOW"
    for tag in props.get("tags", []):
        if str(tag).upper() in ORDER:
            return str(tag).upper()
    level = result.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
    return {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}.get(level, "INFO")


def load_findings(sarif_dir: Path) -> list[Finding]:
    findings: list[Finding] = []
    files = sorted(sarif_dir.rglob("*.sarif"))
    if not files:
        raise FileNotFoundError(f"no .sarif files under {sarif_dir}")
    for f in files:
        doc = json.loads(f.read_text(encoding="utf-8"))
        for run in doc.get("runs", []):
            driver = run.get("tool", {}).get("driver", {})
            tool = (driver.get("name") or f.stem).lower().split()[0]
            rules = {r.get("id"): r for r in driver.get("rules", [])}
            for res in run.get("results", []):
                rule_id = res.get("ruleId", "unknown")
                rule = rules.get(rule_id, {})
                if tool == "semgrep" and "." in rule_id:
                    # Local rule IDs come prefixed with the config path; keep the rule name.
                    rule_id = rule_id.rsplit(".", 1)[-1]
                loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
                path = loc.get("artifactLocation", {}).get("uri", "?")
                line = loc.get("region", {}).get("startLine", 0)
                msg = res.get("message", {}).get("text", "").strip().splitlines()
                findings.append(
                    Finding(
                        tool=tool,
                        rule_id=rule_id,
                        severity=severity_from(res, rule, tool),
                        path=path,
                        line=line,
                        message=(msg[0] if msg else "")[:160],
                    )
                )
    return findings


def dedupe(findings: list[Finding]) -> list[Finding]:
    best: dict[tuple, Finding] = {}
    for f in findings:
        k = f.location_key
        if k not in best or ORDER.index(f.severity) < ORDER.index(best[k].severity):
            best[k] = f
    return sorted(best.values(), key=lambda f: (ORDER.index(f.severity), f.path, f.line))


def render(findings: list[Finding], raw_count: int, fail_on: str, blocking: list[Finding]) -> str:
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ORDER}
    verdict = "FAIL" if blocking else "PASS"
    out = [
        f"## Security gate: {verdict}",
        "",
        f"{len(findings)} unique findings ({raw_count} raw before de-duplication). "
        f"Build fails on {fail_on} and above.",
        "",
    ]
    if findings:
        out += ["| Severity | Count |", "| --- | --- |"]
        out += [f"| {s} | {counts[s]} |" for s in ORDER if counts[s]]
    if blocking:
        out += ["", "### Fix before merge", "", "| Severity | Tool | Rule | Location | Detail |",
                "| --- | --- | --- | --- | --- |"]
        for f in blocking:
            detail = f.message.replace("|", "\\|")
            out.append(f"| {f.severity} | {f.tool} | `{f.rule_id}` | `{f.path}:{f.line}` | {detail} |")
        if any(f.category == "secret" for f in blocking):
            out += ["", "> A secret was committed. Rotate it first; removing it from the code "
                    "does not remove it from git history."]
    rest = [f for f in findings if f not in blocking]
    if rest:
        out += ["", f"<details><summary>{len(rest)} non-blocking findings</summary>", "",
                "| Severity | Tool | Rule | Location |", "| --- | --- | --- | --- |"]
        out += [f"| {f.severity} | {f.tool} | `{f.rule_id}` | `{f.path}:{f.line}` |" for f in rest]
        out += ["", "</details>"]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--sarif-dir", type=Path, required=True)
    p.add_argument("--fail-on", default="HIGH", choices=ORDER)
    p.add_argument("--summary", type=Path, help="file to append the Markdown summary to")
    a = p.parse_args(argv)

    try:
        raw = load_findings(a.sarif_dir)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    findings = dedupe(raw)
    threshold = ORDER.index(a.fail_on)
    blocking = [f for f in findings if ORDER.index(f.severity) <= threshold]
    report = render(findings, len(raw), a.fail_on, blocking)
    print(report)
    if a.summary:
        with a.summary.open("a", encoding="utf-8") as fh:
            fh.write(report)
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
