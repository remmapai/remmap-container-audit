"""Output formatters (human text table, JSON, SARIF 2.1.0) for remmap-container-audit."""

from __future__ import annotations

import json
from typing import Any

from remmap_container_audit import __version__
from remmap_container_audit.engine import AuditResult
from remmap_container_audit.rules import RULES, RULES_BY_ID, SARIF_LEVEL, SEVERITY_ORDER


def format_text(result: AuditResult) -> str:
    lines: list[str] = []
    counts = result.count_by_severity()
    lines.append(
        f"remmap-container-audit {__version__} — scanned {len(result.files_scanned)} file(s), "
        f"{len(result.findings)} finding(s)"
    )
    lines.append(
        "Summary: "
        + ", ".join(f"{sev}={counts.get(sev, 0)}" for sev in ("critical", "high", "medium", "low", "info"))
    )
    if not result.findings:
        lines.append("PASS: No container security findings detected.")
        return "\n".join(lines)

    lines.append("")
    header = f"{'SEVERITY':<9} {'RULE':<7} {'LOCATION':<34} MESSAGE"
    lines.append(header)
    lines.append("-" * max(len(header), 80))
    for f in result.findings:
        loc = f"{f.file}:{f.line}"
        if len(loc) > 34:
            loc = "..." + loc[-31:]
        lines.append(f"{f.severity.upper():<9} {f.rule_id:<7} {loc:<34} {f.message}")
    return "\n".join(lines)


def format_json(result: AuditResult) -> str:
    payload: dict[str, Any] = {
        "tool": "remmap-container-audit",
        "version": __version__,
        "files_scanned": result.files_scanned,
        "summary": {
            "total": len(result.findings),
            "by_severity": result.count_by_severity(),
        },
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2)


def format_sarif(result: AuditResult) -> str:
    sarif_rules = []
    for r in RULES:
        sarif_rules.append(
            {
                "id": r.id,
                "name": r.id,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.description},
                "help": {
                    "text": f"{r.remediation} ({r.reference})",
                },
                "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
                "properties": {
                    "tags": ["security", "container", r.category],
                    "security-severity": {
                        "critical": "9.0",
                        "high": "7.5",
                        "medium": "5.0",
                        "low": "3.0",
                        "info": "1.0",
                    }[r.severity],
                },
            }
        )

    sarif_results = []
    for f in result.findings:
        rule = RULES_BY_ID[f.rule_id]
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.message} Remediation: {rule.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "remmap-container-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-container-audit",
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(doc, indent=2)


def format_rules_table() -> str:
    lines = [
        f"{'RULE':<8} {'SEVERITY':<9} {'CATEGORY':<13} {'REFERENCE':<26} TITLE",
        "-" * 100,
    ]
    for r in RULES:
        lines.append(
            f"{r.id:<8} {r.severity.upper():<9} {r.category:<13} {r.reference:<26} {r.title}"
        )
    return "\n".join(lines)


def should_fail(result: AuditResult, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in result.findings)
