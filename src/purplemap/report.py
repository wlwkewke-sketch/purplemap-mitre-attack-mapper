"""Report builders: shared payload, human text, Markdown, Navigator layer."""

from __future__ import annotations

from collections.abc import Collection

from purplemap import __version__
from purplemap.matcher import MatchResult
from purplemap.output import format_table

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
_SEVERITY_COLORS = {
    "critical": "#b00020",
    "high": "#e65100",
    "medium": "#f9a825",
    "low": "#2e7d32",
    "info": "#616161",
    "unknown": "#616161",
}


def _severity_rank(severity: str) -> int:
    return _SEVERITY_RANK.get(severity, 5)


def _sigma_files(files_by_technique: dict[str, Collection[str]], technique_id: str) -> list[str]:
    # A parent tag (T1003) counts for a backlog sub-technique (T1003.001):
    # rules are often tagged at parent level only. The same file tagging
    # both still counts once.
    files = set(files_by_technique.get(technique_id, ()))
    if "." in technique_id:
        files.update(files_by_technique.get(technique_id.split(".", 1)[0], ()))
    return sorted(files)


def build_report(
    results: list[MatchResult],
    pack: list[dict],
    *,
    sigma_files_by_technique: dict[str, Collection[str]] | None = None,
    sigma_files_scanned: int = 0,
    sigma_unreadable_files: int = 0,
) -> dict:
    by_id = {entry["id"]: entry for entry in pack}
    valid = [result for result in results if result.status != "malformed"]
    malformed = [result for result in results if result.status == "malformed"]

    backlog_by_id: dict[str, dict] = {}
    for result in valid:
        if result.status == "ambiguous":
            # A guessed tie must not become two backlog items for one finding.
            # The finding stays visible in the findings list and review bucket.
            continue
        for mapping in result.mappings:
            entry = by_id.get(mapping.technique_id)
            item = backlog_by_id.setdefault(
                mapping.technique_id,
                {
                    "technique_id": mapping.technique_id,
                    "name": mapping.name,
                    "tactic": mapping.tactic,
                    "verified": mapping.verified,
                    "finding_ids": [],
                    "findings": [],
                    "data_sources": list(entry["data_sources"]) if entry else [],
                    "sigma_categories": list(entry["sigma_categories"]) if entry else [],
                    "detection": entry["detection"] if entry else "",
                    "validate": entry["validate"] if entry else "",
                    "max_severity": "unknown",
                    "sigma_rules": None,
                    "sigma_examples": [],
                },
            )
            # Duplicate IDs are flagged by the loader, but each distinct
            # finding still belongs in the backlog detail.
            item["finding_ids"].append(result.finding.id)
            item["findings"].append(
                {
                    "id": result.finding.id,
                    "title": result.finding.title,
                    "severity": result.finding.severity,
                    "asset": result.finding.asset,
                }
            )
            if _severity_rank(result.finding.severity) < _severity_rank(item["max_severity"]):
                item["max_severity"] = result.finding.severity

    backlog: list[dict] = []
    for item in backlog_by_id.values():
        gap_reasons: list[str] = []
        if not item["verified"]:
            gap_reasons.append("technique is not in the bundled pack; no detection data bundled")
        if item["verified"] and not item["data_sources"]:
            gap_reasons.append("no data sources listed in the pack for this technique")
        item["gap"] = bool(gap_reasons)
        item["gap_reasons"] = gap_reasons
        if sigma_files_by_technique is not None:
            files = _sigma_files(sigma_files_by_technique, item["technique_id"])
            item["sigma_rules"] = len(files)
            item["sigma_examples"] = files[:3]
        backlog.append(item)
    backlog.sort(
        key=lambda item: (
            _severity_rank(item["max_severity"]),
            -len(item["finding_ids"]),
            item["technique_id"],
        )
    )

    unmapped = [
        {
            "id": result.finding.id,
            "title": result.finding.title,
            "severity": result.finding.severity,
            "status": result.status,
            "best_candidate": (
                {"technique_id": result.best_candidate[0], "score": result.best_candidate[1]}
                if result.best_candidate
                else None
            ),
            "technique_ids": [mapping.technique_id for mapping in result.mappings]
            if result.status in {"explicit_unverified", "ambiguous"}
            else [],
        }
        for result in valid
        if result.needs_review
    ]

    summary = {
        "total": len(results),
        "valid": len(valid),
        "malformed": len(malformed),
        "mapped": sum(1 for result in valid if result.status == "mapped"),
        "unmapped": sum(1 for result in valid if result.status == "unmapped"),
        "ambiguous": sum(1 for result in valid if result.status == "ambiguous"),
        "explicit_unverified": sum(
            1 for result in valid if result.status == "explicit_unverified"
        ),
        "techniques_covered": len(backlog),
        "coverage_gaps": sum(1 for item in backlog if item["gap"]),
        "sigma_files_scanned": (
            sigma_files_scanned if sigma_files_by_technique is not None else None
        ),
        "sigma_unreadable_files": (
            sigma_unreadable_files if sigma_files_by_technique is not None else None
        ),
        "backlog_without_sigma_rules": (
            sum(1 for item in backlog if item["sigma_rules"] == 0)
            if sigma_files_by_technique is not None
            else None
        ),
    }
    return {
        "tool": "purplemap",
        "version": __version__,
        "summary": summary,
        "backlog": backlog,
        "unmapped": unmapped,
        "malformed": [
            {"id": result.finding.id, "error": result.finding.error, "title": result.finding.title}
            for result in malformed
        ],
        "findings": [result.to_dict() for result in results],
    }


def _status_label(result_dict: dict) -> str:
    return {
        "mapped": "MAPPED",
        "unmapped": "UNMAPPED",
        "ambiguous": "AMBIGUOUS",
        "explicit_unverified": "UNVERIFIED ID",
        "malformed": "MALFORMED",
    }.get(result_dict["status"], result_dict["status"].upper())


def _verdict(summary: dict) -> str:
    needs_review = summary["unmapped"] + summary["ambiguous"] + summary["explicit_unverified"]
    parts = []
    if needs_review:
        parts.append(f"{needs_review} finding(s) need manual review")
    if summary["malformed"]:
        parts.append(f"{summary['malformed']} malformed row(s) excluded")
    if not parts:
        return "Verdict: every valid finding mapped to a pack technique."
    return (
        "Verdict: "
        + "; ".join(parts)
        + f"; {summary['techniques_covered']} backlog technique(s) to build or verify."
    )


def _sigma_examples_text(item: dict) -> str:
    text = ", ".join(item["sigma_examples"])
    if item["sigma_rules"] > len(item["sigma_examples"]):
        text += ", ..."
    return text


def format_human(report: dict) -> str:
    summary = report["summary"]
    lines: list[str] = [
        "purplemap: findings to ATT&CK detection backlog",
        _verdict(summary),
        f"Findings: {summary['valid']} valid, {summary['malformed']} malformed, "
        f"{summary['mapped']} mapped, {summary['unmapped']} unmapped, "
        f"{summary['ambiguous']} ambiguous, {summary['explicit_unverified']} unverified",
        f"Techniques covered: {summary['techniques_covered']}  "
        f"Coverage gaps: {summary['coverage_gaps']}",
    ]
    if summary.get("sigma_files_scanned") is not None:
        sigma_line = (
            f"Sigma folder scanned: {summary['sigma_files_scanned']} rule file(s); "
            f"{summary['backlog_without_sigma_rules']} backlog technique(s) with no tagged rule"
        )
        if summary.get("sigma_unreadable_files"):
            sigma_line += f"; {summary['sigma_unreadable_files']} unreadable file(s) skipped"
        lines.append(sigma_line)
    lines.extend(["", "Findings"])
    rows = []
    for finding in report["findings"]:
        techniques = ", ".join(m["technique_id"] for m in finding["mappings"]) or "-"
        rows.append(
            [
                finding["id"],
                finding["severity"],
                _status_label(finding),
                techniques,
                finding["title"] or finding["error"] or "",
            ]
        )
    lines.append(format_table(["ID", "SEVERITY", "STATUS", "TECHNIQUE", "TITLE"], rows))

    if report["backlog"]:
        lines.extend(["", "Detection backlog (build or verify these detections)"])
        for item in report["backlog"]:
            title = f"{item['technique_id']} {item['name']}".strip()
            lines.append("")
            lines.append(title)
            meta = []
            if item["tactic"]:
                meta.append(f"tactic: {item['tactic']}")
            meta.append(f"max severity: {item['max_severity']}")
            meta.append("findings: " + ", ".join(item["finding_ids"]))
            lines.append("  " + "; ".join(meta))
            if item["gap"]:
                for reason in item["gap_reasons"]:
                    lines.append(f"  GAP: {reason}")
            if item["data_sources"]:
                lines.append("  Data sources:")
                lines.extend(f"    - {source}" for source in item["data_sources"])
            if item["sigma_categories"]:
                lines.append("  Sigma category hints: " + ", ".join(item["sigma_categories"]))
            if item.get("sigma_rules") is not None:
                if item["sigma_rules"] == 0:
                    lines.append("  Sigma rules in scanned folder: none tagged for this technique")
                else:
                    lines.append(
                        f"  Sigma rules in scanned folder: {item['sigma_rules']} "
                        f"({_sigma_examples_text(item)})"
                    )
            if item["detection"]:
                lines.append(f"  Detection: {item['detection']}")
            if item["validate"]:
                lines.append(f"  Validate: {item['validate']}")
    else:
        lines.extend(["", "Detection backlog: none (no findings mapped)"])

    if report["unmapped"]:
        lines.extend(["", "Needs manual review (unmapped, ambiguous, or unverified)"])
        for entry in report["unmapped"]:
            detail = entry["status"]
            if entry["technique_ids"]:
                detail += ": " + ", ".join(entry["technique_ids"])
            elif entry["best_candidate"] and entry["status"] == "unmapped":
                detail += (
                    f": best candidate below threshold {entry['best_candidate']['technique_id']} "
                    f"(score {entry['best_candidate']['score']})"
                )
            lines.append(f"  {entry['id']} [{entry['severity']}] {entry['title']} ({detail})")
    if report["malformed"]:
        lines.extend(["", "Malformed rows (excluded from mapping)"])
        for entry in report["malformed"]:
            lines.append(f"  {entry['id']}: {entry['error']}")
    return "\n".join(lines)


def _md_escape(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def format_markdown(report: dict) -> str:
    summary = report["summary"]
    lines: list[str] = [
        "# Purple-team detection backlog",
        "",
        "Produced by purplemap from pentest findings. Each mapped technique lists the "
        "data sources that should show the activity, Sigma-style category hints to "
        "search a rules repo with, a detection suggestion, and a validation note.",
        "",
        "## Summary",
        "",
        f"- Valid findings: {summary['valid']}",
        f"- Malformed rows: {summary['malformed']}",
        f"- Mapped: {summary['mapped']}",
        f"- Unmapped: {summary['unmapped']}",
        f"- Ambiguous: {summary['ambiguous']}",
        f"- Unverified explicit IDs: {summary['explicit_unverified']}",
        f"- Techniques covered: {summary['techniques_covered']}",
        f"- Coverage gaps: {summary['coverage_gaps']}",
    ]
    if summary.get("sigma_files_scanned") is not None:
        lines.append(f"- Sigma rule files scanned: {summary['sigma_files_scanned']}")
        without = summary["backlog_without_sigma_rules"]
        lines.append(f"- Backlog techniques with no tagged Sigma rule: {without}")
    lines.extend(
        [
            "",
            "## Findings",
            "",
            "| ID | Severity | Status | Techniques | Title |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for finding in report["findings"]:
        techniques = ", ".join(m["technique_id"] for m in finding["mappings"]) or "-"
        title = finding["title"] or finding["error"] or ""
        lines.append(
            f"| {_md_escape(finding['id'])} | {_md_escape(finding['severity'])} | "
            f"{_md_escape(_status_label(finding))} | {_md_escape(techniques)} | "
            f"{_md_escape(title)} |"
        )

    lines.extend(["", "## Detection backlog", ""])
    if not report["backlog"]:
        lines.append("No techniques mapped.")
    for item in report["backlog"]:
        lines.append(f"### {item['technique_id']} {item['name']}".rstrip())
        lines.append("")
        if item["tactic"]:
            lines.append(f"- Tactic: {item['tactic']}")
        lines.append(f"- Highest finding severity: {item['max_severity']}")
        lines.append(
            "- Findings: "
            + ", ".join(
                f"{_md_escape(f['id'])} ({_md_escape(f['severity'])}) {_md_escape(f['title'])}"
                for f in item["findings"]
            )
        )
        if item["gap"]:
            for reason in item["gap_reasons"]:
                lines.append(f"- GAP: {reason}")
        if item["data_sources"]:
            lines.append("- Data sources:")
            lines.extend(f"  - {source}" for source in item["data_sources"])
        if item["sigma_categories"]:
            lines.append("- Sigma category hints: " + ", ".join(item["sigma_categories"]))
        if item.get("sigma_rules") is not None:
            if item["sigma_rules"] == 0:
                lines.append("- Sigma rules in scanned folder: none tagged for this technique")
            else:
                lines.append(
                    f"- Sigma rules in scanned folder: {item['sigma_rules']} "
                    f"({_md_escape(_sigma_examples_text(item))})"
                )
        if item["detection"]:
            lines.append(f"- Detection: {item['detection']}")
        if item["validate"]:
            lines.append(f"- Validate: {item['validate']}")
        lines.append("")

    lines.extend(["## Needs manual review", ""])
    if not report["unmapped"]:
        lines.append("Nothing in this bucket.")
    for entry in report["unmapped"]:
        detail = entry["status"]
        if entry["technique_ids"]:
            detail += ": " + ", ".join(entry["technique_ids"])
        elif entry["best_candidate"] and entry["status"] == "unmapped":
            detail += (
                f": best candidate {entry['best_candidate']['technique_id']} "
                f"(score {entry['best_candidate']['score']}, below threshold)"
            )
        lines.append(
            f"- {_md_escape(entry['id'])} [{_md_escape(entry['severity'])}] "
            f"{_md_escape(entry['title'])} ({detail})"
        )

    if report["malformed"]:
        lines.extend(["", "## Malformed rows", ""])
        for entry in report["malformed"]:
            lines.append(f"- {entry['id']}: {entry['error']}")
    return "\n".join(lines) + "\n"


def navigator_layer(report: dict, name: str = "purplemap coverage") -> dict:
    techniques: list[dict] = []
    for item in report["backlog"]:
        comment_parts = [
            f"{finding['id']} [{finding['severity']}] {finding['title']}"
            for finding in item["findings"]
        ]
        if item.get("sigma_rules") is not None:
            comment_parts.append(f"sigma rules: {item['sigma_rules']}")
        techniques.append(
            {
                "techniqueID": item["technique_id"],
                "score": len(item["finding_ids"]),
                "color": _SEVERITY_COLORS.get(item["max_severity"], "#616161"),
                "comment": "; ".join(comment_parts),
                "enabled": True,
            }
        )
    techniques.sort(key=lambda entry: entry["techniqueID"])
    return {
        "name": name,
        "versions": {"attack": "16", "navigator": "4.9.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (
            "Coverage from purplemap: findings mapped to ATT&CK techniques. "
            "Color follows the highest finding severity per technique; "
            "score is the number of findings mapped to the technique."
        ),
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffecb3", "#ffcc80", "#ef5350"],
            "minValue": 0,
            "maxValue": max([5] + [entry["score"] for entry in techniques]),
        },
    }
