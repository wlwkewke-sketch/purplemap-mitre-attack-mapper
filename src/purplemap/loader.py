"""Finding loaders for CSV, JSON and JSONL, and Markdown tables.

Column names are matched through a synonym map, case-insensitively, with
spaces and hyphens treated as underscores. A row with no title, or with a
structured (object) value in a text cell, is kept as a malformed finding
(one root error, excluded from mapping) instead of being silently dropped
or counted as a valid finding. Duplicate finding IDs and unrecognized
severities are kept but flagged in the finding warnings.
"""

from __future__ import annotations

import csv
import io
import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path

from purplemap import _safe_json as safe_json

__all__ = [
    "Finding",
    "LoadError",
    "detect_format",
    "load_findings_file",
    "load_findings_text",
    "normalize_header",
]


class LoadError(ValueError):
    """Raised when the input as a whole cannot be read as findings."""


@dataclass
class Finding:
    id: str
    title: str = ""
    description: str = ""
    evidence: str = ""
    severity: str = "unknown"
    asset: str = ""
    technique_raw: str = ""
    error: str | None = None
    warnings: list[str] = field(default_factory=list)

    @property
    def malformed(self) -> bool:
        return self.error is not None

    def match_text(self) -> str:
        return " ".join(
            part for part in (self.title, self.description, self.evidence) if part
        )

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "severity": self.severity,
            "asset": self.asset,
            "technique": self.technique_raw,
            "malformed": self.malformed,
            "error": self.error,
            "warnings": list(self.warnings),
        }


_SYNONYMS = {
    "id": "id",
    "finding_id": "id",
    "findingid": "id",
    "finding_no": "id",
    "number": "id",
    "ref": "id",
    "reference": "id",
    "title": "title",
    "finding": "title",
    "name": "title",
    "summary": "title",
    "vulnerability": "title",
    "issue": "title",
    "observation": "title",
    "description": "description",
    "detail": "description",
    "details": "description",
    "notes": "description",
    "finding_description": "description",
    "evidence": "evidence",
    "proof": "evidence",
    "poc": "evidence",
    "observed": "evidence",
    "command": "evidence",
    "severity": "severity",
    "risk": "severity",
    "risk_score": "severity",
    "score": "severity",
    "priority": "severity",
    "cvss": "severity",
    "cvss_score": "severity",
    "asset": "asset",
    "host": "asset",
    "hostname": "asset",
    "target": "asset",
    "system": "asset",
    "affected": "asset",
    "affected_system": "asset",
    "affected_systems": "asset",
    "technique": "technique_raw",
    "techniques": "technique_raw",
    "mitre": "technique_raw",
    "mitre_attack": "technique_raw",
    "mitre_attack_id": "technique_raw",
    "attack": "technique_raw",
    "attack_id": "technique_raw",
    "technique_id": "technique_raw",
    "technique_ids": "technique_raw",
    "ttps": "technique_raw",
    "attack_technique": "technique_raw",
    "attack_technique_id": "technique_raw",
    "attack_technique_name": "technique_raw",
    "technique_name": "technique_raw",
    "mitre_technique": "technique_raw",
    "mitre_technique_id": "technique_raw",
    "mitre_attack_technique": "technique_raw",
    "mitre_attack_technique_id": "technique_raw",
    "mitre_att_ck": "technique_raw",
    "mitre_att_ck_id": "technique_raw",
    "mitre_att_ck_technique": "technique_raw",
    "mitre_att_ck_technique_id": "technique_raw",
    "attck": "technique_raw",
    "attck_id": "technique_raw",
    "attck_technique": "technique_raw",
    "attck_technique_id": "technique_raw",
    "att_ck": "technique_raw",
    "att_ck_id": "technique_raw",
    "att_ck_technique": "technique_raw",
    "att_ck_technique_id": "technique_raw",
}

_SEVERITY_WORDS = {
    "critical": "critical",
    "crit": "critical",
    "high": "high",
    "medium": "medium",
    "med": "medium",
    "moderate": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "none": "info",
    "unknown": "unknown",
}


def normalize_header(name: str) -> str:
    text = re.sub(r"[^a-z0-9]+", "_", str(name).strip().lower()).strip("_")
    return _SYNONYMS.get(text, text)


def _severity(value: object, warnings: list[str]) -> str:
    if value is None:
        return "unknown"
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        warnings.append("severity is not a text or numeric value; treated as unknown")
        return "unknown"
    if isinstance(value, (int, float)):
        return _numeric_severity(float(value), warnings, str(value))
    text = value.strip().lower()
    if not text:
        return "unknown"
    if text in _SEVERITY_WORDS:
        return _SEVERITY_WORDS[text]
    for word in sorted(_SEVERITY_WORDS, key=len, reverse=True):
        if (
            text.startswith(word)
            and len(text) > len(word)
            and not text[len(word)].isalpha()
        ):
            return _SEVERITY_WORDS[word]
    slash_score = re.fullmatch(r"(\d+(?:\.\d+)?)\s*/\s*10", text)
    if slash_score:
        return _numeric_severity(float(slash_score.group(1)), warnings, text)
    try:
        return _numeric_severity(float(text), warnings, text)
    except ValueError:
        warnings.append(f"unrecognized severity '{text[:40]}' treated as unknown")
        return "unknown"


def _numeric_severity(score: float, warnings: list[str], shown: str) -> str:
    # Numeric severities are CVSS-style scores, which are finite and between
    # 0.0 and 10.0. Anything else is bad data, not a critical finding.
    if not math.isfinite(score) or not 0.0 <= score <= 10.0:
        warnings.append(f"severity score '{shown[:40]}' is outside 0-10; treated as unknown")
        return "unknown"
    return _score_to_severity(score)


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _cell_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join(_cell_text(item) for item in value)
    if isinstance(value, dict):
        return ", ".join(str(item) for item in value.values())
    return str(value).strip()


_TEXT_FIELDS = {"id", "title", "description", "evidence", "asset", "technique_raw"}
# Fields where a JSON list of values is plausible (several IDs, evidence lines).
_LIST_FIELDS = {"description", "evidence", "technique_raw"}
_FIELD_LABELS = {"technique_raw": "technique"}


def _text_value(canonical: str, value: object) -> tuple[str, str | None]:
    """Return (text, error); structured values are an error, never coerced."""
    label = _FIELD_LABELS.get(canonical, canonical)
    if value is None:
        return "", None
    if isinstance(value, bool) or isinstance(value, dict):
        return "", f"{label} is not a text value"
    if isinstance(value, (list, tuple)):
        if canonical not in _LIST_FIELDS:
            return "", f"{label} is not a text value"
        parts: list[str] = []
        for item in value:
            if item is None:
                continue
            if isinstance(item, bool) or isinstance(item, (dict, list, tuple)):
                return "", f"{label} is not a text value"
            parts.append(str(item).strip())
        return ", ".join(part for part in parts if part), None
    return str(value).strip(), None


def _finding_from_row(row: dict, fallback_id: str) -> Finding:
    mapped: dict[str, str] = {}
    warnings: list[str] = []
    type_error: str | None = None
    for key, value in row.items():
        if key is None:
            continue
        canonical = normalize_header(str(key))
        if canonical == "severity":
            if canonical not in mapped:
                mapped[canonical] = _severity(value, warnings)
            continue
        if canonical not in _TEXT_FIELDS:
            continue
        text, error = _text_value(canonical, value)
        if error is not None:
            if type_error is None:
                type_error = error
            continue
        if text and canonical not in mapped:
            mapped[canonical] = text
    finding = Finding(
        id=mapped.get("id") or fallback_id,
        title=mapped.get("title", ""),
        description=mapped.get("description", ""),
        evidence=mapped.get("evidence", ""),
        severity=mapped.get("severity", "unknown"),
        asset=mapped.get("asset", ""),
        technique_raw=mapped.get("technique_raw", ""),
    )
    finding.warnings.extend(warnings)
    if type_error is not None:
        finding.error = type_error
    elif not finding.title:
        finding.error = "missing title"
    return finding


def _is_blank_row(row: dict) -> bool:
    return all(_cell_text(value) == "" for value in row.values())


def _parse_csv(text: str) -> list[Finding]:
    # Evidence cells in real reports can hold long command output. The whole
    # input is already in memory, so raising the per-field limit is safe here.
    try:
        csv.field_size_limit(max(csv.field_size_limit(), 16 * 1024 * 1024))
    except OverflowError:
        csv.field_size_limit(2**31 - 1)
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise LoadError("CSV input has no header row")
    seen_headers: set[str] = set()
    duplicate_headers: list[str] = []
    for header in reader.fieldnames:
        canonical = normalize_header(str(header))
        if canonical in _TEXT_FIELDS or canonical == "severity":
            if canonical in seen_headers and canonical not in duplicate_headers:
                duplicate_headers.append(canonical)
            seen_headers.add(canonical)
    findings: list[Finding] = []
    try:
        for row_number, row in enumerate(reader, start=2):
            if row is None or _is_blank_row(row):
                continue
            finding = _finding_from_row(row, f"F-{row_number - 1:02d}")
            for canonical in duplicate_headers:
                finding.warnings.append(
                    f"duplicate column header '{canonical}': only one of "
                    "the columns is used"
                )
            extras = row.get(None)
            if extras and any(_cell_text(extra) for extra in extras):
                finding.warnings.append("row has more cells than the header; extra cells ignored")
            elif any(value is None for value in row.values()):
                finding.warnings.append(
                    "row has fewer cells than the header; missing cells are empty"
                )
            findings.append(finding)
    except csv.Error as exc:
        raise LoadError(f"invalid CSV: {exc}") from exc
    return findings


def _parse_json(text: str) -> list[Finding]:
    stripped = text.strip()
    if not stripped:
        raise LoadError("input is empty")
    payload: object
    try:
        payload = safe_json.loads(stripped)
    except RecursionError as exc:
        raise LoadError("invalid JSON: nesting too deep") from exc
    except json.JSONDecodeError:
        # JSONL: one object per line.
        rows: list[object] = []
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(safe_json.loads(line))
            except RecursionError as exc:
                raise LoadError("invalid JSON: nesting too deep") from exc
            except json.JSONDecodeError as exc:
                raise LoadError(f"invalid JSON: {exc}") from exc
        payload = rows
    if isinstance(payload, dict):
        for key in ("findings", "results", "issues", "items"):
            if isinstance(payload.get(key), list):
                payload = payload[key]
                break
            if isinstance(payload.get(key), dict):
                payload = [payload[key]]
                break
        else:
            payload = [payload]
    if not isinstance(payload, list):
        raise LoadError("JSON input must be a list of findings or an object holding one")
    findings: list[Finding] = []
    for index, row in enumerate(payload, start=1):
        if not isinstance(row, dict):
            findings.append(
                Finding(id=f"F-{index:02d}", error="finding is not an object")
            )
            continue
        findings.append(_finding_from_row(row, f"F-{index:02d}"))
    return findings


def _split_md_row(line: str) -> list[str]:
    text = line.strip().replace("\\|", "\x00")
    if text.startswith("|"):
        text = text[1:]
    if text.endswith("|") and not text.endswith("\\|"):
        text = text[:-1]
    return [cell.strip().replace("\x00", "|") for cell in text.split("|")]


def _is_separator_row(cells: list[str]) -> bool:
    return bool(cells) and all(re.fullmatch(r":?-{1,}:?", cell) for cell in cells)


def _parse_markdown(text: str) -> list[Finding]:
    lines = text.splitlines()
    header: list[str] | None = None
    header_index = -1
    for index, line in enumerate(lines[:-1]):
        if "|" not in line:
            continue
        cells = _split_md_row(line)
        if _is_separator_row(_split_md_row(lines[index + 1])):
            header = cells
            header_index = index
            break
    if header is None:
        raise LoadError("no Markdown table found (header row plus --- separator row)")
    findings: list[Finding] = []
    row_number = 0
    for line in lines[header_index + 2 :]:
        if "|" not in line:
            if findings:
                break
            continue
        cells = _split_md_row(line)
        if _is_separator_row(cells):
            continue
        if all(cell == "" for cell in cells):
            continue
        row_number += 1
        padded = (cells + [""] * len(header))[: len(header)]
        row = dict(zip(header, padded, strict=True))
        finding = _finding_from_row(row, f"F-{row_number:02d}")
        if len(cells) != len(header):
            finding.warnings.append("row cell count differs from the header; extra cells ignored")
        findings.append(finding)
    return findings


def detect_format(text: str, fmt: str = "auto", suffix: str = "") -> str:
    if fmt != "auto":
        formats = {"csv": "csv", "json": "json", "jsonl": "json", "md": "md", "markdown": "md"}
        try:
            return formats[fmt]
        except KeyError:
            raise LoadError(f"unknown input format {fmt!r}") from None
    suffix = suffix.lower()
    if suffix == ".csv":
        return "csv"
    if suffix in {".json", ".jsonl", ".ndjson"}:
        return "json"
    if suffix in {".md", ".markdown"}:
        return "md"
    stripped = text.lstrip("\ufeff").lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return "json"
    for line in text.splitlines()[:25]:
        if "|" in line and _is_separator_row(_split_md_row(line)):
            return "md"
    return "csv"


def load_findings_text(text: str, fmt: str = "auto", suffix: str = "") -> list[Finding]:
    if text.startswith("\ufeff"):
        text = text[1:]
    if not text.strip():
        raise LoadError("input is empty")
    kind = detect_format(text, fmt=fmt, suffix=suffix)
    if kind == "csv":
        findings = _parse_csv(text)
    elif kind == "json":
        findings = _parse_json(text)
    else:
        findings = _parse_markdown(text)
    if not findings:
        raise LoadError("no findings found in input")
    seen_ids: set[str] = set()
    for finding in findings:
        if finding.id in seen_ids:
            finding.warnings.append(f"duplicate finding id {finding.id}")
        else:
            seen_ids.add(finding.id)
    return findings


def load_findings_file(path: str | Path, fmt: str = "auto") -> list[Finding]:
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LoadError(f"{file_path}: file is not valid UTF-8 text") from exc
    return load_findings_text(text, fmt=fmt, suffix=file_path.suffix)
