"""Technique mapping: explicit technique IDs win, then keyword scoring.

Keyword matching runs on token sequences, so "lsass" does not match inside
"xlsass" and "pass-the-hash", "pass the hash", and "pass_the_hash" all match
the same phrase, and a plural matches the singular phrase ("scheduled
tasks" matches "scheduled task"). Phrases that normalize to the same
token sequence count once per technique; the score is the sum of weights
of matched keywords.
Scores and matched phrases are reported with every mapping so a reviewer
can check the decision. A tie at the top score is reported as ambiguous
with only the tied techniques listed.
"""

from __future__ import annotations

import copy
import csv
import io
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from purplemap import _safe_json as safe_json
from purplemap.loader import Finding
from purplemap.pack import PACK

__all__ = [
    "Mapping",
    "MatchResult",
    "explicit_technique_ids",
    "extract_cves",
    "load_bundled_pack",
    "load_cve_map",
    "load_pack_file",
    "merge_pack",
    "normalize_tokens",
    "score_finding",
    "validate_pack",
]

# Candidate technique-like tokens, captured whole so a malformed token such
# as T1003.0011 or T1003.001abc is reported invalid instead of being silently
# downgraded to the parent technique T1003.
_TECHNIQUE_RE = re.compile(r"(?<![A-Za-z0-9])T(\d{4})(?:\.(\d+))?([A-Za-z0-9]*)", re.IGNORECASE)
_TOKEN_RE = re.compile(r"[^\W_]+")
_CVE_RE = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,}(?![A-Za-z0-9])", re.IGNORECASE)


@dataclass
class Mapping:
    technique_id: str
    name: str
    tactic: str
    method: str
    score: int
    matched_keywords: list[str] = field(default_factory=list)
    verified: bool = True
    cve_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "tactic": self.tactic,
            "method": self.method,
            "score": self.score,
            "matched_keywords": list(self.matched_keywords),
            "verified": self.verified,
            "cve_ids": list(self.cve_ids),
        }


@dataclass
class MatchResult:
    finding: Finding
    status: str
    mappings: list[Mapping] = field(default_factory=list)
    best_candidate: tuple[str, int] | None = None

    @property
    def needs_review(self) -> bool:
        return self.status in {"unmapped", "ambiguous", "explicit_unverified"}

    def to_dict(self) -> dict:
        payload = self.finding.to_dict()
        payload["status"] = self.status
        payload["mappings"] = [mapping.to_dict() for mapping in self.mappings]
        payload["best_candidate"] = (
            {"technique_id": self.best_candidate[0], "score": self.best_candidate[1]}
            if self.best_candidate
            else None
        )
        return payload


def normalize_tokens(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


@lru_cache(maxsize=8192)
def _stem_token(token: str) -> str:
    # Deliberately small plural handling, applied to both the finding text
    # and the keyword phrase, so "scheduled tasks" matches "scheduled task"
    # and "hashes" matches "hash". Exact matches are tried first.
    if len(token) <= 3:
        return token
    if token.endswith("ies") and len(token) > 4:
        return token[:-3] + "y"
    if token.endswith(("ches", "shes", "sses", "xes", "zes", "hes")):
        return token[:-2]
    if token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


def _is_plausible_id(number: int) -> bool:
    return 1000 <= number <= 1999


def explicit_technique_ids(text: str) -> tuple[list[str], list[str]]:
    """Return (valid distinct IDs in order, invalid ID strings found)."""
    valid: list[str] = []
    invalid: list[str] = []
    for match in _TECHNIQUE_RE.finditer(text):
        number = int(match.group(1))
        sub = match.group(2)
        trailing = match.group(3)
        technique_id = f"T{number}" + (f".{sub}" if sub else "") + trailing
        plausible = (
            _is_plausible_id(number)
            and not trailing
            and (sub is None or len(sub) == 3)
        )
        if plausible:
            if technique_id not in valid:
                valid.append(technique_id)
        elif technique_id not in invalid:
            invalid.append(technique_id)
    return valid, invalid


def extract_cves(text: str) -> list[str]:
    """CVE ids in *text*, uppercased, in order of first appearance."""
    found: list[str] = []
    for match in _CVE_RE.finditer(text):
        cve = match.group(0).upper()
        if cve not in found:
            found.append(cve)
    return found


def _cve_map_pair(
    mapping: dict[str, list[str]], cve_text: str, technique_text: str, where: str
) -> None:
    cves = extract_cves(cve_text)
    if not cves:
        raise ValueError(f"{where}: no CVE id found in {cve_text.strip()[:40]!r}")
    valid, invalid = explicit_technique_ids(technique_text)
    if invalid:
        raise ValueError(f"{where}: invalid technique id {', '.join(invalid)}")
    if not valid:
        raise ValueError(f"{where}: no technique id found in {technique_text.strip()[:40]!r}")
    for cve in cves:
        techniques = mapping.setdefault(cve, [])
        for technique_id in valid:
            if technique_id not in techniques:
                techniques.append(technique_id)


def _normalise_column(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.strip().lower()).strip("_")


_CVE_COLUMNS = {"cve", "cve_id", "cveid", "vulnerability", "vulnerability_id"}
_TECHNIQUE_COLUMNS = {
    "technique",
    "techniques",
    "technique_id",
    "technique_ids",
    "techniqueid",
    "attack",
    "attack_id",
    "mitre",
    "mitre_attack_id",
}


def _load_cve_map_csv(text: str) -> dict[str, list[str]]:
    try:
        reader = csv.DictReader(io.StringIO(text))
        fieldnames = reader.fieldnames
        if not fieldnames:
            raise ValueError("CVE map CSV has no header row")
        normalised = {_normalise_column(str(name)): name for name in fieldnames if name}
        cve_column = next(
            (normalised[key] for key in sorted(_CVE_COLUMNS) if key in normalised), None
        )
        technique_column = next(
            (normalised[key] for key in sorted(_TECHNIQUE_COLUMNS) if key in normalised), None
        )
        if cve_column is None or technique_column is None:
            raise ValueError(
                "CVE map CSV needs a CVE column (cve or cve_id) and a technique "
                "column (technique or technique_id)"
            )
        mapping: dict[str, list[str]] = {}
        for line_number, row in enumerate(reader, start=2):
            cve_cell = str(row.get(cve_column) or "")
            technique_cell = str(row.get(technique_column) or "")
            if not cve_cell.strip() and not technique_cell.strip():
                continue
            _cve_map_pair(mapping, cve_cell, technique_cell, f"CSV line {line_number}")
    except csv.Error as exc:
        raise ValueError(f"invalid CVE map CSV: {exc}") from exc
    if not mapping:
        raise ValueError("CVE map has no CVE to technique pairs")
    return mapping


def _load_cve_map_json(text: str) -> dict[str, list[str]]:
    try:
        payload = safe_json.loads(text)
    except RecursionError as exc:
        raise ValueError("invalid CVE map JSON: nesting too deep") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid CVE map JSON: {exc}") from exc
    mapping: dict[str, list[str]] = {}
    if isinstance(payload, dict):
        wrapped = next(
            (
                payload[key]
                for key in ("mappings", "cve_map", "entries")
                if isinstance(payload.get(key), list)
            ),
            None,
        )
        if wrapped is not None:
            payload = wrapped
        else:
            for cve_key, value in payload.items():
                values = value if isinstance(value, list) else [value]
                for item in values:
                    _cve_map_pair(mapping, str(cve_key), str(item), f"CVE {str(cve_key)[:40]}")
            if not mapping:
                raise ValueError("CVE map has no CVE to technique pairs")
            return mapping
    if not isinstance(payload, list):
        raise ValueError("CVE map JSON must be a list of entries or an object keyed by CVE id")
    for position, item in enumerate(payload, start=1):
        where = f"entry {position}"
        if not isinstance(item, dict):
            raise ValueError(f"{where} is not an object with cve and technique fields")
        fields = {_normalise_column(str(key)): value for key, value in item.items()}
        cve_value = next((fields[key] for key in sorted(_CVE_COLUMNS) if key in fields), None)
        technique_value = next(
            (fields[key] for key in sorted(_TECHNIQUE_COLUMNS) if key in fields), None
        )
        if cve_value is None or technique_value is None:
            raise ValueError(
                f"{where} needs a cve (or cve_id) and a technique (or technique_id) field"
            )
        cves = cve_value if isinstance(cve_value, list) else [cve_value]
        techniques = technique_value if isinstance(technique_value, list) else [technique_value]
        for cve_item in cves:
            for technique_item in techniques:
                _cve_map_pair(mapping, str(cve_item), str(technique_item), where)
    if not mapping:
        raise ValueError("CVE map has no CVE to technique pairs")
    return mapping


def load_cve_map(path: str | Path) -> dict[str, list[str]]:
    """Load a user-supplied CVE to technique ID map (CSV or JSON).

    CSV needs CVE and technique columns. JSON is a list of
    ``{"cve": ..., "technique": ...}`` objects, or an object keyed by CVE
    id. A technique ID outside the active pack is kept and reported as
    unverified by the matcher, the same as an explicit ID in a finding.
    """
    text = Path(path).read_text(encoding="utf-8-sig")
    stripped = text.strip()
    if not stripped:
        raise ValueError("CVE map file is empty")
    suffix = Path(path).suffix.lower()
    if suffix == ".csv":
        return _load_cve_map_csv(text)
    if suffix == ".json":
        return _load_cve_map_json(text)
    return _load_cve_map_json(text) if stripped[0] in "[{" else _load_cve_map_csv(text)


def _keyword_weight(keyword: object, technique_id: str) -> tuple[str, int]:
    if isinstance(keyword, str):
        phrase, weight = keyword, 2
    elif isinstance(keyword, dict):
        phrase = str(keyword.get("phrase", "")).strip()
        raw_weight = keyword.get("weight", 2)
        if not isinstance(raw_weight, int) or isinstance(raw_weight, bool):
            raise ValueError(f"{technique_id}: keyword weight must be an integer")
        weight = raw_weight
    elif isinstance(keyword, (list, tuple)) and len(keyword) == 2:
        phrase = str(keyword[0]).strip()
        weight = keyword[1]
        if not isinstance(weight, int) or isinstance(weight, bool):
            raise ValueError(f"{technique_id}: keyword weight must be an integer")
    else:
        raise ValueError(f"{technique_id}: keywords must be strings or phrase/weight pairs")
    if not phrase:
        raise ValueError(f"{technique_id}: keyword phrase must not be empty")
    if not 1 <= weight <= 5:
        raise ValueError(f"{technique_id}: keyword weight {weight} is outside 1-5")
    return phrase, weight


def validate_pack(raw: object) -> list[dict]:
    """Validate and normalize pack entries from bundled or custom data."""
    if isinstance(raw, dict):
        raw = raw.get("techniques")
    if not isinstance(raw, list):
        raise ValueError("pack must be a list of techniques or an object with a techniques list")
    entries: list[dict] = []
    seen: set[str] = set()
    for position, item in enumerate(raw, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"pack entry {position} is not an object")
        technique_id = str(item.get("id", "")).strip().upper()
        valid, _ = explicit_technique_ids(technique_id)
        if valid != [technique_id]:
            raise ValueError(f"pack entry {position}: invalid technique id {technique_id!r}")
        if technique_id in seen:
            raise ValueError(f"duplicate technique id in pack: {technique_id}")
        seen.add(technique_id)
        raw_name = item.get("name", "")
        raw_tactic = item.get("tactic", "")
        if not isinstance(raw_name, str):
            raise ValueError(f"{technique_id}: name must be a string")
        if not isinstance(raw_tactic, str):
            raise ValueError(f"{technique_id}: tactic must be a string")
        name = raw_name.strip()
        tactic = raw_tactic.strip()
        if not name:
            raise ValueError(f"{technique_id}: name must not be empty")
        if not tactic:
            raise ValueError(f"{technique_id}: tactic must not be empty")
        if not isinstance(item.get("keywords", []), list):
            raise ValueError(f"{technique_id}: keywords must be a list")
        keywords: list[dict] = []
        keyword_positions: dict[tuple[str, ...], int] = {}
        for keyword in item.get("keywords", []):
            phrase, weight = _keyword_weight(keyword, technique_id)
            token_key = tuple(_stem_token(token) for token in normalize_tokens(phrase))
            if not token_key:
                raise ValueError(
                    f"{technique_id}: keyword phrase {phrase!r} has no letter or digit"
                )
            if token_key in keyword_positions:
                # Same phrase in another spelling counts once; keep the higher weight.
                existing = keywords[keyword_positions[token_key]]
                existing["weight"] = max(existing["weight"], weight)
                continue
            keyword_positions[token_key] = len(keywords)
            keywords.append({"phrase": phrase, "weight": weight})
        for field_name in ("data_sources", "sigma_categories"):
            value = item.get(field_name, [])
            if not isinstance(value, list) or not all(
                isinstance(entry, str) for entry in value
            ):
                raise ValueError(f"{technique_id}: {field_name} must be a list of strings")
        for field_name in ("detection", "validate"):
            if not isinstance(item.get(field_name, ""), str):
                raise ValueError(f"{technique_id}: {field_name} must be a string")
        entries.append(
            {
                "id": technique_id,
                "name": name,
                "tactic": tactic,
                "keywords": keywords,
                "data_sources": list(item.get("data_sources", [])),
                "sigma_categories": list(item.get("sigma_categories", [])),
                "detection": str(item.get("detection", "")).strip(),
                "validate": str(item.get("validate", "")).strip(),
            }
        )
    entries.sort(key=lambda entry: entry["id"])
    return entries


def load_bundled_pack() -> list[dict]:
    return validate_pack(copy.deepcopy(PACK))


def load_pack_file(path: str | Path) -> list[dict]:
    text = Path(path).read_text(encoding="utf-8-sig")
    try:
        payload = safe_json.loads(text)
    except RecursionError as exc:
        raise ValueError("invalid pack JSON: nesting too deep") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid pack JSON: {exc}") from exc
    return validate_pack(payload)


def merge_pack(base: list[dict], custom: list[dict]) -> list[dict]:
    """Overlay custom entries on the base pack by technique ID."""
    merged = {entry["id"]: copy.deepcopy(entry) for entry in base}
    for entry in custom:
        merged[entry["id"]] = copy.deepcopy(entry)
    return [merged[key] for key in sorted(merged)]


@lru_cache(maxsize=8192)
def _phrase_forms(phrase: str) -> tuple[str, str]:
    tokens = normalize_tokens(phrase)
    needle = " " + " ".join(tokens) + " "
    stemmed = " " + " ".join(_stem_token(token) for token in tokens) + " "
    return needle, stemmed


def _score_entry_prepared(
    haystack: str, stemmed_haystack: str, entry: dict
) -> tuple[int, list[str]]:
    score = 0
    matched: list[str] = []
    for keyword in entry["keywords"]:
        needle, stemmed_needle = _phrase_forms(keyword["phrase"])
        if needle == "  ":
            continue
        if needle in haystack or stemmed_needle in stemmed_haystack:
            score += int(keyword["weight"])
            matched.append(keyword["phrase"])
    return score, matched


def _score_entry(tokens: list[str], entry: dict) -> tuple[int, list[str]]:
    haystack = " " + " ".join(tokens) + " "
    stemmed_haystack = " " + " ".join(_stem_token(token) for token in tokens) + " "
    return _score_entry_prepared(haystack, stemmed_haystack, entry)


def score_finding(
    finding: Finding,
    pack: list[dict],
    min_score: int = 2,
    max_techniques: int = 3,
    cve_map: dict[str, list[str]] | None = None,
) -> MatchResult:
    if finding.malformed:
        return MatchResult(finding=finding, status="malformed")
    by_id = {entry["id"]: entry for entry in pack}
    search_text = " ".join(
        part
        for part in (finding.technique_raw, finding.title, finding.description, finding.evidence)
        if part
    )
    explicit, invalid = explicit_technique_ids(search_text)
    for bad in invalid:
        warning = f"invalid technique id {bad} ignored"
        if warning not in finding.warnings:
            finding.warnings.append(warning)
    if explicit:
        mappings: list[Mapping] = []
        any_unverified = False
        for technique_id in explicit:
            entry = by_id.get(technique_id)
            if entry is not None:
                mappings.append(
                    Mapping(
                        technique_id=technique_id,
                        name=entry["name"],
                        tactic=entry["tactic"],
                        method="explicit",
                        score=0,
                        verified=True,
                    )
                )
            else:
                any_unverified = True
                mappings.append(
                    Mapping(
                        technique_id=technique_id,
                        name="Not in bundled pack",
                        tactic="",
                        method="explicit",
                        score=0,
                        verified=False,
                    )
                )
        status = "explicit_unverified" if any_unverified else "mapped"
        return MatchResult(finding=finding, status=status, mappings=mappings)

    if cve_map:
        # A CVE named in the finding and listed in the user's CVE map wins
        # over keyword scoring, so a tie or a below-threshold hit does not
        # bury a mapping the user already stated. One mapping per
        # technique; every CVE that pointed at it is kept on the mapping.
        by_technique: dict[str, list[str]] = {}
        for cve in extract_cves(search_text):
            for technique_id in cve_map.get(cve, []):
                cves = by_technique.setdefault(technique_id, [])
                if cve not in cves:
                    cves.append(cve)
        if by_technique:
            cve_mappings: list[Mapping] = []
            any_unverified = False
            for technique_id, cves in by_technique.items():
                entry = by_id.get(technique_id)
                if entry is not None:
                    cve_mappings.append(
                        Mapping(
                            technique_id=technique_id,
                            name=entry["name"],
                            tactic=entry["tactic"],
                            method="cve_map",
                            score=0,
                            verified=True,
                            cve_ids=cves,
                        )
                    )
                else:
                    any_unverified = True
                    cve_mappings.append(
                        Mapping(
                            technique_id=technique_id,
                            name="Not in bundled pack",
                            tactic="",
                            method="cve_map",
                            score=0,
                            verified=False,
                            cve_ids=cves,
                        )
                    )
            status = "explicit_unverified" if any_unverified else "mapped"
            return MatchResult(finding=finding, status=status, mappings=cve_mappings)

    # Keyword scoring also reads the technique column, so a technique name
    # there ("Password Spraying") maps even when no ID was given. The asset
    # column is deliberately excluded.
    tokens = normalize_tokens(search_text)
    haystack = " " + " ".join(tokens) + " "
    stemmed_haystack = " " + " ".join(_stem_token(token) for token in tokens) + " "
    technique_name = finding.technique_raw.strip().lower()
    if technique_name:
        exact = [
            entry
            for entry in pack
            if entry["name"].strip().lower() == technique_name
        ]
        if exact:
            entry = max(exact, key=lambda item: len(item["name"]))
            keyword_score, _matched = _score_entry_prepared(
                haystack, stemmed_haystack, entry
            )
            score = keyword_score or 3
            return MatchResult(
                finding=finding,
                status="mapped",
                mappings=[
                    Mapping(
                        technique_id=entry["id"],
                        name=entry["name"],
                        tactic=entry["tactic"],
                        method="keyword",
                        score=score,
                        matched_keywords=[entry["name"]],
                        verified=True,
                    )
                ],
                best_candidate=(entry["id"], score),
            )
    scored: list[tuple[int, str, list[str]]] = []
    for entry in pack:
        score, matched = _score_entry_prepared(haystack, stemmed_haystack, entry)
        if score > 0:
            scored.append((score, entry["id"], matched))
    scored.sort(key=lambda item: (-item[0], item[1]))
    best = (scored[0][1], scored[0][0]) if scored else None
    hits = [item for item in scored if item[0] >= min_score][:max_techniques]
    if not hits:
        return MatchResult(finding=finding, status="unmapped", best_candidate=best)
    status = "mapped"
    if len(hits) >= 2 and hits[0][0] == hits[1][0]:
        # Only the tied top techniques are candidates; a lower-scoring third
        # hit is not part of the ambiguity and must not reach the backlog.
        status = "ambiguous"
        hits = [item for item in hits if item[0] == hits[0][0]]
    mappings = [
        Mapping(
            technique_id=technique_id,
            name=by_id[technique_id]["name"],
            tactic=by_id[technique_id]["tactic"],
            method="keyword",
            score=score,
            matched_keywords=matched,
            verified=True,
        )
        for score, technique_id, matched in hits
    ]
    return MatchResult(finding=finding, status=status, mappings=mappings, best_candidate=best)
