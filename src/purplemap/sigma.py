"""Scan a local Sigma rules folder for ATT&CK technique tags.

A rule file counts once per technique it tags, however often the tag
repeats in that file. Only YAML files are read, one pass per file, so a
large rules clone is scanned without loading it whole. Unreadable files
are counted and skipped rather than aborting the scan.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

__all__ = ["SigmaScan", "scan_sigma_dir"]

# `attack.t1003.001`; a following letter/digit, or a dot plus digit (a
# longer sub-technique number), means this is not that tag.
_TAG_RE = re.compile(
    r"(?<![A-Za-z0-9])attack\.t(\d{4})(?:\.(\d{3}))?(?![A-Za-z0-9]|\.[0-9])",
    re.IGNORECASE,
)
_SUFFIXES = {".yml", ".yaml"}


@dataclass
class SigmaScan:
    files_scanned: int = 0
    unreadable_files: int = 0
    files_by_technique: dict[str, tuple[str, ...]] = field(default_factory=dict)


def _technique_ids_in_fragment(fragment: str) -> set[str]:
    ids: set[str] = set()
    for match in _TAG_RE.finditer(fragment.split("#", 1)[0]):
        number = int(match.group(1))
        if not 1000 <= number <= 1999:
            continue
        sub = match.group(2)
        ids.add(f"T{number}" + (f".{sub}" if sub else ""))
    return ids


def _technique_ids_in_text(text: str) -> set[str]:
    ids: set[str] = set()
    tags_indent: int | None = None
    for line in text.splitlines():
        stripped = line.lstrip()
        indent = len(line.expandtabs()) - len(line.expandtabs().lstrip())
        if tags_indent is not None:
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("- ") or stripped == "-":
                ids.update(_technique_ids_in_fragment(stripped))
                continue
            if indent <= tags_indent:
                tags_indent = None
            else:
                # Indented continuation of the tags value (multi-line
                # flow style); a comment line never ends the block.
                ids.update(_technique_ids_in_fragment(stripped))
                continue
        if tags_indent is None:
            match = re.match(r"(\s*)tags\s*:\s*(.*)$", line, re.IGNORECASE)
            if match:
                tags_indent = len(match.group(1).expandtabs())
                ids.update(_technique_ids_in_fragment(match.group(2)))
    return ids


def scan_sigma_dir(path: str | Path) -> SigmaScan:
    """Index YAML rule files under *path* by the technique tags they carry."""
    root = Path(path)
    if not root.exists():
        raise ValueError(f"folder not found: {root}")
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    by_technique: dict[str, set[str]] = {}
    scan = SigmaScan()
    for file_path in sorted(root.rglob("*")):
        if not file_path.is_file() or file_path.suffix.lower() not in _SUFFIXES:
            continue
        scan.files_scanned += 1
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            scan.unreadable_files += 1
            continue
        technique_ids = _technique_ids_in_text(text)
        if not technique_ids:
            continue
        relative = file_path.relative_to(root).as_posix()
        for technique_id in technique_ids:
            by_technique.setdefault(technique_id, set()).add(relative)
    scan.files_by_technique = {
        technique_id: tuple(sorted(files))
        for technique_id, files in sorted(by_technique.items())
    }
    return scan
