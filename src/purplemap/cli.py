"""Command-line interface for purplemap."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from purplemap import __version__
from purplemap.loader import LoadError, load_findings_file, load_findings_text
from purplemap.matcher import (
    load_bundled_pack,
    load_cve_map,
    load_pack_file,
    merge_pack,
    score_finding,
)
from purplemap.output import format_json, format_table
from purplemap.report import build_report, format_human, format_markdown, navigator_layer
from purplemap.sigma import scan_sigma_dir


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="purplemap",
        description=(
            "Map pentest findings (CSV, JSON, or Markdown table) to MITRE ATT&CK "
            "techniques and turn them into a detection backlog with concrete log "
            "sources and validation notes. Offline: reads a findings file you "
            "already hold, makes no network calls."
        ),
        epilog=(
            "Finding columns (any spelling): id/title or finding/description/evidence/"
            "severity/asset or host/technique. Explicit technique IDs "
            "(T1003.006 and similar) win over keyword scoring, then a CVE named in "
            "the finding and listed in --cve-map, then keywords. Lines: --sigma-dir "
            "annotates backlog techniques with tagged Sigma rule counts from a "
            "local rules folder. Exit codes: 0 = every "
            "valid finding mapped to a pack technique, 1 = something needs manual "
            "review (unmapped, ambiguous, unverified ID, coverage gap, or malformed "
            "row), 2 = usage or input error."
        ),
    )
    parser.add_argument(
        "input",
        nargs="?",
        metavar="FINDINGS",
        help="Findings file (.csv, .json/.jsonl, or .md with a table). "
        "Omit when --stdin, --list-techniques, or --export-pack is used.",
    )
    parser.add_argument(
        "--format",
        dest="input_format",
        choices=["auto", "csv", "json", "md"],
        default="auto",
        help="Input format (default: auto-detect from extension, then content)",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read findings from stdin instead of a file",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=2,
        metavar="N",
        help="Minimum keyword score to map a finding (default: 2)",
    )
    parser.add_argument(
        "--pack",
        metavar="FILE",
        default=None,
        help="Custom pack JSON. Entries override or extend the bundled pack by technique ID.",
    )
    parser.add_argument(
        "--export-pack",
        metavar="FILE",
        default=None,
        help="Write the active pack (bundled plus any --pack) as JSON to FILE, then exit",
    )
    parser.add_argument(
        "--list-techniques",
        action="store_true",
        help="List the active pack techniques and exit",
    )
    parser.add_argument(
        "--cve-map",
        metavar="FILE",
        default=None,
        help="CSV or JSON file mapping CVE ids to technique ids (columns cve and "
        "technique, a list of {cve, technique} objects, or an object keyed by CVE "
        "id). A CVE named in a finding maps it even when keyword scoring ties "
        "or scores below --min-score.",
    )
    parser.add_argument(
        "--sigma-dir",
        metavar="DIR",
        default=None,
        help="Local Sigma rules folder. Backlog techniques are annotated with the "
        "number of rule files tagging them (attack.t#### tags; a parent tag "
        "counts for its sub-techniques).",
    )
    parser.add_argument(
        "--markdown-out",
        metavar="FILE",
        default=None,
        help="Also write a Markdown detection backlog report to FILE",
    )
    parser.add_argument(
        "--navigator-out",
        metavar="FILE",
        default=None,
        help="Also write an ATT&CK Navigator layer JSON file to FILE",
    )
    parser.add_argument(
        "--navigator-name",
        metavar="NAME",
        default="purplemap coverage",
        help="Layer name for --navigator-out (default: 'purplemap coverage')",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON on stdout instead of the human report",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _load_pack(path: str | None) -> list[dict]:
    pack = load_bundled_pack()
    if path:
        pack = merge_pack(pack, load_pack_file(path))
    return pack


def _write_text(path_text: str, content: str) -> None:
    Path(path_text).write_text(content, encoding="utf-8")


def _print_json(payload: object) -> None:
    # Stdout may be cp1252: backslashreplace escapes are not valid JSON for
    # astral characters, so fall back to ASCII-escaped JSON there. Files
    # written with _write_text stay UTF-8 and keep literal characters.
    text = format_json(payload)
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        text.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        text = format_json(payload, ensure_ascii=True)
    print(text)


def _run(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        pack = _load_pack(args.pack)
    except (OSError, ValueError) as exc:
        print(f"error: cannot load pack: {exc}", file=sys.stderr)
        return 2
    if args.min_score < 1 or args.min_score > 20:
        print("error: --min-score must be between 1 and 20", file=sys.stderr)
        return 2

    if args.list_techniques and (args.input or args.stdin):
        print(
            "error: --list-techniques does not take a findings input",
            file=sys.stderr,
        )
        return 2
    if args.export_pack and (args.input or args.stdin):
        print("error: --export-pack does not take a findings input", file=sys.stderr)
        return 2
    if args.export_pack and args.list_techniques:
        print(
            "error: --export-pack and --list-techniques cannot be combined",
            file=sys.stderr,
        )
        return 2
    if args.list_techniques and (args.cve_map or args.sigma_dir):
        print(
            "error: --list-techniques does not take --cve-map or --sigma-dir",
            file=sys.stderr,
        )
        return 2
    if args.export_pack and (args.cve_map or args.sigma_dir):
        print(
            "error: --export-pack does not take --cve-map or --sigma-dir",
            file=sys.stderr,
        )
        return 2

    if args.export_pack:
        payload = {"techniques": pack}
        try:
            _write_text(args.export_pack, format_json(payload) + "\n")
        except OSError as exc:
            print(f"error: cannot write pack file: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.list_techniques:
        if args.json_output:
            _print_json({"tool": "purplemap", "version": __version__, "techniques": pack})
        else:
            rows = [
                [entry["id"], entry["name"], entry["tactic"], len(entry["data_sources"])]
                for entry in pack
            ]
            print(format_table(["ID", "NAME", "TACTIC", "DATA SOURCES"], rows))
        return 0

    if args.stdin and args.input:
        print("error: give findings as a file or --stdin, not both", file=sys.stderr)
        return 2
    if not args.stdin and not args.input:
        print("error: provide a FINDINGS file or use --stdin", file=sys.stderr)
        return 2

    cve_map = None
    if args.cve_map:
        try:
            cve_map = load_cve_map(args.cve_map)
        except (OSError, ValueError) as exc:
            print(f"error: cannot load CVE map: {exc}", file=sys.stderr)
            return 2
    sigma_scan = None
    if args.sigma_dir:
        try:
            sigma_scan = scan_sigma_dir(args.sigma_dir)
        except (OSError, ValueError) as exc:
            print(f"error: cannot scan Sigma folder: {exc}", file=sys.stderr)
            return 2

    try:
        if args.stdin:
            suffix = {"csv": ".csv", "json": ".json", "md": ".md"}.get(args.input_format, "")
            findings = load_findings_text(
                sys.stdin.read(), fmt=args.input_format, suffix=suffix
            )
        else:
            findings = load_findings_file(args.input, fmt=args.input_format)
    except OSError as exc:
        print(f"error: cannot read findings: {exc}", file=sys.stderr)
        return 2
    except UnicodeDecodeError as exc:
        print(f"error: cannot decode findings as UTF-8: {exc}", file=sys.stderr)
        return 2
    except LoadError as exc:
        print(f"error: cannot parse findings: {exc}", file=sys.stderr)
        return 2

    results = [
        score_finding(finding, pack, min_score=args.min_score, cve_map=cve_map)
        for finding in findings
    ]
    report = build_report(
        results,
        pack,
        sigma_files_by_technique=sigma_scan.files_by_technique if sigma_scan else None,
        sigma_files_scanned=sigma_scan.files_scanned if sigma_scan else 0,
        sigma_unreadable_files=sigma_scan.unreadable_files if sigma_scan else 0,
    )

    try:
        if args.markdown_out:
            _write_text(args.markdown_out, format_markdown(report))
        if args.navigator_out:
            layer = navigator_layer(report, name=args.navigator_name)
            _write_text(args.navigator_out, format_json(layer) + "\n")
    except OSError as exc:
        print(f"error: cannot write output file: {exc}", file=sys.stderr)
        return 2

    if args.json_output:
        _print_json(report)
    else:
        print(format_human(report))

    summary = report["summary"]
    clean = (
        summary["valid"] > 0
        and summary["malformed"] == 0
        and summary["unmapped"] == 0
        and summary["ambiguous"] == 0
        and summary["explicit_unverified"] == 0
        and summary["coverage_gaps"] == 0
    )
    return 0 if clean else 1


def main(argv: Sequence[str] | None = None) -> int:
    # A cp1252 console cannot encode characters in finding titles (snowman,
    # emoji, CJK); without this, printing the report raises
    # UnicodeEncodeError with a traceback instead of finishing the run.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(errors="backslashreplace")
            except (OSError, ValueError):
                pass
    try:
        code = _run(argv)
        sys.stdout.flush()
        return code
    except UnicodeEncodeError:
        print(
            "error: output contains characters that cannot be written to stdout",
            file=sys.stderr,
        )
        return 2
    except BrokenPipeError:
        # Downstream pipe closed (for example `| head`): exit quietly with a
        # usage-style code instead of a traceback at interpreter shutdown.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
