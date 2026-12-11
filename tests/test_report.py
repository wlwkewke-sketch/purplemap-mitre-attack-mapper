"""Tests for report payloads, Markdown text, and Navigator layer output."""

from pathlib import Path

from purplemap.loader import Finding, load_findings_file
from purplemap.matcher import load_bundled_pack, merge_pack, score_finding, validate_pack
from purplemap.report import build_report, format_human, format_markdown, navigator_layer

FIXTURES = Path(__file__).parent / "fixtures"
PACK = load_bundled_pack()


def _report(findings, pack=None):
    active = pack if pack is not None else PACK
    results = [score_finding(finding, active) for finding in findings]
    return build_report(results, active)


def test_backlog_groups_findings_by_technique_once():
    findings = load_findings_file(FIXTURES / "example.csv")
    report = _report(findings)
    lsass = next(item for item in report["backlog"] if item["technique_id"] == "T1003.001")
    assert lsass["finding_ids"] == ["F-01"]
    assert any("Sysmon 10" in source for source in lsass["data_sources"])
    assert "process_access" in lsass["sigma_categories"]
    assert lsass["gap"] is False
    assert "Sigma category hints" in format_human(report)


def test_two_findings_one_technique_stay_one_backlog_item():
    findings = [
        Finding(id="A-1", title="LSASS dumping seen", severity="high"),
        Finding(id="A-2", title="Mimikatz touched lsass again", severity="critical"),
    ]
    report = _report(findings)
    assert len(report["backlog"]) == 1
    item = report["backlog"][0]
    assert item["finding_ids"] == ["A-1", "A-2"]
    assert item["max_severity"] == "critical"


def test_gap_when_pack_entry_has_no_data_sources():
    custom = validate_pack(
        [
            {
                "id": "T1003.001",
                "name": "OS Credential Dumping: LSASS Memory",
                "tactic": "Credential Access",
                "keywords": [{"phrase": "lsass", "weight": 3}],
                "data_sources": [],
                "sigma_categories": [],
                "detection": "Lab detection.",
                "validate": "Lab check.",
            }
        ]
    )
    pack = merge_pack(PACK, custom)
    report = _report([Finding(id="G-1", title="LSASS access seen", severity="high")], pack)
    assert report["summary"]["coverage_gaps"] == 1
    assert report["backlog"][0]["gap"] is True
    assert "no data sources" in report["backlog"][0]["gap_reasons"][0]
    assert "GAP" in format_human(report)


def test_unverified_explicit_id_lands_in_review_and_gaps():
    findings = load_findings_file(FIXTURES / "findings.json")
    report = _report(findings)
    by_id = {finding["id"]: finding for finding in report["findings"]}
    assert by_id["J-02"]["status"] == "explicit_unverified"
    assert report["summary"]["malformed"] == 0
    gap_ids = [item["technique_id"] for item in report["backlog"] if item["gap"]]
    assert "T1055.001" in gap_ids
    review_ids = [entry["id"] for entry in report["unmapped"]]
    assert "J-02" in review_ids
    assert "J-03" in review_ids


def test_markdown_report_names_event_ids_and_gap_bucket():
    findings = load_findings_file(FIXTURES / "findings.csv")
    text = format_markdown(_report(findings))
    assert "# Purple-team detection backlog" in text
    assert "4662" in text  # DCSync directory replication event
    assert "4698" in text  # scheduled task creation
    assert "Sysmon 10" in text
    assert "F-10" in text  # unmapped physical finding stays visible for review
    assert "F-11" in text  # malformed row is listed, not merged into valid counts


def test_human_report_summary_counts():
    findings = load_findings_file(FIXTURES / "findings.csv")
    report = _report(findings)
    summary = report["summary"]
    assert summary["total"] == 11
    assert summary["valid"] == 10
    assert summary["malformed"] == 1
    assert summary["unmapped"] == 1
    text = format_human(report)
    assert "10 valid, 1 malformed" in text or "Findings: 10 valid, 1 malformed" in text
    assert "UNMAPPED" in text
    assert "MALFORMED" in text


def test_ambiguous_finding_stays_out_of_backlog():
    base = {
        "name": "Lab Technique",
        "tactic": "Discovery",
        "keywords": [{"phrase": "shared phrase", "weight": 3}],
        "data_sources": ["Sysmon 1"],
        "sigma_categories": ["process_creation"],
        "detection": "",
        "validate": "",
    }
    pack = merge_pack(
        PACK,
        validate_pack([dict(base, id="T1001"), dict(base, id="T1002")]),
    )
    report = _report([Finding(id="AMB-1", title="shared phrase seen", severity="high")], pack)
    assert report["summary"]["ambiguous"] == 1
    assert report["backlog"] == []
    assert report["summary"]["techniques_covered"] == 0
    assert [entry["id"] for entry in report["unmapped"]] == ["AMB-1"]


def test_ambiguous_review_text_names_tied_techniques_not_below_threshold():
    base = {
        "name": "Lab Technique",
        "tactic": "Discovery",
        "keywords": [{"phrase": "shared phrase", "weight": 3}],
        "data_sources": ["Sysmon 1"],
        "sigma_categories": ["process_creation"],
        "detection": "",
        "validate": "",
    }
    pack = merge_pack(
        PACK,
        validate_pack([dict(base, id="T1001"), dict(base, id="T1002")]),
    )
    report = _report([Finding(id="AMB-1", title="shared phrase seen", severity="high")], pack)
    entry = report["unmapped"][0]
    assert entry["status"] == "ambiguous"
    assert entry["technique_ids"] == ["T1001", "T1002"]
    for text in (format_human(report), format_markdown(report)):
        assert "below threshold" not in text
        assert "AMB-1" in text
        assert "T1001" in text
        assert "T1002" in text


def test_duplicate_id_findings_both_appear_in_backlog():
    findings = [
        Finding(id="DUP-1", title="LSASS dumping seen", severity="high"),
        Finding(id="DUP-1", title="Mimikatz touched lsass again", severity="critical"),
    ]
    report = _report(findings)
    assert len(report["backlog"]) == 1
    item = report["backlog"][0]
    assert item["finding_ids"] == ["DUP-1", "DUP-1"]
    assert len(item["findings"]) == 2


def test_navigator_layer_shape_and_scoring():
    findings = load_findings_file(FIXTURES / "example.csv")
    report = _report(findings)
    layer = navigator_layer(report, name="Lab coverage")
    assert layer["name"] == "Lab coverage"
    assert layer["domain"] == "enterprise-attack"
    assert set(layer["versions"]) == {"attack", "navigator", "layer"}
    by_id = {entry["techniqueID"]: entry for entry in layer["techniques"]}
    assert set(by_id) == {"T1003.001", "T1053.005", "T1110.003"}
    assert by_id["T1003.001"]["score"] == 1
    assert by_id["T1003.001"]["color"].startswith("#")
    assert "F-01" in by_id["T1003.001"]["comment"]
    assert "LSASS" in by_id["T1003.001"]["comment"]
    assert all(entry["enabled"] for entry in layer["techniques"])


def test_markdown_backlog_escapes_newlines_in_titles():
    findings = [Finding(id="N-1", title="LSASS dumping\n# Injected heading", severity="high")]
    text = format_markdown(_report(findings))
    assert "\n# Injected" not in text
    assert "LSASS dumping # Injected heading" in text


def test_verdict_line_reports_review_counts():
    findings = load_findings_file(FIXTURES / "example.csv")
    text = format_human(_report(findings))
    assert "Verdict: 1 finding(s) need manual review" in text


def test_verdict_line_when_everything_mapped():
    findings = [Finding(id="V-1", title="LSASS dumping seen", severity="high")]
    text = format_human(_report(findings))
    assert "Verdict: every valid finding mapped to a pack technique." in text


def test_sigma_coverage_annotates_backlog_including_parent_tags():
    findings = load_findings_file(FIXTURES / "example.csv")
    results = [score_finding(finding, PACK) for finding in findings]
    report = build_report(
        results,
        PACK,
        sigma_files_by_technique={
            "T1003.001": ("a.yml", "b.yml"),
            "T1003": ("parent.yml",),
        },
        sigma_files_scanned=9,
    )
    lsass = next(item for item in report["backlog"] if item["technique_id"] == "T1003.001")
    assert lsass["sigma_rules"] == 3
    assert lsass["sigma_examples"] == ["a.yml", "b.yml", "parent.yml"]
    scheduled = next(
        item for item in report["backlog"] if item["technique_id"] == "T1053.005"
    )
    assert scheduled["sigma_rules"] == 0
    assert report["summary"]["sigma_files_scanned"] == 9
    assert report["summary"]["backlog_without_sigma_rules"] == 2

    human = format_human(report)
    assert "Sigma folder scanned: 9 rule file(s)" in human
    assert "Sigma rules in scanned folder: 3 (a.yml, b.yml, parent.yml)" in human
    assert "none tagged for this technique" in human
    assert "Sigma rules in scanned folder: 3" in format_markdown(report)
    layer = navigator_layer(report)
    lsass_entry = next(e for e in layer["techniques"] if e["techniqueID"] == "T1003.001")
    assert "sigma rules: 3" in lsass_entry["comment"]


def test_no_sigma_scan_leaves_sigma_fields_empty():
    findings = [Finding(id="V-1", title="LSASS dumping seen", severity="high")]
    report = _report(findings)
    assert report["backlog"][0]["sigma_rules"] is None
    assert report["summary"]["sigma_files_scanned"] is None
    assert "Sigma folder scanned" not in format_human(report)


def test_navigator_gradient_max_tracks_largest_score():
    findings = [
        Finding(id=f"S-{index}", title="LSASS dumping seen", severity="high")
        for index in range(6)
    ]
    layer = navigator_layer(_report(findings))
    assert layer["techniques"][0]["score"] == 6
    assert layer["gradient"]["maxValue"] == 6
