"""Tests for CSV, JSON, JSONL, and Markdown table finding loaders."""

from pathlib import Path

import pytest

from purplemap.loader import LoadError, load_findings_file, load_findings_text

FIXTURES = Path(__file__).parent / "fixtures"


def fixture(name):
    return FIXTURES / name


def test_csv_fixture_parses_story_and_marks_malformed_row():
    findings = load_findings_file(fixture("findings.csv"))
    by_id = {finding.id: finding for finding in findings}
    assert by_id["F-01"].severity == "critical"
    assert by_id["F-01"].asset == "WS-014"
    assert by_id["F-09"].technique_raw == "T1484.001"
    assert by_id["F-11"].malformed
    assert by_id["F-11"].error == "missing title"
    assert sum(1 for finding in findings if not finding.malformed) == 10


def test_csv_synonym_headers_and_cvss_severity():
    text = (
        "Finding ID,Summary,Risk Score,Host,Details\n"
        "X-1,Kerberoasting exposure,9.8,DC-02,RC4 ticket burst observed\n"
        "X-2,Printer noise report,3.1,OFFICE-1,No impact shown\n"
    )
    findings = load_findings_text(text, fmt="csv")
    assert findings[0].id == "X-1"
    assert findings[0].title == "Kerberoasting exposure"
    assert findings[0].severity == "critical"
    assert findings[0].asset == "DC-02"
    assert findings[1].severity == "low"


def test_json_wrapper_and_list_shapes():
    wrapped = load_findings_file(fixture("findings.json"))
    assert [finding.id for finding in wrapped] == ["J-01", "J-02", "J-03", "J-04"]
    bare = load_findings_text('[{"id": "A", "title": "One"}]', fmt="json")
    assert bare[0].title == "One"
    single = load_findings_text('{"id": "B", "title": "Two"}', fmt="json")
    assert single[0].id == "B"


def test_jsonl_and_non_object_rows():
    text = '{"id": "L-1", "title": "First"}\n"not an object"\n{"id": "L-2", "title": "Second"}\n'
    findings = load_findings_text(text, fmt="json")
    assert findings[0].id == "L-1"
    assert findings[1].malformed
    assert findings[1].error == "finding is not an object"
    assert findings[2].id == "L-2"


def test_markdown_table_fixture():
    findings = load_findings_file(fixture("findings.md"))
    assert [finding.id for finding in findings] == ["M-01", "M-02", "M-03", "M-04"]
    assert findings[0].severity == "high"
    assert "SYSVOL" in findings[0].title


def test_markdown_table_with_prose_and_missing_id_column():
    text = (
        "# Notes\n\nSome intro text with a | pipe in prose is fine.\n\n"
        "| Finding | Severity | Host |\n"
        "| --- | --- | --- |\n"
        "| Password spraying seen | High | VPN-1 |\n"
    )
    findings = load_findings_text(text, fmt="md")
    assert findings[0].id == "F-01"
    assert findings[0].title == "Password spraying seen"
    assert findings[0].severity == "high"
    assert findings[0].asset == "VPN-1"


def test_empty_and_garbage_inputs_raise_load_error():
    with pytest.raises(LoadError):
        load_findings_text("   \n", fmt="csv")
    with pytest.raises(LoadError):
        load_findings_text("{not json", fmt="json")
    with pytest.raises(LoadError):
        load_findings_text("# Heading only\nno table here\n", fmt="md")
    with pytest.raises(LoadError):
        load_findings_text("[]", fmt="json")


def test_overlong_integer_raises_load_error_not_a_crash():
    # json raises a bare ValueError for integers over sys.get_int_max_str_digits().
    text = '[{"id": "A", "title": "One", "n": ' + "1" * 5000 + "}]"
    with pytest.raises(LoadError):
        load_findings_text(text, fmt="json")


def test_blank_csv_rows_are_skipped_not_malformed():
    text = "id,title,severity\nA-1,LSASS dumping,high\n\nA-2,Kerberoasting,high\n"
    findings = load_findings_text(text, fmt="csv")
    assert [finding.id for finding in findings] == ["A-1", "A-2"]
    assert not any(finding.malformed for finding in findings)


def test_structured_title_is_one_malformed_finding():
    dict_title = load_findings_text('[{"id": "A", "title": {"x": "lsass"}}]', fmt="json")
    assert dict_title[0].malformed
    assert dict_title[0].error == "title is not a text value"
    list_title = load_findings_text('[{"id": "A", "title": ["LSASS"]}]', fmt="json")
    assert list_title[0].malformed
    assert list_title[0].error == "title is not a text value"


def test_technique_list_is_joined_but_nested_value_is_malformed():
    text = '[{"id": "A", "title": "Thing", "technique": ["T1003.001", "T1055.001"]}]'
    findings = load_findings_text(text, fmt="json")
    assert findings[0].technique_raw == "T1003.001, T1055.001"
    nested_text = '[{"id": "A", "title": "Thing", "technique": [["T1003.001"]]}]'
    nested = load_findings_text(nested_text, fmt="json")
    assert nested[0].malformed
    assert nested[0].error == "technique is not a text value"


def test_bool_and_unrecognized_severity_become_unknown_with_warning():
    boolean = load_findings_text(
        '[{"id": "A", "title": "LSASS dumping", "severity": true}]', fmt="json"
    )
    assert not boolean[0].malformed
    assert boolean[0].severity == "unknown"
    assert any("severity" in warning for warning in boolean[0].warnings)
    banana = load_findings_text(
        '[{"id": "A", "title": "LSASS dumping", "severity": "banana"}]', fmt="json"
    )
    assert banana[0].severity == "unknown"
    assert any("banana" in warning for warning in banana[0].warnings)


def test_duplicate_finding_ids_warn():
    text = "id,title\nA,LSASS dumping\nA,Mimikatz on the same host\n"
    findings = load_findings_text(text, fmt="csv")
    assert not any(finding.malformed for finding in findings)
    assert findings[0].warnings == []
    assert any("duplicate finding id A" in warning for warning in findings[1].warnings)


def test_huge_csv_field_loads_and_deep_json_is_a_load_error():
    text = "id,title\nA," + "word " * 40000 + "lsass\n"
    findings = load_findings_text(text, fmt="csv")
    assert findings[0].title.endswith("lsass")
    with pytest.raises(LoadError, match="nesting too deep"):
        load_findings_text("[" * 5000 + "]" * 5000, fmt="json")


def test_json_bom_parses_and_invalid_utf8_file_is_load_error(tmp_path):
    findings = load_findings_text('\ufeff{"id": "A", "title": "LSASS dumping"}', fmt="json")
    assert findings[0].title == "LSASS dumping"
    bad = tmp_path / "bad.csv"
    bad.write_bytes(b"id,title\nA,\xff\xfe\n")
    with pytest.raises(LoadError, match="UTF-8"):
        load_findings_file(bad)


def test_markdown_one_dash_separator_and_extra_cells_warn():
    text = "| ID | Title |\n|-|-|\n| A | LSASS dumping | ignored extra |\n"
    findings = load_findings_text(text, fmt="md")
    assert findings[0].title == "LSASS dumping"
    assert any("cell count" in warning for warning in findings[0].warnings)


def test_mitre_header_synonyms():
    by_id = load_findings_text(
        "id,title,MITRE ATT&CK Technique ID\nA,Thing,T1003.001\n", fmt="csv"
    )
    assert by_id[0].technique_raw == "T1003.001"
    name_text = "id,title,Technique Name\nA,Thing,Password Spraying\n"
    by_name = load_findings_text(name_text, fmt="csv")
    assert by_name[0].technique_raw == "Password Spraying"


def test_out_of_range_numeric_severity_is_unknown_with_warning():
    findings = load_findings_text(
        '[{"id": "A", "title": "LSASS dumping", "severity": 99},'
        ' {"id": "B", "title": "LSASS dumping", "severity": -1},'
        ' {"id": "C", "title": "LSASS dumping", "severity": NaN},'
        ' {"id": "D", "title": "LSASS dumping", "severity": "11"}]',
        fmt="json",
    )
    for finding in findings:
        assert finding.severity == "unknown", finding.id
        assert any("outside 0-10" in warning for warning in finding.warnings), finding.id


def test_json_wrapper_single_object_is_one_finding():
    findings = load_findings_text(
        '{"findings": {"id": "W-1", "title": "LSASS dumping"}}', fmt="json"
    )
    assert len(findings) == 1
    assert findings[0].id == "W-1"
    assert not findings[0].malformed


def test_duplicate_csv_header_warns():
    findings = load_findings_text(
        "id,title,title\nA,First scheduled task,Second LSASS dumping\n", fmt="csv"
    )
    assert any(
        "duplicate column header 'title'" in warning for warning in findings[0].warnings
    )


def test_duplicate_csv_header_warning_does_not_claim_later_column_wins():
    findings = load_findings_text(
        "ID,Title,title,Severity\nF1,First title here,LSASS dumping,high\n", fmt="csv"
    )
    warnings = findings[0].warnings
    assert any(
        "duplicate column header 'title': only one of the columns is used" in warning
        for warning in warnings
    )
    assert not any("overwrites the earlier" in warning for warning in warnings)


def test_compound_severity_word_and_score_forms():
    text = (
        "id,title,severity\n"
        'F-1,LSASS credential dumping with Mimikatz,"Critical (9.8)"\n'
        'F-2,LSASS credential dumping with Mimikatz,"High - CVSS 8.1"\n'
        "F-3,LSASS credential dumping with Mimikatz,9.8/10\n"
        "F-4,LSASS credential dumping with Mimikatz,Criticality\n"
    )
    findings = load_findings_text(text, fmt="csv")
    by_id = {finding.id: finding for finding in findings}
    assert by_id["F-1"].severity == "critical"
    assert by_id["F-2"].severity == "high"
    assert by_id["F-3"].severity == "critical"
    assert by_id["F-4"].severity == "unknown"
