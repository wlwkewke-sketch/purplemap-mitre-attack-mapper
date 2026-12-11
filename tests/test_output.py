"""Tests for the table/JSON rendering helpers."""

import json

from purplemap.output import format_json, format_table


def test_table_aligns_columns():
    text = format_table(
        ["ID", "TECHNIQUE", "TITLE"],
        [["F-01", "T1003.001", "LSASS dumping"], ["F-02", "T1053.005", "Scheduled task"]],
    )
    lines = text.splitlines()
    assert lines[0].startswith("ID")
    assert set(lines[1]) <= {"-", " "}
    assert lines[2].index("T1003.001") == lines[3].index("T1053.005")
    assert "LSASS dumping" in lines[2] and "Scheduled task" in lines[3]


def test_table_with_no_rows_still_renders_header():
    text = format_table(["ID", "TECHNIQUE"], [])
    assert text.splitlines()[0] == "ID  TECHNIQUE"


def test_table_tolerates_ragged_rows():
    short = format_table(["A", "B", "C"], [["x"]])
    assert short.splitlines()[2].strip() == "x"
    long = format_table(["A"], [["x", "extra"]])
    assert "extra" in long.splitlines()[2]


def test_table_flattens_newlines_in_cells():
    text = format_table(["ID", "TITLE"], [["F-01", "line one\nline two"]])
    assert len(text.splitlines()) == 3
    assert "line one line two" in text


def test_json_round_trip():
    payload = {"tool": "purplemap", "findings": [{"id": "F-01", "technique": "T1003.001"}]}
    assert json.loads(format_json(payload)) == payload
