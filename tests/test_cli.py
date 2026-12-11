"""Tests for the CLI: formats, exit codes, and file outputs."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from purplemap import __version__
from purplemap.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_help_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in (
        "--stdin",
        "--format",
        "--min-score",
        "--pack",
        "--export-pack",
        "--list-techniques",
        "--markdown-out",
        "--navigator-out",
        "--cve-map",
        "--sigma-dir",
        "--json",
        "--version",
    ):
        assert flag in out


def test_example_fixture_exits_one_for_unmapped_finding(capsys):
    code = main([str(FIXTURES / "example.csv")])
    captured = capsys.readouterr()
    assert code == 1
    assert "T1003.001" in captured.out
    assert "Sysmon 10" in captured.out
    assert "F-04" in captured.out
    # Offline file analyzer: no authorized-use banner on stderr.
    assert "Authorized use only" not in captured.err


def test_json_output_is_parseable_and_stdout_stays_clean(capsys):
    code = main(["--json", str(FIXTURES / "example.csv")])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["tool"] == "purplemap"
    assert payload["version"] == __version__
    assert payload["summary"]["valid"] == 4
    assert payload["summary"]["unmapped"] == 1
    assert "Authorized use only" not in captured.err
    assert "Authorized use only" not in captured.out


def test_all_mapped_input_exits_zero(tmp_path, capsys):
    clean = tmp_path / "clean.csv"
    clean.write_text(
        "id,title,severity\n"
        "C-1,LSASS dumping observed,critical\n"
        "C-2,Scheduled task persistence,high\n",
        encoding="utf-8",
    )
    code = main([str(clean)])
    assert code == 0
    assert "MAPPED" in capsys.readouterr().out


def test_malformed_row_exits_one_and_is_reported(capsys):
    code = main(["--json", str(FIXTURES / "findings.csv")])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["summary"]["malformed"] == 1
    assert payload["malformed"][0]["id"] == "F-11"
    malformed = next(f for f in payload["findings"] if f["id"] == "F-11")
    assert malformed["status"] == "malformed"
    assert malformed["mappings"] == []


def test_missing_input_is_usage_error(capsys):
    assert main([]) == 2
    assert "FINDINGS" in capsys.readouterr().err


def test_missing_file_is_usage_error(capsys):
    assert main([str(FIXTURES / "does-not-exist.csv")]) == 2
    assert "cannot read findings" in capsys.readouterr().err


def test_unparseable_input_is_usage_error(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main([str(bad)]) == 2
    assert "cannot parse findings" in capsys.readouterr().err


def test_stdin_input(capsys, monkeypatch):
    import io

    stdin_text = "id,title,severity\nS-1,Kerberoasting seen,high\n"
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin_text))
    code = main(["--stdin", "--format", "csv"])
    captured = capsys.readouterr()
    assert code == 0
    assert "T1558.003" in captured.out


def test_stdin_and_file_together_is_usage_error(tmp_path, capsys):
    path = tmp_path / "x.csv"
    path.write_text("id,title\nX-1,LSASS dumping\n", encoding="utf-8")
    assert main(["--stdin", str(path)]) == 2
    assert "not both" in capsys.readouterr().err


def test_list_techniques_text_and_json(capsys):
    assert main(["--list-techniques"]) == 0
    out = capsys.readouterr().out
    assert "T1003.006" in out
    assert "DCSync" in out
    assert main(["--list-techniques", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    ids = [entry["id"] for entry in payload["techniques"]]
    assert "T1558.003" in ids
    assert len(ids) >= 40


def test_list_techniques_with_input_is_usage_error(capsys):
    assert main(["--list-techniques", str(FIXTURES / "example.csv")]) == 2
    assert "--list-techniques" in capsys.readouterr().err


def test_export_pack_round_trips_into_custom_pack(tmp_path, capsys):
    exported = tmp_path / "pack.json"
    assert main(["--export-pack", str(exported)]) == 0
    payload = json.loads(exported.read_text(encoding="utf-8"))
    assert len(payload["techniques"]) >= 40
    code = main(["--json", "--pack", str(exported), str(FIXTURES / "example.csv")])
    assert code == 1
    assert json.loads(capsys.readouterr().out)["summary"]["valid"] == 4


def test_custom_pack_verifies_previously_unverified_technique(tmp_path, capsys):
    code = main(
        ["--json", "--pack", str(FIXTURES / "custom_pack.json"), str(FIXTURES / "findings.json")]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 1  # J-03 is still unmapped
    finding = next(f for f in payload["findings"] if f["id"] == "J-02")
    assert finding["status"] == "mapped"
    assert finding["mappings"][0]["verified"] is True


def test_bad_pack_file_is_usage_error(tmp_path, capsys):
    bad = tmp_path / "badpack.json"
    bad.write_text('{"techniques": [{"id": "nope"}]}', encoding="utf-8")
    assert main(["--pack", str(bad), str(FIXTURES / "example.csv")]) == 2
    assert "cannot load pack" in capsys.readouterr().err


def test_markdown_and_navigator_outputs_are_written(tmp_path, capsys):
    md_out = tmp_path / "backlog.md"
    nav_out = tmp_path / "layer.json"
    code = main(
        [
            "--markdown-out",
            str(md_out),
            "--navigator-out",
            str(nav_out),
            "--navigator-name",
            "Lab layer",
            str(FIXTURES / "example.csv"),
        ]
    )
    assert code == 1
    capsys.readouterr()
    markdown = md_out.read_text(encoding="utf-8")
    assert "4698" in markdown
    layer = json.loads(nav_out.read_text(encoding="utf-8"))
    assert layer["name"] == "Lab layer"
    assert layer["domain"] == "enterprise-attack"
    assert {entry["techniqueID"] for entry in layer["techniques"]} == {
        "T1003.001",
        "T1053.005",
        "T1110.003",
    }


def test_min_score_validation(capsys):
    assert main(["--min-score", "0", str(FIXTURES / "example.csv")]) == 2
    assert "--min-score" in capsys.readouterr().err


def test_invalid_utf8_file_is_usage_error(tmp_path, capsys):
    bad = tmp_path / "bad.csv"
    bad.write_bytes(b"id,title\nA,\xff\xfe\n")
    assert main([str(bad)]) == 2
    assert "cannot parse findings" in capsys.readouterr().err


def test_broken_pipe_returns_code_instead_of_raising(monkeypatch):
    def boom(*args, **kwargs):
        raise BrokenPipeError

    monkeypatch.setattr("builtins.print", boom)
    assert main([str(FIXTURES / "example.csv")]) == 2


def test_deep_json_input_is_usage_error(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    assert main([str(bad)]) == 2
    assert "cannot parse findings" in capsys.readouterr().err


def test_markdown_input_end_to_end(capsys):
    code = main(["--json", str(FIXTURES / "findings.md")])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["summary"]["valid"] == 4
    assert payload["summary"]["mapped"] == 4


def test_deep_pack_json_is_usage_error_not_traceback(tmp_path, capsys):
    bad = tmp_path / "deeppack.json"
    bad.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    assert main(["--pack", str(bad), str(FIXTURES / "example.csv")]) == 2
    assert "cannot load pack" in capsys.readouterr().err


def test_cve_map_option_maps_finding_and_exits_zero(tmp_path, capsys):
    findings = tmp_path / "findings.csv"
    findings.write_text(
        "id,title,severity\nM-1,Missing update CVE-2099-0001 on a server,high\n",
        encoding="utf-8",
    )
    cve_map = tmp_path / "cves.csv"
    cve_map.write_text("cve,technique\nCVE-2099-0001,T1053.005\n", encoding="utf-8")
    code = main(["--json", "--cve-map", str(cve_map), str(findings)])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    mapping = payload["findings"][0]["mappings"][0]
    assert mapping["technique_id"] == "T1053.005"
    assert mapping["method"] == "cve_map"
    assert mapping["cve_ids"] == ["CVE-2099-0001"]


def test_bad_cve_map_is_usage_error_without_traceback(tmp_path, capsys):
    cve_map = tmp_path / "cves.csv"
    cve_map.write_text("cve,name\nCVE-2099-0001,Thing\n", encoding="utf-8")
    code = main(["--cve-map", str(cve_map), str(FIXTURES / "example.csv")])
    captured = capsys.readouterr()
    assert code == 2
    assert "cannot load CVE map" in captured.err
    assert "Traceback" not in captured.err


def test_sigma_dir_annotates_json_and_human_output(tmp_path, capsys):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "lsass.yml").write_text(
        "title: LSASS access\ntags:\n    - attack.t1003.001\n", encoding="utf-8"
    )
    code = main(["--json", "--sigma-dir", str(rules), str(FIXTURES / "example.csv")])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1  # example.csv still has one unmapped finding
    assert payload["summary"]["sigma_files_scanned"] == 1
    lsass = next(i for i in payload["backlog"] if i["technique_id"] == "T1003.001")
    assert lsass["sigma_rules"] == 1
    assert lsass["sigma_examples"] == ["lsass.yml"]
    scheduled = next(i for i in payload["backlog"] if i["technique_id"] == "T1053.005")
    assert scheduled["sigma_rules"] == 0

    code = main(["--sigma-dir", str(rules), str(FIXTURES / "example.csv")])
    out = capsys.readouterr().out
    assert code == 1
    assert "Sigma folder scanned: 1 rule file(s)" in out
    assert "Sigma rules in scanned folder: 1 (lsass.yml)" in out


def test_missing_sigma_dir_is_usage_error(tmp_path, capsys):
    code = main(["--sigma-dir", str(tmp_path / "missing"), str(FIXTURES / "example.csv")])
    captured = capsys.readouterr()
    assert code == 2
    assert "cannot scan Sigma folder" in captured.err


def test_sigma_dir_with_list_techniques_is_usage_error(tmp_path, capsys):
    assert main(["--list-techniques", "--sigma-dir", str(tmp_path)]) == 2
    assert "--list-techniques" in capsys.readouterr().err


def test_crlf_csv_input_end_to_end(tmp_path, capsys):
    path = tmp_path / "crlf.csv"
    path.write_bytes(b"id,title,severity\r\nC-1,LSASS dumping,high\r\n")
    assert main(["--json", str(path)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"][0]["mappings"][0]["technique_id"] == "T1003.001"


def test_unicode_output_survives_cp1252_stdout(tmp_path):
    path = tmp_path / "unicode.csv"
    path.write_text(
        "id,title,severity\n"
        "U-1,LSASS \u2603 dumping mimikatz \U0001f600,high\n",
        encoding="utf-8",
    )
    env = dict(os.environ, PYTHONIOENCODING="cp1252")
    code = "import sys; from purplemap.cli import main; sys.exit(main(sys.argv[1:]))"
    for extra in ([], ["--json"]):
        proc = subprocess.run(
            [sys.executable, "-c", code, *extra, str(path)],
            cwd=str(tmp_path),
            capture_output=True,
            timeout=30,
            env=env,
        )
        assert proc.returncode == 0, proc.stderr.decode("cp1252", "replace")
        assert b"Traceback" not in proc.stderr
        assert b"Traceback" not in proc.stdout
        if extra:
            payload = json.loads(proc.stdout.decode("cp1252"))
            assert "\u2603" in payload["findings"][0]["title"]
        else:
            assert b"\\u2603" in proc.stdout


def test_many_rows_csv_counts_stay_correct(tmp_path, capsys):
    path = tmp_path / "many.csv"
    rows = ["id,title,severity,evidence"]
    for index in range(2000):
        if index % 2:
            rows.append(f"M-{index},Visitor sign-in sheet missing,low,evidence {index}")
        else:
            rows.append(f"M-{index},LSASS dumping mimikatz,high,evidence {index}")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert main(["--json", str(path)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["valid"] == 2000
    assert payload["summary"]["mapped"] == 1000
    assert payload["summary"]["unmapped"] == 1000
