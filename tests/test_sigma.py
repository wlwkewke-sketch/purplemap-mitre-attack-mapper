"""Tests for scanning a local Sigma rules folder."""

import pytest

from purplemap.sigma import scan_sigma_dir


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_scan_counts_each_file_once_per_technique(tmp_path):
    rules = tmp_path / "rules"
    _write(
        rules / "a.yml",
        "title: One\ntags:\n    - attack.t1003.001\n    - attack.t1003.001\n",
    )
    _write(rules / "sub" / "b.yaml", "title: Two\ntags: [attack.t1003]\n")
    _write(rules / "sub" / "c.yml", "title: Three\ntags: [attack.discovery]\n")
    _write(rules / "notes.txt", "attack.t1003.001 in a text file does not count\n")

    scan = scan_sigma_dir(rules)
    assert scan.files_scanned == 3
    assert scan.unreadable_files == 0
    assert scan.files_by_technique["T1003.001"] == ("a.yml",)
    assert scan.files_by_technique["T1003"] == ("sub/b.yaml",)


def test_scan_ignores_malformed_and_out_of_range_tags(tmp_path):
    rules = tmp_path / "rules"
    _write(
        rules / "bad.yml",
        "tags: [attack.t1003.0011, attack.t9999, xattack.t1053.005, attack.t1053.005abc]\n",
    )

    scan = scan_sigma_dir(rules)
    assert scan.files_scanned == 1
    assert scan.files_by_technique == {}


def test_scan_missing_or_file_path_is_an_error(tmp_path):
    with pytest.raises(ValueError, match="not found"):
        scan_sigma_dir(tmp_path / "missing")
    a_file = tmp_path / "rules.yml"
    a_file.write_text("title: One\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not a directory"):
        scan_sigma_dir(a_file)
