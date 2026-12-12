"""Tests for explicit-ID handling and keyword scoring."""

import pytest

from purplemap.loader import Finding
from purplemap.matcher import (
    explicit_technique_ids,
    extract_cves,
    load_bundled_pack,
    load_cve_map,
    normalize_tokens,
    score_finding,
)

PACK = load_bundled_pack()


def _finding(title, **kwargs):
    kwargs.setdefault("id", "T-1")
    return Finding(title=title, **kwargs)


def test_keyword_mapping_for_known_story():
    result = score_finding(
        _finding("LSASS credential dumping with Mimikatz"), PACK
    )
    assert result.status == "mapped"
    assert result.mappings[0].technique_id == "T1003.001"
    assert result.mappings[0].method == "keyword"
    assert "lsass" in result.mappings[0].matched_keywords


def test_specific_phrases_map_to_expected_techniques():
    cases = [
        ("DCSync from a workstation account", "T1003.006"),
        ("Kerberoasting against service accounts", "T1558.003"),
        ("Password spraying against the VPN", "T1110.003"),
        ("LLMNR poisoning on the VLAN", "T1557.001"),
        ("Scheduled task persistence", "T1053.005"),
        ("Golden ticket presented to a server", "T1558.001"),
        ("Credential stuffing at the login portal", "T1110.004"),
        ("Ransomware encrypted user files", "T1486"),
    ]
    for title, expected in cases:
        result = score_finding(_finding(title), PACK)
        assert result.mappings, title
        assert result.mappings[0].technique_id == expected, title


def test_explicit_id_wins_over_keywords():
    result = score_finding(
        _finding(
            "LSASS dumping observed",
            technique_raw="T1021.002 SMB/Windows Admin Shares",
        ),
        PACK,
    )
    assert result.status == "mapped"
    assert [mapping.technique_id for mapping in result.mappings] == ["T1021.002"]
    assert result.mappings[0].method == "explicit"


def test_explicit_id_in_description_is_found():
    result = score_finding(
        _finding("Logon script pushed by policy", description="Mapped to T1053.005 by the tester"),
        PACK,
    )
    assert [mapping.technique_id for mapping in result.mappings] == ["T1053.005"]


def test_explicit_id_outside_pack_is_unverified_not_dropped():
    result = score_finding(
        _finding("DLL injection into a browser", technique_raw="T1055.001"), PACK
    )
    assert result.status == "explicit_unverified"
    assert result.mappings[0].technique_id == "T1055.001"
    assert result.mappings[0].verified is False
    assert result.needs_review


def test_invalid_explicit_id_warns_and_falls_back_to_keywords():
    finding = _finding("LSASS dumping with Mimikatz", technique_raw="T9999")
    result = score_finding(finding, PACK)
    assert result.status == "mapped"
    assert result.mappings[0].technique_id == "T1003.001"
    assert any("T9999" in warning for warning in finding.warnings)


def test_explicit_id_parser_dedupes_and_keeps_order():
    valid, invalid = explicit_technique_ids("t1003.006 and T1003.006 again, plus T9999 and T42")
    assert valid == ["T1003.006"]
    assert invalid == ["T9999"]


def test_weak_single_context_word_stays_unmapped():
    result = score_finding(_finding("Admin ran a PowerShell script under change control"), PACK)
    assert result.status == "unmapped"
    assert result.best_candidate == ("T1059.001", 1)


def test_token_boundaries_avoid_substring_traps():
    result = score_finding(_finding("Notes about xlsass and password policy review"), PACK)
    assert result.status == "unmapped"
    names = [mapping.technique_id for mapping in result.mappings]
    assert "T1003.001" not in names
    assert "T1110.003" not in names


def test_hyphen_and_underscore_variants_match_same_phrase():
    for title in ("Pass-the-hash used on the file server", "pass_the_hash activity seen"):
        result = score_finding(_finding(title), PACK)
        assert result.mappings[0].technique_id == "T1550.002", title


def test_malformed_finding_is_not_mapped():
    finding = Finding(id="BAD-1", error="missing title")
    result = score_finding(finding, PACK)
    assert result.status == "malformed"
    assert result.mappings == []


def test_tied_top_scores_are_ambiguous():
    pack = [
        {
            "id": "T1001",
            "name": "Lab Technique One",
            "tactic": "Discovery",
            "keywords": [{"phrase": "shared phrase", "weight": 3}],
            "data_sources": ["Sysmon 1"],
            "sigma_categories": ["process_creation"],
            "detection": "",
            "validate": "",
        },
        {
            "id": "T1002",
            "name": "Lab Technique Two",
            "tactic": "Discovery",
            "keywords": [{"phrase": "shared phrase", "weight": 3}],
            "data_sources": ["Sysmon 1"],
            "sigma_categories": ["process_creation"],
            "detection": "",
            "validate": "",
        },
    ]
    result = score_finding(_finding("shared phrase observed here"), pack)
    assert result.status == "ambiguous"
    assert {mapping.technique_id for mapping in result.mappings} == {"T1001", "T1002"}


def test_min_score_threshold_is_applied():
    finding = _finding("Scheduled task found on a server")
    assert score_finding(finding, PACK, min_score=2).status == "mapped"
    high = score_finding(finding, PACK, min_score=9)
    assert high.status == "unmapped"
    assert high.best_candidate == ("T1053.005", 3)


def test_malformed_subtechnique_is_invalid_not_parent():
    for bad in ("T1003.0011", "T1003.01", "T1003.9999", "T1003.001abc"):
        valid, invalid = explicit_technique_ids(bad)
        assert valid == [], bad
        assert invalid == [bad], bad
    finding = _finding("LSASS dumping with Mimikatz", technique_raw="T1003.0011")
    result = score_finding(finding, PACK)
    assert result.mappings[0].technique_id == "T1003.001"
    assert result.mappings[0].method == "keyword"
    assert any("T1003.0011" in warning for warning in finding.warnings)


def test_generic_single_phrases_stay_unmapped():
    titles = [
        "Remote Desktop is enabled on the server",
        "User is a member of Domain Admins",
        "Weak Group Policy password settings",
        "Windows service account has excessive privileges",
        "Remote code execution in an internal admin tool",
        "NTDS database backup job failed",
        "whoami output was captured during testing",
        "A compromised account was reported by the helpdesk",
        "Employee clicked a link in an email",
    ]
    for title in titles:
        result = score_finding(_finding(title), PACK)
        assert result.status == "unmapped", title


def test_wevtutil_cl_maps_only_to_clearing_event_logs():
    result = score_finding(_finding("wevtutil cl was run by an admin"), PACK)
    assert result.status == "mapped"
    assert [mapping.technique_id for mapping in result.mappings] == ["T1070.001"]


def test_duplicate_keyword_spellings_count_once():
    result = score_finding(_finding("pass the hash attack"), PACK)
    assert result.mappings[0].technique_id == "T1550.002"
    assert result.mappings[0].score == 3
    assert result.mappings[0].matched_keywords == ["pass the hash"]


def test_technique_name_in_technique_column_maps():
    result = score_finding(
        _finding("Suspicious activity on the VPN", technique_raw="Password Spraying"), PACK
    )
    assert result.status == "mapped"
    assert result.mappings[0].technique_id == "T1110.003"
    assert result.mappings[0].method == "keyword"


def test_every_pack_name_in_technique_column_maps_to_its_own_id():
    for entry in PACK:
        result = score_finding(
            _finding("Suspicious activity", technique_raw=entry["name"]), PACK
        )
        assert result.status == "mapped", entry["name"]
        assert [mapping.technique_id for mapping in result.mappings] == [entry["id"]], (
            entry["name"]
        )


def test_exact_pack_name_match_ignores_case_and_surrounding_space():
    cases = [
        ("  os credential dumping: ntds  ", "T1003.003"),
        ("VALID ACCOUNTS: DOMAIN ACCOUNTS", "T1078.002"),
        ("command and scripting interpreter: powershell", "T1059.001"),
    ]
    for technique_raw, expected in cases:
        result = score_finding(
            _finding("Suspicious activity", technique_raw=technique_raw), PACK
        )
        assert result.status == "mapped", technique_raw
        assert [mapping.technique_id for mapping in result.mappings] == [expected], (
            technique_raw
        )


def test_tie_excludes_lower_scoring_third_hit():
    base = {
        "name": "Lab Technique",
        "tactic": "Discovery",
        "data_sources": ["Sysmon 1"],
        "sigma_categories": ["process_creation"],
        "detection": "",
        "validate": "",
    }
    pack = [
        dict(base, id="T1001", keywords=[{"phrase": "shared phrase", "weight": 3}]),
        dict(base, id="T1002", keywords=[{"phrase": "shared phrase", "weight": 3}]),
        dict(base, id="T1003", keywords=[{"phrase": "shared", "weight": 2}]),
    ]
    result = score_finding(_finding("shared phrase observed here"), pack)
    assert result.status == "ambiguous"
    assert {mapping.technique_id for mapping in result.mappings} == {"T1001", "T1002"}


def test_tokenizer_keeps_unicode_letters_and_splits_underscores():
    assert normalize_tokens("Pass_the_Hash café") == ["pass", "the", "hash", "café"]


def test_plural_forms_match_singular_phrases():
    cases = [
        ("Scheduled tasks were created to run the payload at logon", "T1053.005"),
        ("Golden tickets were forged for domain admins", "T1558.001"),
        ("Private keys were exposed in the repository", "T1552.004"),
        ("Multiple local accounts created by the attacker", "T1136.001"),
        ("Domain accounts created for persistence", "T1136.002"),
        ("Event logs were cleared after the intrusion", "T1070.001"),
        ("New Windows services created from Temp binaries", "T1543.003"),
        ("Run keys were modified in the registry", "T1547.001"),
        ("Phishing emails with malicious attachments delivered payloads", "T1566.001"),
        ("Password sprays against the mail server", "T1110.003"),
    ]
    for title, expected in cases:
        result = score_finding(_finding(title), PACK)
        assert result.status == "mapped", title
        assert result.mappings[0].technique_id == expected, title


def test_natural_wording_variants_map():
    cases = [
        ("Windows Defender disabled by attacker", "T1562.001"),
        ("Antivirus was disabled before payload execution", "T1562.001"),
        ("Event logging was disabled on the server", "T1562.002"),
        ("Audit policy was changed to stop logging", "T1562.002"),
        ("Data was exfiltrated with rclone to an external bucket", "T1537"),
        ("rclone exfiltration to external cloud storage account", "T1537"),
        ("Service accounts were kerberoasted for RC4 tickets", "T1558.003"),
        ("Attacker used stolen credentials to log on", "T1078"),
        ("quser enumeration of logged-on users before lateral movement", "T1033"),
        ("SAM and SYSTEM hives were saved for cracking", "T1003.002"),
    ]
    for title, expected in cases:
        result = score_finding(_finding(title), PACK)
        assert result.status == "mapped", title
        assert result.mappings[0].technique_id == expected, title


def test_rescoring_does_not_duplicate_invalid_id_warnings():
    finding = _finding("LSASS dumping with Mimikatz", technique_raw="T9999")
    score_finding(finding, PACK)
    score_finding(finding, PACK)
    warnings = [w for w in finding.warnings if "T9999" in w]
    assert warnings == ["invalid technique id T9999 ignored"]


def test_cve_map_maps_finding_keywords_would_leave_unmapped():
    finding = _finding("Missing update CVE-2099-0001 on a server", severity="high")
    result = score_finding(
        finding, PACK, cve_map={"CVE-2099-0001": ["T1053.005"]}
    )
    assert result.status == "mapped"
    assert result.mappings[0].technique_id == "T1053.005"
    assert result.mappings[0].method == "cve_map"
    assert result.mappings[0].cve_ids == ["CVE-2099-0001"]


def test_cve_map_wins_over_keyword_tie():
    base = {
        "name": "Lab Technique",
        "tactic": "Discovery",
        "keywords": [{"phrase": "shared phrase", "weight": 3}],
        "data_sources": ["Sysmon 1"],
        "sigma_categories": ["process_creation"],
        "detection": "",
        "validate": "",
    }
    pack = [dict(base, id="T1001"), dict(base, id="T1002")]
    finding = _finding("shared phrase and CVE-2099-0001 observed")
    tied = score_finding(finding, pack)
    assert tied.status == "ambiguous"
    result = score_finding(finding, pack, cve_map={"CVE-2099-0001": ["T1002"]})
    assert result.status == "mapped"
    assert [mapping.technique_id for mapping in result.mappings] == ["T1002"]


def test_cve_map_outside_pack_is_unverified_not_dropped():
    finding = _finding("Issue CVE-2099-0001 on a server")
    result = score_finding(
        finding, PACK, cve_map={"CVE-2099-0001": ["T1055.001"]}
    )
    assert result.status == "explicit_unverified"
    assert result.mappings[0].technique_id == "T1055.001"
    assert result.mappings[0].verified is False
    assert result.mappings[0].method == "cve_map"


def test_explicit_id_still_wins_over_cve_map():
    finding = _finding(
        "Issue CVE-2099-0001 on a server", technique_raw="T1003.001"
    )
    result = score_finding(
        finding, PACK, cve_map={"CVE-2099-0001": ["T1053.005"]}
    )
    assert result.status == "mapped"
    assert [mapping.technique_id for mapping in result.mappings] == ["T1003.001"]
    assert result.mappings[0].method == "explicit"


def test_cve_extraction_anchors_tokens_and_ignores_case():
    text = "cve-2099-0001, CVE-2099-0001X, XCVE-2099-0002, CVE-2099-0001 again"
    assert extract_cves(text) == ["CVE-2099-0001"]


def test_load_cve_map_csv_and_json_shapes(tmp_path):
    csv_path = tmp_path / "cves.csv"
    csv_path.write_text(
        "CVE ID,Technique ID\n"
        "CVE-2099-0001,T1053.005\n"
        "CVE-2099-0001,T1053.005\n"
        "cve-2099-0002,T1003.001\n",
        encoding="utf-8",
    )
    assert load_cve_map(csv_path) == {
        "CVE-2099-0001": ["T1053.005"],
        "CVE-2099-0002": ["T1003.001"],
    }

    keyed = tmp_path / "keyed.json"
    keyed.write_text(
        '{"cve-2099-0003": ["T1003.001", "T1053.005"]}', encoding="utf-8"
    )
    assert load_cve_map(keyed) == {"CVE-2099-0003": ["T1003.001", "T1053.005"]}

    entries = tmp_path / "entries.json"
    entries.write_text(
        '[{"cve_id": "CVE-2099-0004", "technique_id": "T1110.003"}]',
        encoding="utf-8",
    )
    assert load_cve_map(entries) == {"CVE-2099-0004": ["T1110.003"]}


def test_load_cve_map_rejects_bad_files(tmp_path):
    missing_column = tmp_path / "missing.csv"
    missing_column.write_text("CVE ID,Name\nCVE-2099-0001,Thing\n", encoding="utf-8")
    with pytest.raises(ValueError, match="technique column"):
        load_cve_map(missing_column)

    bad_technique = tmp_path / "bad.csv"
    bad_technique.write_text("cve,technique\nCVE-2099-0001,T9999\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid technique id"):
        load_cve_map(bad_technique)

    empty = tmp_path / "empty.json"
    empty.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="no CVE to technique pairs"):
        load_cve_map(empty)
