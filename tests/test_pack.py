"""Tests for the bundled mapping pack and custom pack handling."""

import json
from pathlib import Path

import pytest

from purplemap.matcher import (
    explicit_technique_ids,
    load_bundled_pack,
    load_pack_file,
    merge_pack,
    validate_pack,
)

EXPECTED_IDS = {
    "T1003.001",
    "T1003.002",
    "T1003.003",
    "T1003.006",
    "T1021.001",
    "T1021.002",
    "T1021.006",
    "T1033",
    "T1046",
    "T1053.005",
    "T1059.001",
    "T1059.003",
    "T1068",
    "T1070.001",
    "T1078",
    "T1078.002",
    "T1078.003",
    "T1078.004",
    "T1098",
    "T1105",
    "T1110.001",
    "T1110.003",
    "T1110.004",
    "T1136.001",
    "T1136.002",
    "T1190",
    "T1204.002",
    "T1484.001",
    "T1486",
    "T1537",
    "T1543.003",
    "T1547.001",
    "T1550.002",
    "T1552.001",
    "T1552.004",
    "T1552.005",
    "T1557.001",
    "T1558.001",
    "T1558.002",
    "T1558.003",
    "T1562.001",
    "T1562.002",
    "T1566.001",
    "T1566.002",
}


def test_bundled_pack_ids_are_real_shaped_and_unique():
    pack = load_bundled_pack()
    ids = [entry["id"] for entry in pack]
    assert len(ids) == len(set(ids))
    assert set(ids) == EXPECTED_IDS
    for technique_id in ids:
        valid, _invalid = explicit_technique_ids(technique_id)
        assert valid == [technique_id]


def test_bundled_pack_names_match_known_techniques():
    by_id = {entry["id"]: entry for entry in load_bundled_pack()}
    assert by_id["T1003.006"]["name"] == "OS Credential Dumping: DCSync"
    assert by_id["T1558.003"]["name"].endswith("Kerberoasting")
    assert by_id["T1110.003"]["name"] == "Brute Force: Password Spraying"
    assert by_id["T1078"]["name"] == "Valid Accounts"
    assert by_id["T1190"]["name"] == "Exploit Public-Facing Application"
    assert by_id["T1059.001"]["name"].endswith("PowerShell")
    assert by_id["T1021.002"]["name"].endswith("SMB/Windows Admin Shares")
    assert "LLMNR/NBT-NS Poisoning" in by_id["T1557.001"]["name"]
    assert by_id["T1552.001"]["name"].endswith("Credentials In Files")
    assert by_id["T1068"]["name"] == "Exploitation for Privilege Escalation"
    assert by_id["T1484.001"]["name"].endswith("Group Policy Modification")
    assert by_id["T1098"]["name"] == "Account Manipulation"
    # Pass the Hash is a lateral movement technique in ATT&CK, not credential access.
    assert by_id["T1550.002"]["tactic"] == "Lateral Movement"
    # wevtutil cl clears logs (T1070.001); it is not disabling event logging.
    t1070_phrases = [kw["phrase"] for kw in by_id["T1070.001"]["keywords"]]
    t1562_phrases = [kw["phrase"] for kw in by_id["T1562.002"]["keywords"]]
    assert "wevtutil cl" in t1070_phrases
    assert "wevtutil cl" not in t1562_phrases
    # Domain and local valid-account use is persistence/privilege escalation
    # in ATT&CK, not the initial-access use of the parent technique.
    assert by_id["T1078.002"]["tactic"] == "Persistence"
    assert by_id["T1078.003"]["tactic"] == "Persistence"
    assert by_id["T1078.004"]["tactic"] == "Initial Access"


def test_every_bundled_entry_has_sources_categories_and_keywords():
    for entry in load_bundled_pack():
        assert entry["name"]
        assert entry["tactic"]
        assert entry["data_sources"], entry["id"]
        assert entry["sigma_categories"], entry["id"]
        assert entry["keywords"], entry["id"]
        assert entry["detection"], entry["id"]
        assert entry["validate"], entry["id"]
        for keyword in entry["keywords"]:
            assert 1 <= keyword["weight"] <= 3


def test_validate_pack_rejects_bad_entries():
    base = {
        "id": "T1055.001",
        "name": "Process Injection: Dynamic-link Library Injection",
        "tactic": "Defense Evasion",
        "keywords": ["dll injection"],
        "data_sources": ["Sysmon 7"],
        "sigma_categories": ["image_load"],
    }
    bad_id = dict(base, id="X123")
    with pytest.raises(ValueError, match="invalid technique id"):
        validate_pack([bad_id])
    duplicate = [base, dict(base)]
    with pytest.raises(ValueError, match="duplicate"):
        validate_pack(duplicate)
    bad_weight = dict(base, keywords=[{"phrase": "dll", "weight": 9}])
    with pytest.raises(ValueError, match="outside 1-5"):
        validate_pack([bad_weight])
    missing_name = dict(base, name="")
    with pytest.raises(ValueError, match="name must not be empty"):
        validate_pack([missing_name])
    with pytest.raises(ValueError, match="list of techniques"):
        validate_pack({"nope": []})


def test_validate_pack_normalizes_string_keywords_to_weight_two():
    entries = validate_pack(
        [
            {
                "id": "t1055.001",
                "name": "Lab Injection",
                "tactic": "Defense Evasion",
                "keywords": ["dll injection"],
                "data_sources": [],
                "sigma_categories": [],
            }
        ]
    )
    assert entries[0]["id"] == "T1055.001"
    assert entries[0]["keywords"] == [{"phrase": "dll injection", "weight": 2}]


def test_validate_pack_dedupes_keyword_spellings():
    entries = validate_pack(
        [
            {
                "id": "T1550.002",
                "name": "Use Alternate Authentication Material: Pass the Hash",
                "tactic": "Lateral Movement",
                "keywords": [
                    {"phrase": "pass the hash", "weight": 2},
                    {"phrase": "pass-the-hash", "weight": 3},
                    {"phrase": "Pass_The_Hash", "weight": 1},
                ],
                "data_sources": [],
                "sigma_categories": [],
            }
        ]
    )
    assert entries[0]["keywords"] == [{"phrase": "pass the hash", "weight": 3}]


def test_validate_pack_rejects_keyword_without_letters_or_digits():
    with pytest.raises(ValueError, match="no letter or digit"):
        validate_pack(
            [
                {
                    "id": "T1055.001",
                    "name": "Lab Injection",
                    "tactic": "Defense Evasion",
                    "keywords": ["!!!"],
                    "data_sources": [],
                    "sigma_categories": [],
                }
            ]
        )


def test_custom_pack_file_merges_as_override_and_addition():
    custom = load_pack_file(Path(__file__).parent / "fixtures" / "custom_pack.json")
    assert custom[0]["id"] == "T1055.001"
    merged = merge_pack(load_bundled_pack(), custom)
    ids = [entry["id"] for entry in merged]
    assert "T1055.001" in ids
    assert len(ids) == len(set(ids))


def test_custom_pack_override_replaces_bundled_entry(tmp_path):
    payload = {
        "techniques": [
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
    }
    pack_file = tmp_path / "pack.json"
    pack_file.write_text(json.dumps(payload), encoding="utf-8")
    merged = merge_pack(load_bundled_pack(), load_pack_file(pack_file))
    entry = next(item for item in merged if item["id"] == "T1003.001")
    assert entry["data_sources"] == []
    assert entry["detection"] == "Lab detection."


def test_pack_sources_do_not_claim_events_that_record_something_else():
    by_id = {entry["id"]: entry for entry in load_bundled_pack()}

    def joined(technique_id):
        return " ".join(by_id[technique_id]["data_sources"])

    # Clearing logs (1102/104) is T1070.001, not disabling event logging.
    assert "1102" not in joined("T1562.002") and "104" not in joined("T1562.002")
    assert "7036" in joined("T1562.002")
    assert "1102" in joined("T1070.001")
    # Kerberoasting is a 4769 (service ticket) pattern; 4771 pre-auth
    # failures are password-guessing evidence, not kerberoasting evidence.
    assert "4771" not in joined("T1558.003")
    assert "4769" in joined("T1558.003")
    # DCSync detection is the 4662 replication access, not ticket issuance.
    assert "4662" in joined("T1003.006") and "4769" not in joined("T1003.006")
    # A silver ticket is forged offline, so there is no 4776/4768 to join;
    # the signal is the missing 4769.
    assert "4776" not in joined("T1558.002")
    # Sysmon 11 records file creation, not renames.
    sysmon_line = next(s for s in by_id["T1486"]["data_sources"] if "Sysmon 11" in s)
    assert "not renames" in sysmon_line
    # 4778 is a session reconnect, not the RDP logon signal.
    assert "4778" not in joined("T1021.001")
    assert "LocalSessionManager Operational 21" in joined("T1021.001")
    assert "4778" not in by_id["T1021.001"]["detection"]
    assert "4778" not in by_id["T1021.001"]["validate"]
    # Sysmon 6 is DriverLoad: relevant to T1068 only as a vulnerable-driver
    # (BYOVD) load, and it is not a special-logon signal.
    assert "known-vulnerable signed driver" in joined("T1068")
    assert "special_logon" not in by_id["T1068"]["sigma_categories"]
    # 5152 is the filtering-platform dropped-packet event, named as such.
    assert "5152: filtering platform dropped packet" in joined("T1046")
    # Sysmon 1 records process creation, so it cannot show a file read; the
    # T1552.001 line is about paths on a command line.
    assert "command line" in joined("T1552.001")
    # Sysmon 1 does not record decoded script-block text; 4104 does.
    assert "4104 the decoded script block" in by_id["T1059.001"]["validate"]


def test_validate_pack_rejects_non_string_text_fields():
    base = {
        "id": "T1055.001",
        "name": "Lab Injection",
        "tactic": "Defense Evasion",
        "keywords": ["dll injection"],
        "data_sources": [],
        "sigma_categories": [],
    }
    with pytest.raises(ValueError, match="detection must be a string"):
        validate_pack([dict(base, detection={"rule": "x"})])
    with pytest.raises(ValueError, match="name must be a string"):
        validate_pack([dict(base, name=123)])
    with pytest.raises(ValueError, match="validate must be a string"):
        validate_pack([dict(base, validate=["no"])])


def test_deep_pack_json_raises_value_error_not_recursion_error(tmp_path):
    pack_file = tmp_path / "deep.json"
    pack_file.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    with pytest.raises(ValueError, match="nesting too deep"):
        load_pack_file(pack_file)
