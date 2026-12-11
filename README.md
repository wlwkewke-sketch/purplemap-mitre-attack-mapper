# purplemap

[![CI](https://github.com/kayal-cyber/purplemap-mitre-attack-mapper/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/purplemap-mitre-attack-mapper/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/purplemap-mitre-attack-mapper?style=social)](https://github.com/kayal-cyber/purplemap-mitre-attack-mapper)

> Map pentest findings to MITRE ATT&CK techniques and turn them into a
> detection backlog with concrete log sources.

`purplemap` reads a findings file you already hold (CSV, JSON/JSONL, or a
Markdown table), maps each finding to ATT&CK Enterprise techniques, and
prints a backlog grouped by technique: data sources with event IDs, Sigma
category hints, a detection suggestion, and a note on how to check the
detection works. Findings it cannot map land in a manual-review bucket
instead of being guessed. It runs offline with the standard library only
and makes no network calls.

## Why another tool?

ATT&CK Navigator draws coverage you have already mapped by hand, Atomic
Red Team runs the tests, and Sigma rules sit in a repo you search yourself.
`purplemap` starts at the other end, with the pentest report you already
wrote, and produces the grouped list of detections to build or verify,
plus the explicit techniques that have no pack entry and so no bundled
detection guidance yet. Point `--sigma-dir` at a local Sigma clone and each
backlog technique also shows how many of your rule files already tag it, so
"build" and "verify the rule you have" stop being a guess.

## Features

- Explicit ATT&CK IDs in a finding win over keyword scoring. An ID outside
  the bundled pack is reported as unverified and counted as a coverage
  gap, not dropped and not filled with invented guidance.
- Keyword scoring on token boundaries (`lsass` does not match inside
  `xlsass`), with plurals matching the singular phrase (`scheduled tasks`
  matches `scheduled task`), and matched phrases and scores in the JSON
  output so a reviewer can check each decision. A tie at the top score
  is ambiguous: it goes to manual review and stays out of the backlog.
- Malformed rows (missing title, structured values in text cells) get one
  root error and are excluded from the valid counts. Duplicate finding
  IDs and unrecognized severities are flagged in `warnings`.
- `--cve-map FILE`: your own CSV or JSON mapping of CVE ids to technique
  ids. A CVE named in a finding maps it through your map even when keyword
  scoring ties or scores below `--min-score`; the JSON records the mapping
  with method `cve_map` and the CVE ids it came from. Explicit technique
  ids in a finding still win over the map.
- `--sigma-dir DIR`: scan a local Sigma rules folder for `attack.t####`
  tags and annotate each backlog technique with how many rule files tag
  it (a parent tag counts for its sub-techniques; a file counts once per
  technique). Techniques with no tagged rule are counted in the summary.
- Output for people and pipelines: human report, `--json`,
  `--markdown-out` backlog, and `--navigator-out` Navigator layer.
- The pack is data, not code: list it, export it, and override or extend
  it with `--pack` without touching the tool.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/purplemap-mitre-attack-mapper
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/purplemap-mitre-attack-mapper
cd purplemap-mitre-attack-mapper
pip install .
```

## Usage

Input is a findings file in CSV, JSON/JSONL, or Markdown table form
(selected by extension, `--format`, or content when reading stdin).
Recognized columns, under any common spelling: `id`, `title` (also
finding, summary, name), `description`, `evidence`, `severity` (word or
CVSS-style number), `asset` (also host, target), and `technique` (an
ATT&CK ID such as `T1003.001`, or a technique name). A row with no title
is reported as malformed; it is not counted as valid.

```bash
purplemap findings.csv
purplemap --json findings.csv
purplemap --stdin --format json < findings.json

# Also write a Markdown backlog and an ATT&CK Navigator layer
purplemap --markdown-out backlog.md --navigator-out layer.json findings.csv

purplemap --list-techniques
purplemap --export-pack pack.json
purplemap --pack pack.json findings.csv

# Map CVEs named in findings through your own CVE-to-technique file
purplemap --cve-map cve_map.csv findings.csv

# Annotate the backlog with tagged-rule counts from a local Sigma folder
purplemap --sigma-dir path/to/sigma findings.csv

purplemap --help     # full option list
purplemap --version
```

Exit codes: `0` when every valid finding mapped to a pack technique with
no coverage gaps, `1` when something needs manual review (unmapped,
ambiguous, unverified explicit ID, coverage gap, or malformed row),
`2` on usage or input errors.

### CVE map and Sigma folder

`--cve-map` takes your own mapping file, so no CVE dataset ships with the
tool. CSV needs CVE and technique columns (`cve`/`technique` headers, also
`cve_id`/`technique_id`). JSON is a list of `{"cve": ..., "technique":
...}` objects (also `cve_id`/`technique_id`), or an object keyed by CVE
id whose values are technique ids or lists of them. A technique id outside
the active pack is kept and flagged unverified, the same as an explicit id
in a finding. From the fixtures:

```bash
purplemap --cve-map tests/fixtures/cve_map.csv tests/fixtures/cve_findings.csv
```

```text
purplemap: findings to ATT&CK detection backlog
Verdict: every valid finding mapped to a pack technique.
Findings: 1 valid, 0 malformed, 1 mapped, 0 unmapped, 0 ambiguous, 0 unverified
...
F-03  high      MAPPED  T1053.005  Missing vendor update CVE-2099-0001 on a server
```

`--sigma-dir` reads only `.yml`/`.yaml` files and counts a file once per
technique tag it carries. It never writes to the folder. From the fixtures:

```bash
purplemap --sigma-dir tests/fixtures/sigma-rules tests/fixtures/mini.csv
```

```text
Sigma folder scanned: 1 rule file(s); 0 backlog technique(s) with no tagged rule
...
  Sigma rules in scanned folder: 1 (lsass-access.yml)
```

### The bundled pack

The shipped pack covers 44 common Enterprise techniques. It is a starting
pack for typical pentest findings, not full matrix coverage. Each entry
has the technique name and tactic, scoring keywords, data sources that
name concrete sources (Windows Security and Sysmon event IDs, CloudTrail
event names), Sigma category hints, a detection suggestion, and a
validation note. The hints are plain search words for a rules repo, not
rule names or IDs. `--sigma-dir` is the counted version of the same idea:
it reports how many rule files in your own clone tag each technique.

Custom packs are JSON: `{"techniques": [{"id", "name", "tactic",
"keywords", "data_sources", "sigma_categories", "detection",
"validate"}]}`. Keywords are strings or `{"phrase", "weight"}` objects.
Entries override or extend the bundled pack by technique ID, so an
explicit ID that was unverified becomes verified once your pack covers
it. `--min-score` (default 2) sets the keyword threshold; a single weak
weight-1 word stays unmapped and shows its best candidate instead.

## Example output

```bash
purplemap tests/fixtures/mini.csv
```

```text
purplemap: findings to ATT&CK detection backlog
Verdict: 1 finding(s) need manual review; 1 backlog technique(s) to build or verify.
Findings: 2 valid, 0 malformed, 1 mapped, 1 unmapped, 0 ambiguous, 0 unverified
Techniques covered: 1  Coverage gaps: 0

Findings
ID    SEVERITY  STATUS    TECHNIQUE  TITLE
----  --------  --------  ---------  ------------------------------------------
F-01  critical  MAPPED    T1003.001  LSASS credential dumping with Mimikatz
F-02  low       UNMAPPED  -          Visitor sign-in sheet missing at reception

Detection backlog (build or verify these detections)

T1003.001 OS Credential Dumping: LSASS Memory
  tactic: Credential Access; max severity: critical; findings: F-01
  Data sources:
    - Sysmon 10: ProcessAccess to lsass.exe with access rights such as 0x1010 or 0x1410
    - Sysmon 1: credential theft tooling on the command line
    - Sysmon 7: image loads into sensitive processes (for injection-style dumps)
    - Windows Security 4688: process creation (if auditing is on)
  Sigma category hints: process_access, process_creation
  Detection: Alert on non-system processes opening lsass.exe with VM-read style access rights. Exclude the known backup and security products by signer, then treat the rest as high priority.
  Validate: In the lab, open a handle to a lab process with read rights and confirm Sysmon 10 records GrantedAccess, then re-check the lsass rule exclusions.

Needs manual review (unmapped, ambiguous, or unverified)
  F-02 [low] Visitor sign-in sheet missing at reception (unmapped)
```

The exit code for this run is `1` because F-02 needs review.

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

## Legal & ethical use

Use this tool only on systems you own or are explicitly authorized to test,
with written permission from the system owner. Unauthorized testing may be
illegal in your jurisdiction and can cause harm. The authors accept no
responsibility for misuse. When in doubt, ask the asset owner first and
document the authorization and scope before running anything.

## Disclaimer

purplemap is provided as is, without warranty. Use it only for authorized
security testing and education, on findings from engagements you are
permitted to work on. The author takes no responsibility for misuse or
for any damage caused by use of this tool. You are responsible for having
the required permission and for complying with the laws and engagement
rules that apply to you.

## License

MIT — see [LICENSE](LICENSE).

---

If purplemap helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/purplemap-mitre-attack-mapper

Made by [KAYAL](https://github.com/kayal-cyber)
