"""ATT&CK v20 mapping is one table, and check ids stay stable."""
from __future__ import annotations

import re
from pathlib import Path

from verimetry.attack import ATTACK_MAPPING, ATTACK_STIX_VERSION, ATTACK_VERSION, INVENTORY_ATTACK
from verimetry.core import TEST_SPECS

ROOT = Path(__file__).resolve().parent.parent

# Pinned current ids. Notes live only in ATTACK_MAPPING.
EXPECTED_ATTACK_IDS = {
    "WIN-4688-CANARY": ["T1685.001"],
    "WIN-ETW-INTEGRITY": ["T1685"],
    "WIN-KERNEL-PPL-HVCI": ["T1553.006"],
    "WIN-XPROC-HANDLE": ["T1106", "T1055"],
    "WIN-LSA-SSP-AUDIT": ["T1547.005"],
    "WIN-CMDLINE-WMI": ["T1047", "T1685.001"],
    "WIN-ASSURANCE-COMPARE": [],
    "WIN-T1685-001-EDR-MINIFILTER": ["T1685"],
    "WIN-T1685-002-CLOUD-LOG": ["T1685.002"],
    "WIN-T1685-003-ETW-SYSCALL": ["T1685"],
    "WIN-T1685-004-FIREWALL-WFP": ["T1686.003"],
    "WIN-T1685-005-USN-EVTX": ["T1685.005", "T1070"],
    "WIN-T1685-006-VBS-VTL1-BCD": ["T1689"],
    "WIN-T1685-007-SAFEBOOT-BCD": ["T1688"],
}

EXPECTED_ALIASES = {
    "WIN-T1685-001-EDR-MINIFILTER": "T1685.001",
    "WIN-T1685-003-ETW-SYSCALL": "T1685.003",
    "WIN-T1685-004-FIREWALL-WFP": "T1685.004",
    "WIN-T1685-006-VBS-VTL1-BCD": "T1685.006",
    "WIN-T1685-007-SAFEBOOT-BCD": "T1685.007",
}

# Revoked in Enterprise ATT&CK 20.1. They may appear only as history.
REVOKED_IDS = (
    "T1562",
    "T1562.001",
    "T1562.002",
    "T1562.003",
    "T1562.004",
    "T1562.006",
    "T1562.008",
    "T1562.009",
    "T1070.001",
)

HISTORICAL_PREFIXES = (
    "docs/sample-comparison-report.html",
    "docs/sample-pack/",
    "test_vectors/",
)


def test_attack_version_and_mapping_table():
    assert ATTACK_VERSION == "v20"
    assert ATTACK_STIX_VERSION == "20.1"
    assert set(ATTACK_MAPPING) == set(TEST_SPECS)
    assert set(EXPECTED_ATTACK_IDS) == set(TEST_SPECS)
    for check_id, expected in EXPECTED_ATTACK_IDS.items():
        row = ATTACK_MAPPING[check_id]
        spec = TEST_SPECS[check_id]
        assert row["attack_ids"] == expected
        assert spec["attack_ids"] == expected
        assert spec["attack_version"] == "v20"
        assert spec["mitre_attack"] == " / ".join(expected)
        assert spec["attack_id"] == (expected[0] if expected else "")
        assert spec["attack_alias"] == EXPECTED_ALIASES.get(check_id, "")
        assert spec["attack_fit"] in {"match", "partial", "none"}
        assert spec["attack_note"]
        for attack_id in expected:
            assert attack_id not in REVOKED_IDS
        if not expected:
            assert spec["attack_fit"] == "none"
    partial = [cid for cid, spec in TEST_SPECS.items() if spec["attack_fit"] == "partial"]
    assert "WIN-ETW-INTEGRITY" in partial
    assert "WIN-KERNEL-PPL-HVCI" in partial
    assert "WIN-T1685-006-VBS-VTL1-BCD" in partial
    assert "WIN-T1685-005-USN-EVTX" in partial
    assert INVENTORY_ATTACK["defender"]["attack_ids"] == ["T1685"]
    assert INVENTORY_ATTACK["firewall"]["attack_ids"] == ["T1686.003"]
    assert INVENTORY_ATTACK["audit_process_creation"]["attack_ids"] == ["T1685.001"]
    assert "T1562" not in " ".join(INVENTORY_ATTACK["defender"]["attack_ids"])


def test_revoked_attack_ids_are_not_current_labels():
    pattern = re.compile(r"T1562(?:\.\d{3})?|T1070\.001")
    offenders = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if rel.startswith(HISTORICAL_PREFIXES) or rel in {"verimetry/attack.py", "tests/test_attack_mapping.py"}:
            continue
        if path.suffix not in {".py", ".md", ".html", ".json", ".yml"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if pattern.search(text):
            offenders.append(rel)
    assert offenders == []
