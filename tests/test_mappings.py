import copy
from dataclasses import FrozenInstanceError
import json
from pathlib import Path
import re
import subprocess
import sys

import pytest

from verimetry import cli
from verimetry.core import (
    ALL_REGISTERED_CHECK_IDS,
    ALL_VERIMETRY_CHECK_IDS,
    T1685_ASSURANCE_CHECK_IDS,
    TEST_SPECS,
    WINDOWS_INTERNALS_CHECK_IDS,
    assert_no_floats,
    make_receipt,
    validate_receipt,
)
from verimetry.mappings import (
    CHECK_MAPPINGS,
    COMPARISON_DRIFT_CONTEXT,
    INVENTORY_SECTION_MAPPINGS,
    CheckMapping,
    MitreTechnique,
)
from verimetry.receipts import extract_unverified_receipt, verify
from verimetry.simulate import internals_observation

MITRE_ID_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")
REPO_ROOT = Path(__file__).resolve().parents[1]


def test_every_active_check_id_is_registered_in_check_mappings():
    """Ensure every active check and decider in Verimetry is present in CHECK_MAPPINGS."""
    assert set(ALL_REGISTERED_CHECK_IDS) == set(CHECK_MAPPINGS.keys()) == set(TEST_SPECS.keys())
    for cid in WINDOWS_INTERNALS_CHECK_IDS:
        assert cid in CHECK_MAPPINGS
    for cid in T1685_ASSURANCE_CHECK_IDS:
        assert cid in CHECK_MAPPINGS
    for cid in ALL_VERIMETRY_CHECK_IDS:
        assert cid in CHECK_MAPPINGS


def test_check_mappings_schema_regex_and_immutability():
    """Verify strict MITRE ID regex, required compliance refs, and runtime immutability."""
    for cid, mapping in CHECK_MAPPINGS.items():
        assert isinstance(mapping, CheckMapping), cid
        assert isinstance(mapping.tactic, str) and mapping.tactic.strip(), cid
        assert mapping.techniques, cid
        for tech in mapping.techniques:
            assert isinstance(tech, MitreTechnique), cid
            assert MITRE_ID_PATTERN.match(tech.id), f"{cid}: invalid technique ID {tech.id!r}"
            assert tech.name.strip(), cid
        assert mapping.pci_dss_refs, cid
        assert all(ref.startswith("PCI-DSS 4.0.1: ") for ref in mapping.pci_dss_refs), cid
        assert mapping.soc2_refs, cid
        assert all(ref.startswith("SOC 2: ") for ref in mapping.soc2_refs), cid

    for tech in COMPARISON_DRIFT_CONTEXT["techniques"]:
        assert MITRE_ID_PATTERN.match(tech.id)
    assert COMPARISON_DRIFT_CONTEXT["pci_dss_refs"]
    assert COMPARISON_DRIFT_CONTEXT["soc2_refs"]

    for sec_key, techs in INVENTORY_SECTION_MAPPINGS.items():
        assert techs, sec_key
        for tech in techs:
            assert MITRE_ID_PATTERN.match(tech.id), f"{sec_key}: {tech.id!r}"

    with pytest.raises(TypeError):
        CHECK_MAPPINGS["NEW-CHECK"] = CHECK_MAPPINGS["WIN-4688-CANARY"]  # type: ignore[index]
    with pytest.raises(TypeError):
        COMPARISON_DRIFT_CONTEXT["note"] = "mutated"  # type: ignore[index]
    with pytest.raises(TypeError):
        INVENTORY_SECTION_MAPPINGS["extra"] = ()  # type: ignore[index]
    with pytest.raises(FrozenInstanceError):
        CHECK_MAPPINGS["WIN-ETW-INTEGRITY"].tactic = "Other"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        CHECK_MAPPINGS["WIN-ETW-INTEGRITY"].techniques[0].id = "T9999"  # type: ignore[misc]
    with pytest.raises(ValueError):
        MitreTechnique("BAD", "Invalid technique id")


def test_receipts_and_html_reports_include_structured_crosswalk(tmp_path):
    """Receipts, Customer View, and MSSP Operations View must reflect the central crosswalk."""
    before_dir = tmp_path / "before-internals"
    after_dir = tmp_path / "after-internals"
    cmp_dir = tmp_path / "cmp-internals"

    cli.main(["demo", "--suite", "internals", "--out", str(before_dir)])
    cli.main(["demo", "--suite", "internals", "--out", str(after_dir)])
    cli.main(
        [
            "compare",
            "--before",
            str(before_dir),
            "--after",
            str(after_dir),
            "--out",
            str(cmp_dir),
            "--before-public",
            str(before_dir / "signer.pub.pem"),
            "--after-public",
            str(after_dir / "signer.pub.pem"),
        ]
    )

    pub_before = before_dir / "signer.pub.pem"
    for cid in WINDOWS_INTERNALS_CHECK_IDS:
        slug = TEST_SPECS[cid]["slug"]
        pack = json.loads((before_dir / f"receipt-{slug}.json").read_text(encoding="utf-8"))
        ok, msg = verify(pack, pub_before)
        assert ok, msg
        rec, _sha, _kid, _pt = extract_unverified_receipt(pack)
        assert_no_floats(rec)
        assert rec["mitre_attack"] == CHECK_MAPPINGS[cid].to_receipt_mitre()
        assert rec["compliance_refs"] == list(CHECK_MAPPINGS[cid].compliance_refs)

    report_html = (before_dir / "report.html").read_text(encoding="utf-8")
    cust_html, mssp_html = report_html.split('aria-label="MSSP Operations View"', 1)
    assert '<div class="score-compliance">' in cust_html
    assert "PCI-DSS 4.0.1:" in cust_html
    assert "SOC 2:" in cust_html
    assert "MITRE ATT&amp;CK &rarr; PCI-DSS v4.0.1 Crosswalk" in mssp_html
    assert '<table class="crosswalk-table">' in mssp_html
    for cid in WINDOWS_INTERNALS_CHECK_IDS:
        assert cid in mssp_html
        for tech in CHECK_MAPPINGS[cid].techniques:
            assert tech.id in mssp_html
        for pci_ref in CHECK_MAPPINGS[cid].pci_dss_refs:
            assert pci_ref in mssp_html

    cmp_html = (cmp_dir / "comparison-report.html").read_text(encoding="utf-8")
    cmp_cust, cmp_mssp = cmp_html.split('aria-label="MSSP Operations View"', 1)
    assert '<div class="score-compliance">' in cmp_cust
    assert "PCI-DSS 4.0.1:" in cmp_cust
    assert "SOC 2:" in cmp_cust
    assert "MITRE ATT&amp;CK &rarr; PCI-DSS v4.0.1 Crosswalk" in cmp_mssp
    assert '<table class="crosswalk-table">' in cmp_mssp
    assert "crosswalk-drift-note" in cmp_mssp
    assert "T1190" in cmp_mssp
    assert "PCI-DSS 4.0.1: 6.3" in cmp_mssp
    assert "PCI-DSS 4.0.1: 11.3" in cmp_mssp
    assert "PCI-DSS 4.0.1: 11.4" in cmp_mssp


def test_v1_0_0_dsse_test_vectors_still_verify_cleanly():
    """Golden v1.0.0 DSSE test vectors and legacy receipts must verify unchanged, and malformed MITRE metadata must fail."""
    pub = REPO_ROOT / "test_vectors" / "test-signer.pub.pem"
    cases = [
        (REPO_ROOT / "test_vectors" / "valid_receipt_v1.dsse.json", "verimetry-vector-nonce-2026-01"),
        (REPO_ROOT / "test_vectors" / "valid_compare_v1.dsse.json", "verimetry-compare-nonce-2026-01"),
    ]
    for vec_path, nonce in cases:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "verimetry",
                "verify",
                "--receipt",
                str(vec_path),
                "--public",
                str(pub),
                "--nonce",
                nonce,
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        assert proc.returncode == 0, f"{vec_path.name}: {proc.stdout}\n{proc.stderr}"

    legacy_pack = json.loads((REPO_ROOT / "test_vectors" / "valid_receipt_v1.dsse.json").read_text(encoding="utf-8"))
    legacy_rec, _sha, _kid, _pt = extract_unverified_receipt(legacy_pack)
    assert "mitre_attack" not in legacy_rec
    assert "compliance_refs" not in legacy_rec
    ok_legacy, msg_legacy = validate_receipt(legacy_rec)
    assert ok_legacy, msg_legacy

    fresh = make_receipt("host-test", internals_observation("WIN-ETW-INTEGRITY", "PASS"), test_id="WIN-ETW-INTEGRITY")
    bad = copy.deepcopy(fresh)
    bad["mitre_attack"] = {"tactic": "Defense Evasion", "techniques": [{"id": "INVALID", "name": "Bad"}]}
    ok_bad, msg_bad = validate_receipt(bad)
    assert not ok_bad
    assert "INVALID_MITRE_METADATA" in msg_bad
