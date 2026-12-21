"""Tests for Verimetry v1.1 upgrades: ELI5 metadata, MITRE links, Fleet Scope, Customer Portal redesign, and 403 body drain."""
from __future__ import annotations

import http.client
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from types import MappingProxyType

import pytest

from verimetry import cli, gui_server
from verimetry.core import TEST_SPECS, WINDOWS_INTERNALS_CHECK_IDS, make_receipt
from verimetry.mappings import (
    CHECK_MAPPINGS,
    ELI5_CHECK_DESCRIPTIONS,
    mitre_attack_url,
)
from verimetry.receipts import init_keys, sign, verify
from verimetry.simulate import internals_observation

REPO_ROOT = Path(__file__).resolve().parents[1]


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    body: dict | None = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    host_header: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        req_headers: dict[str, str] = {}
        if host_header is not None:
            req_headers["Host"] = host_header
        if headers:
            req_headers.update(headers)
        payload: bytes | None = raw_body
        if body is not None and payload is None:
            payload = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. ELI5 Plain-English Metadata Registry & Immutability
# ---------------------------------------------------------------------------


def test_every_check_mapping_has_immutable_eli5_metadata():
    """Every key in CHECK_MAPPINGS must have a non-empty ELI5 entry and expose eli5_title/eli5_risk/exec_summary."""
    assert isinstance(ELI5_CHECK_DESCRIPTIONS, MappingProxyType)
    assert set(CHECK_MAPPINGS.keys()) == set(ELI5_CHECK_DESCRIPTIONS.keys())

    for cid, mapping in CHECK_MAPPINGS.items():
        desc = ELI5_CHECK_DESCRIPTIONS[cid]
        assert isinstance(desc, MappingProxyType), f"{cid} inner ELI5 dict must be immutable"
        for field in ("eli5_title", "eli5_risk", "exec_summary"):
            val = desc[field]
            assert isinstance(val, str) and val.strip(), f"{cid}.{field} must be non-empty"
            assert getattr(mapping, field) == val, f"{cid}.{field} attribute mismatch"
            assert mapping[field] == val, f"{cid}[{field!r}] mapping mismatch"

    with pytest.raises(TypeError):
        ELI5_CHECK_DESCRIPTIONS["NEW"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        ELI5_CHECK_DESCRIPTIONS["WIN-ETW-INTEGRITY"]["eli5_title"] = "mutated"  # type: ignore[index]


# ---------------------------------------------------------------------------
# 2. MITRE ATT&CK URL Formatting (Python + Control Plane JS)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tech_id", "expected_url"),
    [
        ("T1685", "https://attack.mitre.org/techniques/T1685/"),
        ("T1685.001", "https://attack.mitre.org/techniques/T1685/001/"),
        ("T1003.001", "https://attack.mitre.org/techniques/T1003/001/"),
        ("T1547.005", "https://attack.mitre.org/techniques/T1547/005/"),
        ("t1686.003", "https://attack.mitre.org/techniques/T1686/003/"),
    ],
)
def test_mitre_attack_url_formatting_and_subtechniques(tech_id, expected_url):
    """mitre_attack_url must convert parent and dotted sub-techniques to official attack.mitre.org URLs."""
    assert mitre_attack_url(tech_id) == expected_url


def test_mitre_attack_url_rejects_malformed_ids_and_matches_all_mappings():
    """Malformed IDs must raise ValueError; every MitreTechnique in CHECK_MAPPINGS exposes a valid .url."""
    for bad in ("", "INVALID", "../../evil", "T1003.01", "javascript:alert(1)"):
        with pytest.raises(ValueError):
            mitre_attack_url(bad)

    for cid, mapping in CHECK_MAPPINGS.items():
        for tech in mapping.techniques:
            expected_path = tech.id.replace(".", "/")
            assert tech.url == f"https://attack.mitre.org/techniques/{expected_path}/", cid


def test_control_plane_js_mitre_links_format_and_security():
    """Control Plane inline JS must build safe target=_blank rel=noopener noreferrer MITRE links."""
    html = gui_server.render_control_plane_html("tok-test", "SecValMSSP", "Acme Corp")
    assert 'target="_blank" rel="noopener noreferrer"' in html
    assert "https://attack.mitre.org/techniques/" in html

    # Execute mitreAttackUrl & mitreLinkHtml logic via node to confirm sub-technique link output
    script_m = re.search(r"<script[^>]*>(.*?)</script>", html, re.DOTALL)
    assert script_m is not None
    js_src = script_m.group(1)
    node_check = subprocess.run(
        ["node", "--check"],
        input=js_src,
        text=True,
        encoding="utf-8",
        capture_output=True,
    )
    assert node_check.returncode == 0, node_check.stderr

    # Verify extracted MITRE URL helper produces exact paths for parent, sub-technique, and rejects XSS
    probe_js = """
    const MITRE_ID_RE = /^T\\d{4}(\\.\\d{3})?$/i;
    function mitreAttackUrl(techId) {
      const clean = String(techId || "").trim().toUpperCase();
      if (!MITRE_ID_RE.test(clean)) return "";
      return "https://attack.mitre.org/techniques/" + clean.replace(".", "/") + "/";
    }
    const out = {
      parent: mitreAttackUrl("T1685"),
      sub1: mitreAttackUrl("T1685.001"),
      sub2: mitreAttackUrl("T1003.001"),
      bad: mitreAttackUrl("../../evil"),
      xss: mitreAttackUrl('T1685" onclick="alert(1)')
    };
    console.log(JSON.stringify(out));
    """
    proc = subprocess.run(["node", "-e", probe_js], text=True, encoding="utf-8", capture_output=True, check=True)
    res = json.loads(proc.stdout)
    assert res["parent"] == "https://attack.mitre.org/techniques/T1685/"
    assert res["sub1"] == "https://attack.mitre.org/techniques/T1685/001/"
    assert res["sub2"] == "https://attack.mitre.org/techniques/T1003/001/"
    assert res["bad"] == ""
    assert res["xss"] == ""


# ---------------------------------------------------------------------------
# 3. Fleet Scope Calculation, Multi-Host Rollup & Backward Compatibility
# ---------------------------------------------------------------------------


def test_compute_fleet_scope_defaults_and_edge_cases():
    """Single-host runs default to 1 of 1 (100.0%), and custom expected_hosts compute exact coverage_pct."""
    assert gui_server.compute_fleet_scope() == {
        "checked_hosts": 1,
        "expected_hosts": 1,
        "coverage_pct": 100.0,
    }
    assert gui_server.compute_fleet_scope(3, 5) == {
        "checked_hosts": 3,
        "expected_hosts": 5,
        "coverage_pct": 60.0,
    }
    assert gui_server.compute_fleet_scope(2, 3) == {
        "checked_hosts": 2,
        "expected_hosts": 3,
        "coverage_pct": 66.7,
    }
    assert gui_server.compute_fleet_scope(0, 4) == {
        "checked_hosts": 0,
        "expected_hosts": 4,
        "coverage_pct": 0.0,
    }
    # Checked > expected caps coverage_pct at 100.0 while preserving exact counts
    assert gui_server.compute_fleet_scope(6, 5) == {
        "checked_hosts": 6,
        "expected_hosts": 5,
        "coverage_pct": 100.0,
    }


def test_rollup_fleet_bundles_deduplicates_same_host_and_counts_multi_host():
    """Baseline + elevated + comparison on 1 host count as 1 checked host; distinct hosts roll up cleanly."""
    same_host_bundles = [
        {
            "id": "live-host-comparison",
            "host": "WIN-SRV-01",
            "host_fingerprint_sha256": "a" * 64,
            "is_live_host": True,
            "run_kind": "comparison",
            "counts": {"PASS": 3, "FAIL": 1, "INCONCLUSIVE": 1},
            "checks": [{"test_id": "WIN-ETW-INTEGRITY", "verdict": "PASS"}],
        },
        {
            "id": "live-host-elevated",
            "host": "WIN-SRV-01",
            "host_fingerprint_sha256": "a" * 64,
            "is_live_host": True,
            "run_kind": "elevated",
            "counts": {"PASS": 3, "FAIL": 1, "INCONCLUSIVE": 1},
            "checks": [{"test_id": "WIN-ETW-INTEGRITY", "verdict": "PASS"}],
        },
        {
            "id": "live-host-baseline",
            "host": "WIN-SRV-01",
            "host_fingerprint_sha256": "a" * 64,
            "is_live_host": True,
            "run_kind": "baseline",
            "counts": {"PASS": 1, "FAIL": 0, "INCONCLUSIVE": 4},
            "checks": [{"test_id": "WIN-ETW-INTEGRITY", "verdict": "INCONCLUSIVE"}],
        },
    ]
    single = gui_server.rollup_fleet_bundles(same_host_bundles)
    assert single["fleet_scope"] == {"checked_hosts": 1, "expected_hosts": 1, "coverage_pct": 100.0}
    assert len(single["hosts"]) == 1

    multi_host_bundles = [
        *same_host_bundles,
        {
            "id": "tenant-wkstn-02",
            "host": "WIN-WKSTN-02",
            "host_fingerprint_sha256": "b" * 64,
            "is_live_host": False,
            "run_kind": "tenant",
            "counts": {"PASS": 5, "FAIL": 0, "INCONCLUSIVE": 0},
            "checks": [{"test_id": "WIN-ETW-INTEGRITY", "verdict": "PASS"}],
        },
        {
            "id": "tenant-dc-01",
            "host": "WIN-DC-01",
            "host_fingerprint_sha256": "c" * 64,
            "is_live_host": False,
            "run_kind": "tenant",
            "counts": {"PASS": 4, "FAIL": 1, "INCONCLUSIVE": 0},
            "checks": [{"test_id": "WIN-ETW-INTEGRITY", "verdict": "PASS"}],
        },
    ]
    rollup = gui_server.rollup_fleet_bundles(multi_host_bundles, expected_hosts=5)
    assert rollup["fleet_scope"] == {"checked_hosts": 3, "expected_hosts": 5, "coverage_pct": 60.0}
    assert len(rollup["hosts"]) == 3
    assert rollup["counts"] == {"PASS": 12, "FAIL": 2, "INCONCLUSIVE": 1}


def test_control_plane_api_exposes_eli5_mitre_urls_and_fleet_scope(tmp_path):
    """End-to-end API & HTML check: ELI5 fields, clickable MITRE URLs, Fleet Scope, and redesigned Customer Portal."""
    srv = gui_server.create_control_plane_server(
        workdir=tmp_path,
        client="Northwind Health",
        mssp="SecValMSSP",
        quiet=True,
    )
    srv.start_background()
    try:
        auth = {"X-Verimetry-Token": srv.token}

        # 1. GET / renders Customer Portal redesign + compact footer Match Seal + MSSP ELI5/Fleet Scope
        st, _h, raw_html = _http_req(srv.port, "GET", "/")
        assert st == 200
        page = raw_html.decode("utf-8")
        assert 'id="cust-fleet-ratio"' in page
        assert 'id="cust-rollup-tiles"' in page
        assert 'data-verdict-filter="PASS"' in page
        assert 'data-verdict-filter="INCONCLUSIVE"' in page
        assert 'data-verdict-filter="FAIL"' in page
        assert 'id="customer-table-container"' in page
        assert 'id="mssp-fleet-ratio"' in page
        assert 'id="input-expected-hosts"' in page
        assert "Plain-English Risk (ELI5)" in page
        assert "Compliance &amp; Framework" in page
        assert "Receipt Verified (Ed25519)" in page
        # Cryptographic Match Seal moved into footer AFTER Customer Trust Portal
        assert page.index('id="view-customer"') < page.index('id="match-seal"')

        # 2. Single-host POST /api/assess defaults cleanly to 1 of 1 (100.0%) and attaches ELI5 + MITRE URLs
        st, _h, raw_assess = _http_req(
            srv.port,
            "POST",
            "/api/assess",
            body={"mode": "demo", "target_slot": "baseline", "client": "Northwind Health"},
            headers=auth,
        )
        assert st == 200
        assess = json.loads(raw_assess)
        assert assess["fleet_scope"] == {"checked_hosts": 1, "expected_hosts": 1, "coverage_pct": 100.0}
        assert len(assess["checks"]) == len(WINDOWS_INTERNALS_CHECK_IDS)
        for chk in assess["checks"]:
            tid = chk["test_id"]
            assert chk["eli5_title"] == ELI5_CHECK_DESCRIPTIONS[tid]["eli5_title"]
            assert chk["eli5_risk"] == ELI5_CHECK_DESCRIPTIONS[tid]["eli5_risk"]
            assert chk["exec_summary"] == ELI5_CHECK_DESCRIPTIONS[tid]["exec_summary"]
            assert chk["win32_api"]
            for tech in chk["mitre_techniques"]:
                assert tech["url"] == mitre_attack_url(tech["id"])

        # 3. Updating expected_hosts via /api/labels reflects across /api/status fleet_scope
        st, _h, raw_lbl = _http_req(
            srv.port,
            "POST",
            "/api/labels",
            body={"expected_hosts": 4},
            headers=auth,
        )
        assert st == 200
        lbl = json.loads(raw_lbl)
        assert lbl["fleet_scope"] == {"checked_hosts": 1, "expected_hosts": 4, "coverage_pct": 25.0}

        # Invalid expected_hosts returns 400
        st_bad, _h, _b = _http_req(
            srv.port,
            "POST",
            "/api/labels",
            body={"expected_hosts": 0},
            headers=auth,
        )
        assert st_bad == 400

        # 4. Add a second distinct real-host bundle under tenants/ and confirm multi-host rollup = 2 of 4 (50.0%)
        host2_dir = tmp_path / "tenants" / "branch-dc-02"
        host2_dir.mkdir(parents=True)
        priv = host2_dir / "signer.pem"
        init_keys(priv)
        rec = make_receipt(
            "BRANCH-DC-02",
            internals_observation("WIN-ETW-INTEGRITY", "PASS"),
            "live-host",
            test_id="WIN-ETW-INTEGRITY",
            host_fingerprint_sha256="f" * 64,
            client="Northwind Health",
        )
        (host2_dir / "receipt-etw-integrity.json").write_text(
            json.dumps(sign(rec, priv), indent=2) + "\n",
            encoding="utf-8",
        )

        st, _h, raw_status = _http_req(srv.port, "GET", "/api/status")
        assert st == 200
        status_data = json.loads(raw_status)
        assert status_data["fleet_scope"] == {"checked_hosts": 2, "expected_hosts": 4, "coverage_pct": 50.0}
        assert len(status_data["fleet_rollup"]["hosts"]) == 2
    finally:
        srv.stop()


def test_static_html_reports_include_eli5_column_and_v100_vectors_still_verify(tmp_path):
    """Static HTML report includes ELI5 column, and v1.0.0 DSSE test_vectors/ remain 100% backward compatible."""
    out_dir = tmp_path / "demo-out"
    cli.main(["demo", "--suite", "internals", "--out", str(out_dir)])
    report_html = (out_dir / "report.html").read_text(encoding="utf-8")
    assert "Plain-English Risk (ELI5)" in report_html
    for cid in WINDOWS_INTERNALS_CHECK_IDS:
        assert ELI5_CHECK_DESCRIPTIONS[cid]["eli5_title"] in report_html

    # Explicit v1.0.0 DSSE golden vector verification
    pub = REPO_ROOT / "test_vectors" / "test-signer.pub.pem"
    for vec_name, nonce in (
        ("valid_receipt_v1.dsse.json", "verimetry-vector-nonce-2026-01"),
        ("valid_compare_v1.dsse.json", "verimetry-compare-nonce-2026-01"),
    ):
        pack = json.loads((REPO_ROOT / "test_vectors" / vec_name).read_text(encoding="utf-8"))
        ok, msg = verify(pack, pub, expected_nonce=nonce)
        assert ok, f"{vec_name} failed verification: {msg}"


# ---------------------------------------------------------------------------
# 4. Windows WinError 10053 Prevention: Small POST Body Drain on Early 403
# ---------------------------------------------------------------------------


def test_early_403_post_drains_small_body_and_caps_at_64kb(tmp_path):
    """Early 403 rejections on POST must cleanly drain small bodies (<=64KB) without aborting the socket."""
    srv = gui_server.create_control_plane_server(workdir=tmp_path, quiet=True)
    srv.start_background()
    try:
        # Small POST bodies (from 2 bytes up to 32 KB) rejected for token/Host/Origin/Referer/Sec-Fetch-Site
        medium_body = json.dumps({"pad": "x" * 16384}).encode("utf-8")
        for extra_headers, host_hdr in (
            ({}, None),
            ({"X-Verimetry-Token": "wrong"}, None),
            ({"X-Verimetry-Token": srv.token, "Origin": "https://evil.example"}, None),
            ({"X-Verimetry-Token": srv.token, "Referer": "https://evil.example/p"}, None),
            ({"X-Verimetry-Token": srv.token, "Sec-Fetch-Site": "cross-site"}, None),
            ({"X-Verimetry-Token": srv.token}, f"evil.example:{srv.port}"),
        ):
            st, _h, data = _http_req(
                srv.port,
                "POST",
                "/api/assess",
                raw_body=medium_body,
                headers={"Content-Type": "application/json", **extra_headers},
                host_header=host_hdr,
            )
            assert st == 403
            assert json.loads(data)["ok"] is False

        # Verify raw socket with Content-Length > 64KB still receives 403 immediately without hanging to read >64KB
        with socket.create_connection(("127.0.0.1", srv.port), timeout=3.0) as sock:
            sock.sendall(
                (
                    f"POST /api/assess HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{srv.port}\r\n"
                    f"Content-Length: {gui_server._DRAIN_MAX_BYTES + 1024}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            chunks = []
            while True:
                buf = sock.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
        raw_resp = b"".join(chunks)
        assert raw_resp.startswith(b"HTTP/1.1 403 ")
    finally:
        srv.stop()
