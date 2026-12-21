import http.client
import json
import re
import socket
import sys
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from verimetry import cli, gui, gui_server
from verimetry.core import WINDOWS_INTERNALS_CHECK_IDS, make_receipt
from verimetry.receipts import init_keys, sign
from verimetry.simulate import internals_observation


def _http_request(
    port: int,
    method: str,
    path: str,
    *,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
    host_header: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Low-level HTTP/1.1 request helper allowing custom Host/Origin/Token headers."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        req_headers: dict[str, str] = {}
        if host_header is not None:
            req_headers["Host"] = host_header
        if headers:
            req_headers.update(headers)
        raw_body: bytes | None = None
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw_body, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


@pytest.fixture
def control_plane(tmp_path):
    """Start an isolated localhost ControlPlaneServer and guarantee clean shutdown."""
    srv = gui_server.create_control_plane_server(
        workdir=tmp_path,
        client="Acme Corp",
        mssp="SecValMSSP",
        quiet=True,
    )
    srv.start_background()
    try:
        yield srv
    finally:
        srv.stop()


def test_server_binds_strictly_localhost_ephemeral_port_and_shuts_down(tmp_path):
    """Server must bind strictly to 127.0.0.1 on an ephemeral port and close socket cleanly on stop()."""
    srv = gui_server.create_control_plane_server(workdir=tmp_path, quiet=True)
    assert srv.host == "127.0.0.1"
    assert isinstance(srv.port, int) and srv.port > 0
    assert srv.url == f"http://127.0.0.1:{srv.port}/"
    assert len(srv.token) >= 32

    srv.start_background()
    status, _hdrs, _data = _http_request(srv.port, "GET", "/api/status")
    assert status == 200

    bound_port = srv.port
    srv.stop()

    # Confirm socket is closed after shutdown
    with pytest.raises(OSError):
        with socket.create_connection(("127.0.0.1", bound_port), timeout=1.0):
            pass


def test_post_endpoints_reject_missing_or_invalid_token_and_bad_host(control_plane):
    """All POST endpoints must reject missing/invalid X-Verimetry-Token and non-localhost Host with 403."""
    port = control_plane.port
    token = control_plane.token

    # 1. Missing token -> 403 on every POST endpoint
    for endpoint in ("/api/assess", "/api/compare", "/api/verify", "/api/relaunch-elevated", "/api/labels"):
        status, _hdrs, body = _http_request(port, "POST", endpoint, body={})
        assert status == 403, f"{endpoint} allowed missing token"
        assert "X-Verimetry-Token" in json.loads(body)["error"]

    # 2. Wrong token -> 403
    status, _hdrs, _body = _http_request(
        port,
        "POST",
        "/api/assess",
        body={"mode": "demo"},
        headers={"X-Verimetry-Token": "wrong-token-value"},
    )
    assert status == 403

    # 3. Non-localhost Host header rejected with 403 on GET and POST (DNS rebinding guard)
    for bad_host in ("evil.example.com", f"evil.example.com:{port}", "127.0.0.1.evil.com", "127.0.0.1:9999"):
        st_get, _h, b_get = _http_request(port, "GET", "/", host_header=bad_host)
        assert st_get == 403, f"GET allowed bad Host {bad_host!r}"
        assert "Host" in json.loads(b_get)["error"]

        st_post, _h, _b = _http_request(
            port,
            "POST",
            "/api/verify",
            body={},
            headers={"X-Verimetry-Token": token},
            host_header=bad_host,
        )
        assert st_post == 403, f"POST allowed bad Host {bad_host!r}"

    # 4. Cross-origin Origin header rejected with 403 even if token were known
    st_origin, _h, _b = _http_request(
        port,
        "POST",
        "/api/labels",
        body={"client": "X"},
        headers={"X-Verimetry-Token": token, "Origin": "https://attacker.example"},
    )
    assert st_origin == 403


def test_get_root_returns_both_portals_and_zero_external_cdn_links(control_plane):
    """GET / must return 200 with both MSSP and Customer views, Match Seal, print CSS, and zero external CDNs."""
    req = Request(control_plane.url)
    with urlopen(req, timeout=5) as resp:
        assert resp.status == 200
        html = resp.read().decode("utf-8")
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "default-src 'none'" in csp
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert "no-store" in resp.headers.get("Cache-Control", "")

    # Both perspectives + Tamper-Proof Verification Seal + MSSP Match Seal + 1-page PDF print CSS
    assert 'id="view-mssp"' in html
    assert 'id="view-customer"' in html
    assert "MSSP Multi-Tenant Command" in html
    assert "Customer Trust Portal" in html
    assert "Cryptographic Match Seal" in html
    assert "Tamper-Proof Verification Seal" in html
    assert "Devices Verified" in html
    assert "Visibility Progress" in html
    assert "Verified &amp; Recording" in html
    assert "Verified & Recording" in html
    assert "Verified Telemetry Portal for" in html
    assert "Export for Board / Underwriter (PDF)" in html
    assert "Verify Offline / Simulate 1-Byte Tamper" in html
    assert "Inspect &amp; Simulate 1-Byte Tamper" in html
    assert "@media print" in html
    assert "print-color-adjust: exact !important;" in html
    assert "#0B0F17" in html

    # Customer Trust Portal HTML + Topbar must not leak developer/UAC plumbing or Agile/math jargon
    topbar_m = re.search(r'<header class="topbar">.*?</header>', html, re.DOTALL)
    assert topbar_m is not None
    cust_start = html.index('<section id="view-customer"')
    cust_end = html.index('<footer class="print-crypto-footer">')
    customer_visible_html = topbar_m.group(0) + html[cust_start:cust_end]

    for banned_in_customer in (
        "Copy Issue #1 Summary",
        "Elapsed Δt",
        "Elapsed &Delta;t",
        "Blind Burn-Down",
        "Standard User (Non-Elevated)",
        "Administrator (Elevated)",
        "Relaunch Elevated",
    ):
        assert banned_in_customer not in customer_visible_html, (
            f"Forbidden string {banned_in_customer!r} leaked into Customer Trust Portal HTML"
        )

    # MSSP Command view retains Issue #1 copy button and uses reframed verification labels
    mssp_html = html[html.index('<section id="view-mssp"') : cust_start]
    assert "Copy Issue #1 Summary" in mssp_html
    assert "Limited Mode (Admin Required)" in mssp_html
    assert "Run Full Verification (UAC)" in mssp_html

    # Strictly offline / air-gapped: zero external CDN scripts, stylesheets, fonts, or @import rules
    assert not re.search(r"<script[^>]+src=", html, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=", html, re.IGNORECASE)
    assert "@import" not in html.lower()
    for forbidden in ("cdn.", "cdnjs.", "jsdelivr.net", "unpkg.com", "fonts.googleapis.com", "fonts.gstatic.com"):
        assert forbidden not in html.lower(), f"External CDN reference found: {forbidden}"


def test_api_assess_compare_and_verify_valid_and_in_memory_tamper(control_plane, tmp_path):
    """End-to-end /api/status, /api/assess, /api/compare, and /api/verify (VALID vs REJECTED on 1-byte tamper)."""
    port = control_plane.port
    auth = {"X-Verimetry-Token": control_plane.token}

    # 1. GET /api/status on fresh workspace
    st, _h, raw = _http_request(port, "GET", "/api/status")
    assert st == 200
    status_data = json.loads(raw)
    assert status_data["ok"] is True
    assert "is_admin" in status_data["host"]
    assert status_data["labels"]["mssp"] == "SecValMSSP"
    assert status_data["labels"]["client"] == "Acme Corp"
    assert status_data["can_compare"] is False

    # 2. POST /api/assess (baseline) -> signs DSSE receipts locally and returns hashes + compliance crosswalk
    st, _h, raw = _http_request(
        port,
        "POST",
        "/api/assess",
        body={"mode": "demo", "target_slot": "baseline", "mssp": "SecValMSSP", "client": "Acme Corp"},
        headers=auth,
    )
    assert st == 200
    assess_res = json.loads(raw)
    assert assess_res["ok"] is True
    assert len(assess_res["checks"]) == len(WINDOWS_INTERNALS_CHECK_IDS)
    assert len(assess_res["receipt_sha256"]) == 64
    assert len(assess_res["pubkey_fingerprint"]) == 64
    rec_path = Path(assess_res["receipt_path"])
    pub_path = Path(assess_res["public_key_path"])
    assert rec_path.exists()
    assert pub_path.exists()
    original_disk_bytes = rec_path.read_bytes()

    # Every check has MITRE + PCI-DSS 4.0.1 + remediation/inconclusive guidance
    first_chk = assess_res["checks"][0]
    assert first_chk["mitre_techniques"]
    assert any("PCI-DSS 4.0.1: 10.2" in r for r in first_chk["pci_dss_refs"])
    assert first_chk["remediation"]["cmd"]
    assert first_chk["remediation"]["why_inconclusive"]

    # 3. POST /api/verify on intact receipt -> VALID
    st, _h, raw = _http_request(
        port,
        "POST",
        "/api/verify",
        body={"receipt_path": str(rec_path), "public_key_path": str(pub_path), "tamper_one_byte": False},
        headers=auth,
    )
    assert st == 200
    ver_ok = json.loads(raw)
    assert ver_ok["ok"] is True
    assert ver_ok["valid"] is True
    assert ver_ok["status"] == "VALID"
    assert ver_ok["receipt_sha256"] == assess_res["receipt_sha256"]
    assert ver_ok["pubkey_fingerprint"] == assess_res["pubkey_fingerprint"]

    # 4. POST /api/verify with tamper_one_byte=True -> REJECTED without mutating disk file
    st, _h, raw = _http_request(
        port,
        "POST",
        "/api/verify",
        body={"receipt_path": str(rec_path), "public_key_path": str(pub_path), "tamper_one_byte": True},
        headers=auth,
    )
    assert st == 200
    ver_bad = json.loads(raw)
    assert ver_bad["ok"] is True
    assert ver_bad["valid"] is False
    assert ver_bad["status"] == "REJECTED"
    assert ver_bad["tamper_simulated"] is True
    assert ver_bad["disk_modified"] is False
    assert ver_bad["tampered_sha256"] != ver_bad["original_sha256"]
    assert "InvalidSignature" in ver_bad["message"]
    assert rec_path.read_bytes() == original_disk_bytes

    # 5. Run elevated slot + POST /api/compare -> signed DSSE delta receipt
    st, _h, raw = _http_request(
        port,
        "POST",
        "/api/assess",
        body={"mode": "demo", "target_slot": "elevated", "mssp": "SecValMSSP", "client": "Acme Corp"},
        headers=auth,
    )
    assert st == 200

    st, _h, raw = _http_request(
        port,
        "POST",
        "/api/compare",
        body={"mssp": "SecValMSSP", "client": "Acme Corp"},
        headers=auth,
    )
    assert st == 200
    cmp_res = json.loads(raw)
    assert cmp_res["ok"] is True
    assert len(cmp_res["receipt_sha256"]) == 64
    assert len(cmp_res["pubkey_fingerprint"]) == 64
    assert len(cmp_res["transitions"]) == len(WINDOWS_INTERNALS_CHECK_IDS)
    assert Path(cmp_res["receipt_path"]).exists()

    # Verify the signed comparison receipt via /api/verify (both VALID and tamper REJECTED)
    st, _h, raw = _http_request(
        port,
        "POST",
        "/api/verify",
        body={"receipt_path": cmp_res["receipt_path"], "tamper_one_byte": False},
        headers=auth,
    )
    assert st == 200 and json.loads(raw)["status"] == "VALID"

    st, _h, raw = _http_request(
        port,
        "POST",
        "/api/verify",
        body={"receipt_path": cmp_res["receipt_path"], "tamper_one_byte": True},
        headers=auth,
    )
    assert st == 200 and json.loads(raw)["status"] == "REJECTED"


def test_api_relaunch_elevated_and_cli_no_browser_wiring(control_plane, monkeypatch):
    """POST /api/relaunch-elevated delegates to UAC helper and CLI --no-browser forwards cleanly."""
    uac_calls = []
    monkeypatch.setattr(gui.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        gui.ctypes,
        "windll",
        SimpleNamespace(shell32=SimpleNamespace(ShellExecuteW=lambda *a: (uac_calls.append(a), 42)[1])),
        raising=False,
    )

    st, _h, raw = _http_request(
        control_plane.port,
        "POST",
        "/api/relaunch-elevated",
        body={"mssp": "SecValMSSP", "client": "Northwind Bank"},
        headers={"X-Verimetry-Token": control_plane.token},
    )
    assert st == 200
    res = json.loads(raw)
    assert res["ok"] is True and res["launched"] is True
    assert len(uac_calls) == 1
    assert uac_calls[0][1] == "runas"
    assert "--client" in uac_calls[0][3] and "Northwind Bank" in uac_calls[0][3]
    assert "--mssp" in uac_calls[0][3] and "SecValMSSP" in uac_calls[0][3]

    # Verify CLI `python -m verimetry gui --no-browser --mssp ... --client ...` forwards open_browser=False
    launched_args = {}

    def _fake_launch_web_gui(workdir=None, client=None, mssp=None, open_browser=True):
        launched_args.update(
            workdir=workdir,
            client=client,
            mssp=mssp,
            open_browser=open_browser,
        )
        return 0

    monkeypatch.setattr(gui_server, "launch_web_gui", _fake_launch_web_gui)
    with pytest.raises(SystemExit) as exc:
        cli.main(["gui", "--workdir", str(control_plane.workdir), "--client", "Globex", "--mssp", "MSSP-One", "--no-browser"])
    assert exc.value.code == 0
    assert launched_args == {
        "workdir": str(control_plane.workdir),
        "client": "Globex",
        "mssp": "MSSP-One",
        "open_browser": False,
    }


def test_verify_external_signed_receipt_direct(control_plane, tmp_path):
    """POST /api/verify must return VALID on a standalone signed receipt and REJECTED with tamper_one_byte=true."""
    priv = tmp_path / "ext-key.pem"
    pub = init_keys(priv)
    rec = make_receipt("WIN-HOST-01", internals_observation("WIN-ETW-INTEGRITY", "PASS"), "synthetic", test_id="WIN-ETW-INTEGRITY")
    signed = sign(rec, priv)
    rec_file = tmp_path / "receipt-standalone.json"
    rec_file.write_text(json.dumps(signed, indent=2) + "\n", encoding="utf-8")

    auth = {"X-Verimetry-Token": control_plane.token}
    st_ok, _h, raw_ok = _http_request(
        control_plane.port,
        "POST",
        "/api/verify",
        body={"receipt_path": str(rec_file), "public_key_path": str(pub)},
        headers=auth,
    )
    assert st_ok == 200
    assert json.loads(raw_ok)["status"] == "VALID"

    st_bad, _h, raw_bad = _http_request(
        control_plane.port,
        "POST",
        "/api/verify",
        body={"receipt_path": str(rec_file), "public_key_path": str(pub), "tamper_one_byte": True},
        headers=auth,
    )
    assert st_bad == 200
    assert json.loads(raw_bad)["status"] == "REJECTED"
