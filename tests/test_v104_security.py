"""Adversarial Court security, evasion, XSS, compliance, and DSSE regression tests for v1.0.4."""
from __future__ import annotations

import base64
import copy
import hmac
import html
import http.client
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from types import SimpleNamespace

import pytest

from verimetry import gui, gui_server, windows
from verimetry.core import (
    DSSE_COMPARE_PAYLOAD_TYPE,
    DSSE_RECEIPT_PAYLOAD_TYPE,
    decide_detailed,
    make_receipt,
)
from verimetry.mappings import CHECK_MAPPINGS, COMPARISON_DRIFT_CONTEXT, COMPLIANCE_SCOPE_NOTE
from verimetry.receipts import init_keys, sign, verify
from verimetry.report import build_comparison_report, build_report
from verimetry.simulate import internals_observation

REPO_ROOT = Path(__file__).resolve().parents[1]
ALL_POST_ENDPOINTS = (
    "/api/assess",
    "/api/compare",
    "/api/verify",
    "/api/relaunch-elevated",
    "/api/labels",
    "/api/issue-summary",
)


def _raw_http_send(port: int, raw_request: bytes) -> tuple[int, dict[str, str], bytes]:
    """Send raw HTTP/1.1 bytes over loopback to test missing/duplicate/malformed headers."""
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.sendall(raw_request)
        chunks: list[bytes] = []
        while True:
            buf = sock.recv(65536)
            if not buf:
                break
            chunks.append(buf)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status_code = int(lines[0].split(" ", 2)[1])
    headers: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_code, headers, body


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    body: dict | None = None,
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
def sec_server(tmp_path):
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


# ---------------------------------------------------------------------------
# 1. Localhost Security: Host / DNS Rebinding / Duplicate / Malformed Headers
# ---------------------------------------------------------------------------


def test_host_header_rejects_missing_portless_duplicate_rebind_and_unicode(sec_server):
    """Reject missing, portless, mismatched-port, duplicate, rebinding, and Latin-1 superscript Host headers."""
    port = sec_server.port
    token = sec_server.token

    # Missing Host header on GET and POST -> 403
    st_get, _h, _b = _raw_http_send(port, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n")
    assert st_get == 403

    st_post, _h, _b = _raw_http_send(
        port,
        (
            f"POST /api/assess HTTP/1.1\r\n"
            f"X-Verimetry-Token: {token}\r\n"
            f"Content-Length: 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("ascii"),
    )
    assert st_post == 403

    # Duplicate Host header smuggling -> 403
    st_dup, _h, _b = _raw_http_send(
        port,
        (
            f"GET /api/status HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Host: attacker.example\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii"),
    )
    assert st_dup == 403

    # Latin-1 superscript digit in port (127.0.0.1:\xb2) must return 403, never 500 crash
    st_uni, _h, _b = _raw_http_send(
        port,
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1:\xb2\r\nConnection: close\r\n\r\n",
    )
    assert st_uni == 403

    # Portless localhost/127.0.0.1 on non-80 ephemeral port + DNS rebinding hosts -> 403
    bad_hosts = (
        "127.0.0.1",
        "localhost",
        f"evil.example:{port}",
        f"127.0.0.1.evil.example:{port}",
        f"localhost.evil.example:{port}",
        "127.0.0.1:9999",
        f"[::1]:{port}",
        f"user@127.0.0.1:{port}",
    )
    for bad in bad_hosts:
        st_g, _h, _b = _http_req(port, "GET", "/", host_header=bad)
        assert st_g == 403, f"GET / accepted bad Host {bad!r}"
        st_p, _h, _b = _http_req(
            port,
            "POST",
            "/api/assess",
            body={"mode": "demo"},
            headers={"X-Verimetry-Token": token},
            host_header=bad,
        )
        assert st_p == 403, f"POST /api/assess accepted bad Host {bad!r}"


# ---------------------------------------------------------------------------
# 2. Localhost Security: CSRF (Origin, Referer, Sec-Fetch-Site)
# ---------------------------------------------------------------------------


def test_csrf_origin_referer_and_fetch_site_rejected(sec_server):
    """Cross-origin Origin, empty/null/userinfo/duplicate Origin, cross-site Sec-Fetch-Site, and cross-origin Referer -> 403."""
    port = sec_server.port
    token = sec_server.token

    bad_origins = (
        "https://attacker.example",
        "http://evil.local",
        "http://127.0.0.1:9999",
        "null",
        "",
        f"http://evil@127.0.0.1:{port}",
        f"http://127.0.0.1:{port}/",
        f"https://127.0.0.1:{port}",
    )
    for bad_origin in bad_origins:
        # Rejected on GET / and GET /api/status
        st_g, _h, _b = _http_req(port, "GET", "/api/status", headers={"Origin": bad_origin})
        assert st_g == 403, f"GET /api/status accepted Origin {bad_origin!r}"
        st_root, _h, _b = _http_req(port, "GET", "/", headers={"Origin": bad_origin})
        assert st_root == 403, f"GET / accepted Origin {bad_origin!r}"
        # Rejected on sensitive POST endpoints even with valid token
        for ep in ("/api/assess", "/api/compare", "/api/relaunch-elevated"):
            st_p, _h, _b = _http_req(
                port,
                "POST",
                ep,
                body={},
                headers={"X-Verimetry-Token": token, "Origin": bad_origin},
            )
            assert st_p == 403, f"POST {ep} accepted Origin {bad_origin!r}"

    # Duplicate Origin headers -> 403
    st_dup_orig, _h, _b = _raw_http_send(
        port,
        (
            f"POST /api/labels HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Origin: http://127.0.0.1:{port}\r\n"
            f"Origin: https://evil.example\r\n"
            f"X-Verimetry-Token: {token}\r\n"
            f"Content-Length: 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("ascii"),
    )
    assert st_dup_orig == 403

    # Cross-site and cross-port same-site Sec-Fetch-Site rejected on /api/*
    for bad_site in ("cross-site", "same-site"):
        st_gs, _h, _b = _http_req(port, "GET", "/api/status", headers={"Sec-Fetch-Site": bad_site})
        assert st_gs == 403, f"GET /api/status accepted Sec-Fetch-Site: {bad_site}"
        st_ps, _h, _b = _http_req(
            port,
            "POST",
            "/api/assess",
            body={"mode": "demo"},
            headers={"X-Verimetry-Token": token, "Sec-Fetch-Site": bad_site},
        )
        assert st_ps == 403, f"POST /api/assess accepted Sec-Fetch-Site: {bad_site}"

    # Cross-origin Referer rejected on POST
    for bad_ref in ("https://attacker.example/exploit.html", "http://127.0.0.1:9999/page", ""):
        st_ref, _h, _b = _http_req(
            port,
            "POST",
            "/api/labels",
            body={"client": "X"},
            headers={"X-Verimetry-Token": token, "Referer": bad_ref},
        )
        assert st_ref == 403, f"POST /api/labels accepted Referer {bad_ref!r}"

    # Exact same-origin Origin + Referer + Sec-Fetch-Site + valid token succeeds
    st_ok, _h, _b = _http_req(
        port,
        "POST",
        "/api/labels",
        body={"client": "Acme Corp"},
        headers={
            "X-Verimetry-Token": token,
            "Origin": f"http://127.0.0.1:{port}",
            "Referer": f"http://127.0.0.1:{port}/",
            "Sec-Fetch-Site": "same-origin",
        },
    )
    assert st_ok == 200


# ---------------------------------------------------------------------------
# 3. Localhost Security: Constant-Time Token Auth on ALL POST Endpoints
# ---------------------------------------------------------------------------


def test_all_post_endpoints_require_constant_time_session_token(sec_server, monkeypatch):
    """Every POST endpoint must enforce X-Verimetry-Token with hmac.compare_digest and reject smuggling."""
    port = sec_server.port
    token = sec_server.token

    digest_calls: list[tuple[bytes, bytes]] = []
    real_compare = hmac.compare_digest

    def _spy_compare(a, b):
        digest_calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(gui_server.hmac, "compare_digest", _spy_compare)

    for endpoint in ALL_POST_ENDPOINTS:
        # Missing token -> 403
        st_miss, _h, b_miss = _http_req(port, "POST", endpoint, body={})
        assert st_miss == 403, f"{endpoint} allowed missing token"
        assert "X-Verimetry-Token" in json.loads(b_miss)["error"]

        # Empty token -> 403
        st_empty, _h, _b = _http_req(port, "POST", endpoint, body={}, headers={"X-Verimetry-Token": ""})
        assert st_empty == 403, f"{endpoint} allowed empty token"

        # Invalid token -> 403
        st_bad, _h, _b = _http_req(port, "POST", endpoint, body={}, headers={"X-Verimetry-Token": "bad-token"})
        assert st_bad == 403, f"{endpoint} allowed wrong token"

        # Duplicate token header (one valid, one bogus) -> 403
        st_dup, _h, _b = _raw_http_send(
            port,
            (
                f"POST {endpoint} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"X-Verimetry-Token: {token}\r\n"
                f"X-Verimetry-Token: bogus\r\n"
                f"Content-Length: 2\r\n"
                f"Connection: close\r\n\r\n{{}}"
            ).encode("ascii"),
        )
        assert st_dup == 403, f"{endpoint} allowed duplicate X-Verimetry-Token"

    # Confirm hmac.compare_digest was called for token validation
    assert len(digest_calls) >= len(ALL_POST_ENDPOINTS) * 2

    # Transfer-Encoding and duplicate Content-Length rejected with 400
    st_te, _h, _b = _raw_http_send(
        port,
        (
            f"POST /api/labels HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"X-Verimetry-Token: {token}\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: close\r\n\r\n0\r\n\r\n"
        ).encode("ascii"),
    )
    assert st_te == 400

    st_cl, _h, _b = _raw_http_send(
        port,
        (
            f"POST /api/labels HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"X-Verimetry-Token: {token}\r\n"
            f"Content-Length: 2\r\n"
            f"Content-Length: 2\r\n"
            f"Connection: close\r\n\r\n{{}}"
        ).encode("ascii"),
    )
    assert st_cl == 400


# ---------------------------------------------------------------------------
# 4. Path Traversal Rejection & Honest Seal on Tampered Workspace Receipts
# ---------------------------------------------------------------------------


def test_path_traversal_blocked_and_tampered_receipt_not_marked_valid(tmp_path):
    """API endpoints must confine paths to workdir, and tampered workspace receipts must fail signature_verified."""
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()

    outside_json = outside / "secret.json"
    outside_json.write_text('{"secret": true}\n', encoding="utf-8")
    outside_pem = outside / "outside.pub.pem"
    outside_pem.write_text("not-a-key\n", encoding="utf-8")

    srv = gui_server.create_control_plane_server(workdir=workspace, quiet=True)
    srv.start_background()
    try:
        auth = {"X-Verimetry-Token": srv.token}

        # Escape via relative ../ and absolute paths on /api/verify -> 403
        for bad_path in (str(outside_json), "../outside/secret.json"):
            st, _h, _b = _http_req(srv.port, "POST", "/api/verify", body={"receipt_path": bad_path}, headers=auth)
            assert st == 403, f"/api/verify accepted out-of-workspace receipt_path {bad_path!r}"

        # Create a legitimate baseline run inside workspace
        st, _h, raw = _http_req(
            srv.port,
            "POST",
            "/api/assess",
            body={"mode": "demo", "target_slot": "baseline"},
            headers=auth,
        )
        assert st == 200
        assess_data = json.loads(raw)
        rec_file = Path(assess_data["receipt_path"])

        # Escape via public_key_path -> 403
        st_pub, _h, _b = _http_req(
            srv.port,
            "POST",
            "/api/verify",
            body={"receipt_path": str(rec_file), "public_key_path": str(outside_pem)},
            headers=auth,
        )
        assert st_pub == 403

        # Escape via /api/compare before_dir / after_dir -> 403
        st_cmp_b, _h, _b = _http_req(
            srv.port,
            "POST",
            "/api/compare",
            body={"before_dir": str(outside), "after_dir": "evidence"},
            headers=auth,
        )
        assert st_cmp_b == 403
        st_cmp_a, _h, _b = _http_req(
            srv.port,
            "POST",
            "/api/compare",
            body={"before_dir": "evidence", "after_dir": "../outside"},
            headers=auth,
        )
        assert st_cmp_a == 403

        # Intact workspace receipts report signature_verified=True
        st_ok, _h, raw_ok = _http_req(srv.port, "GET", "/api/status")
        assert st_ok == 200
        status_ok = json.loads(raw_ok)
        assert status_ok["active_run"]["signature_verified"] is True

        # Case A: Forge a valid-JSON verdict inside signed receipt (FAIL -> PASS) -> signature_verified=False
        original_bytes = rec_file.read_bytes()
        env = json.loads(original_bytes.decode("utf-8"))
        rec_obj = json.loads(base64.b64decode(env["payload"]).decode("utf-8"))
        rec_obj["verdict"] = "FAIL" if rec_obj["verdict"] == "PASS" else "PASS"
        env_forged = dict(env)
        env_forged["payload"] = base64.b64encode(json.dumps(rec_obj).encode("utf-8")).decode("ascii")
        rec_file.write_text(json.dumps(env_forged, indent=2) + "\n", encoding="utf-8")

        st_forged, _h, raw_forged = _http_req(srv.port, "GET", "/api/status")
        assert st_forged == 200
        status_forged = json.loads(raw_forged)
        assert status_forged["active_run"]["signature_verified"] is False

        # Case B: Flip 1 byte in signed payload (corrupt JSON) -> must NOT silently drop and return True
        payload_bytes = bytearray(base64.b64decode(env["payload"]))
        payload_bytes[len(payload_bytes) // 2] ^= 0x01
        env_corrupt = dict(env)
        env_corrupt["payload"] = base64.b64encode(bytes(payload_bytes)).decode("ascii")
        rec_file.write_text(json.dumps(env_corrupt, indent=2) + "\n", encoding="utf-8")

        st_tampered, _h, raw_tampered = _http_req(srv.port, "GET", "/api/status")
        assert st_tampered == 200
        status_bad = json.loads(raw_tampered)
        assert status_bad["active_run"]["signature_verified"] is False
    finally:
        srv.stop()


# ---------------------------------------------------------------------------
# 5. XSS / Injection Escaping & Strict Nonce CSP
# ---------------------------------------------------------------------------


def test_xss_escaped_in_control_plane_portal_and_static_html_reports(tmp_path, monkeypatch):
    """XSS payloads in --client, --mssp, and crafted receipt fields must be strictly escaped and CSP nonce-gated."""
    xss_client = 'Acme <!--<script>alert(1)</script><img src=x onerror="alert(2)">'
    xss_mssp = '</script><script>alert(3)</script>" onmouseover="alert(4)'

    srv = gui_server.create_control_plane_server(
        workdir=tmp_path,
        client=xss_client,
        mssp=xss_mssp,
        quiet=True,
    )
    srv.start_background()
    try:
        st, hdrs, raw = _http_req(srv.port, "GET", "/")
        assert st == 200
        page = raw.decode("utf-8")

        # Strict nonce-based script CSP with zero 'unsafe-inline' scripts
        csp = hdrs.get("content-security-policy", "")
        assert "default-src 'none'" in csp
        assert "script-src 'nonce-" in csp
        assert "script-src 'unsafe-inline'" not in csp
        assert "object-src 'none'" in csp
        assert "form-action 'none'" in csp

        nonce_match = re.search(r"script-src 'nonce-([^']+)'", csp)
        assert nonce_match is not None
        assert f'<script nonce="{nonce_match.group(1)}">' in page

        # Zero inline event handler attributes anywhere on clean rendered DOM
        clean_html = gui_server.render_control_plane_html("tok-clean", "SecValMSSP", "Acme Corp")
        assert not re.search(r"\bon(?:click|input|change|error|load|mouseover)\s*=", clean_html, re.IGNORECASE)

        # Zero unescaped XSS payloads anywhere in HTML or <script> tag
        assert "<script>alert" not in page
        assert "<!--<script>" not in page
        assert "<img src=x" not in page
        assert 'onmouseover="alert' not in page
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
        assert "&quot; onmouseover=&quot;alert(4)" in page
        assert "\\u003c!--\\u003cscript\\u003e" in page

        # Verify inline JS still parses cleanly under Node when XSS strings are injected
        script_m = re.search(r"<script[^>]*>(.*?)</script>", page, re.DOTALL)
        assert script_m is not None
        node_check = subprocess.run(
            ["node", "--check"],
            input=script_m.group(1),
            text=True,
            encoding="utf-8",
            capture_output=True,
        )
        assert node_check.returncode == 0, node_check.stderr
    finally:
        srv.stop()

    # Crafted unverified receipt fields in build_report & build_comparison_report must not inject HTML/JS
    priv = tmp_path / "k.pem"
    init_keys(priv)
    rec = make_receipt(
        "HOST-<script>alert(5)</script>",
        internals_observation("WIN-ETW-INTEGRITY", "PASS"),
        "synthetic",
        test_id="WIN-ETW-INTEGRITY",
        client=xss_client,
    )
    crafted = copy.deepcopy(rec)
    crafted["verdict"] = '"><img src=x onerror=alert(6)>'
    crafted["mitre_attack"] = {
        "tactic": "<script>alert(7)</script>",
        "techniques": [{"id": "../../evil", "name": "<img src=x onerror=alert(8)>"}],
    }
    crafted_env = {
        "payloadType": DSSE_RECEIPT_PAYLOAD_TYPE,
        "payload": base64.b64encode(json.dumps(crafted).encode("utf-8")).decode("ascii"),
        "signatures": [{"keyid": "0" * 64, "sig": "AAAA"}],
    }
    rep_path = tmp_path / "crafted-report.html"
    build_report([crafted_env], rep_path, client=xss_client)
    rep_html = rep_path.read_text(encoding="utf-8")
    assert "<script>alert" not in rep_html
    assert "<img src=x onerror=alert" not in rep_html
    assert "../../evil" not in rep_html
    assert '<article class="card inconclusive">' in rep_html

    # Crafted comparison receipt with XSS in after_verdict and metrics fields
    cmp_rec = {
        "schema": "urn:verimetry:schema:receipt:v1",
        "receipt_id": "cmp-xss",
        "created_at": "2026-12-04T00:00:00+00:00",
        "test": {"id": "WIN-ASSURANCE-COMPARE", "rule_version": "assurance-compare-v1"},
        "target": {"host": "H1", "client": xss_client},
        "verdict": '"><script>alert(9)</script>',
        "reason_codes": [],
        "rationale": "ok",
        "observation": {
            "before_directory": "b",
            "after_directory": "a",
            "metrics": {
                "total_checks": 1,
                "before_pass_count": "<img src=x onerror=alert(10)>",
                "after_pass_count": 1,
                "elapsed_seconds": "<script>alert(11)</script>",
            },
            "transitions": [
                {
                    "test_id": "WIN-ETW-INTEGRITY",
                    "title": "ETW",
                    "before_verdict": '"><script>alert(12)</script>',
                    "after_verdict": '"><script>alert(13)</script>',
                    "transition_class": "persistent_fail",
                }
            ],
        },
    }
    cmp_env = {
        "payloadType": DSSE_COMPARE_PAYLOAD_TYPE,
        "payload": base64.b64encode(json.dumps(cmp_rec).encode("utf-8")).decode("ascii"),
        "signatures": [{"keyid": "0" * 64, "sig": "AAAA"}],
    }
    cmp_html_path = tmp_path / "crafted-compare.html"
    build_comparison_report(cmp_env, cmp_html_path, client=xss_client)
    cmp_html = cmp_html_path.read_text(encoding="utf-8")
    assert "<script>alert" not in cmp_html
    assert "<img src=x onerror=alert" not in cmp_html
    assert '<article class="card inconclusive">' in cmp_html

    # UAC relaunch uses --client=value form so leading '-' cannot be misinterpreted as CLI flag
    uac_calls = []
    monkeypatch.setattr(gui.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        gui.ctypes,
        "windll",
        SimpleNamespace(shell32=SimpleNamespace(ShellExecuteW=lambda *a: (uac_calls.append(a), 42)[1])),
        raising=False,
    )
    ok_uac, _msg = gui.relaunch_as_admin(workdir=tmp_path, client="--no-browser", mssp="-h")
    assert ok_uac
    assert "--client=--no-browser" in uac_calls[0][3]
    assert "--mssp=-h" in uac_calls[0][3]


# ---------------------------------------------------------------------------
# 6. False PASS / Evasion Resistance (Locale, Non-Elevated, Missing Subcategory)
# ---------------------------------------------------------------------------


def test_non_elevated_non_english_and_malformed_audit_never_false_pass(monkeypatch):
    """Non-elevated errors, non-English 6-col CSVs, mismatched GUIDs, and invalid bitmasks must never yield PASS."""
    # Contradictory, out-of-range, negative, or boolean bitmasks -> 'unknown' (never 'enabled')
    for bad_mask in (0x5, 0x7, 0xFF, -1, 1025, True, False):
        status, _note = windows.decode_audit_bitmask(bad_mask)  # type: ignore[arg-type]
        assert status == "unknown", f"decode_audit_bitmask({bad_mask!r}) returned {status!r}"

    monkeypatch.setattr(windows, "_query_audit_subcategory_win32", lambda guid, label="": None)

    # Non-English 6-column CSV without numeric Setting Value column -> 'unknown' (INCONCLUSIVE)
    german_6col = (
        "Computername,Richtlinienziel,Unterkategorie,Unterkategorie-GUID,Einschlusseinstellung,Ausschlusseinstellung\n"
        "DE-HOST,System,Prozesserstellung,{0cce922b-69ae-11d9-bed3-505054503030},Erfolgreich,\n"
    )
    monkeypatch.setattr(windows, "_run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=german_6col, stderr=""))
    assert windows.read_audit_subcategory(windows.PROCESS_CREATION_GUID)[0] == "unknown"

    # Mismatched subcategory GUID row (even with Setting Value = 1) -> 'unknown'
    wrong_guid_csv = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\n"
        "HOST,System,Other Subcategory,{00000000-0000-0000-0000-000000000000},Success,,1\n"
    )
    monkeypatch.setattr(windows, "_run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=wrong_guid_csv, stderr=""))
    assert windows.read_audit_subcategory(windows.PROCESS_CREATION_GUID)[0] == "unknown"

    # Loose substring "No Success" must never match as 'enabled'
    no_success_csv = (
        "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting\n"
        "HOST,System,Process Creation,{0cce922b-69ae-11d9-bed3-505054503030},No Success\n"
    )
    monkeypatch.setattr(windows, "_run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=no_success_csv, stderr=""))
    assert windows.read_audit_subcategory(windows.PROCESS_CREATION_GUID)[0] == "unknown"

    # Non-elevated / missing audit subcategory observations must always gate as INCONCLUSIVE (never PASS)
    non_elevated_cases = (
        ("WIN-4688-CANARY", {"canary_completed": True, "query_status": "ok", "audit_policy": "unknown", "matching_event": True}),
        ("WIN-ETW-INTEGRITY", {"etw_query_status": "access_denied", "marker_emitted": True, "log_query_status": "ok", "etw_sessions": {"EventLog-System": True, "DiagTrack-Listener": True}, "marker_observed": True}),
        ("WIN-KERNEL-PPL-HVCI", {"device_guard_status": "access_denied", "lsa_registry_status": "ok", "ci_log_query_status": "ok", "vbs_running": True, "hvci_running": True, "run_as_ppl_enabled": True, "ci_log_enabled": True, "ci_log_readable": True}),
        ("WIN-XPROC-HANDLE", {"canary_completed": True, "handle_opened": True, "query_status": "ok", "handle_audit_policy": "unknown", "handle_event_matched": True}),
        ("WIN-LSA-SSP-AUDIT", {"registry_query_status": "ok", "sacl_query_status": "access_denied", "audit_registry_policy": "enabled", "sacl_present": True}),
        ("WIN-CMDLINE-WMI", {"canary_completed": True, "wmi_query_completed": True, "security_query_status": "ok", "wmi_log_query_status": "ok", "audit_policy": "unknown", "matching_event": True, "cmdline_matched": True, "wmi_log_enabled": True, "wmi_log_readable": True}),
    )
    for test_id, obs in non_elevated_cases:
        verdict, _codes, _rat = decide_detailed(obs, test_id=test_id)
        assert verdict == "INCONCLUSIVE", f"{test_id} returned {verdict} instead of INCONCLUSIVE"


# ---------------------------------------------------------------------------
# 7. Compliance Overclaim Regression Guards
# ---------------------------------------------------------------------------


def test_compliance_mappings_no_overclaims_and_scope_note():
    """Verify overstated PCI-DSS 4.0.1 and MITRE ATT&CK tags are absent from CHECK_MAPPINGS."""
    forbidden_pci = {
        "PCI-DSS 4.0.1: 6.4.3",   # Consumer browser payment-page scripts
        "PCI-DSS 4.0.1: 11.6.1",  # Payment-page HTTP header/content tamper detection
        "PCI-DSS 4.0.1: 10.5",    # 12-month / 3-month audit log retention
        "PCI-DSS 4.0.1: 8.2",     # User account lifecycle / unique IDs
        "PCI-DSS 4.0.1: 8.3",     # Strong authentication / MFA / passwords
    }
    for cid, mapping in CHECK_MAPPINGS.items():
        overlap = forbidden_pci.intersection(mapping.pci_dss_refs)
        assert not overlap, f"{cid} overclaims PCI-DSS controls: {overlap}"

    # Non-logging checks must not claim 10.2.1 (audit logs enabled)
    for non_log_cid in (
        "WIN-T1685-001-EDR-MINIFILTER",
        "WIN-T1685-006-VBS-VTL1-BCD",
        "WIN-T1685-007-SAFEBOOT-BCD",
    ):
        assert "PCI-DSS 4.0.1: 10.2.1" not in CHECK_MAPPINGS[non_log_cid].pci_dss_refs

    # WIN-ASSURANCE-COMPARE must not directly claim vuln scanning/pentesting (caveated in COMPARISON_DRIFT_CONTEXT only)
    for direct_overclaim in ("PCI-DSS 4.0.1: 6.3", "PCI-DSS 4.0.1: 11.3", "PCI-DSS 4.0.1: 11.4"):
        assert direct_overclaim not in CHECK_MAPPINGS["WIN-ASSURANCE-COMPARE"].pci_dss_refs
        assert direct_overclaim in COMPARISON_DRIFT_CONTEXT["pci_dss_refs"]

    # Overstated MITRE techniques removed
    assert "T1003.001" not in CHECK_MAPPINGS["WIN-XPROC-HANDLE"].technique_ids
    assert "T1003.001" not in CHECK_MAPPINGS["WIN-LSA-SSP-AUDIT"].technique_ids
    assert CHECK_MAPPINGS["WIN-T1685-003-ETW-SYSCALL"].technique_ids == ("T1685",)

    assert "Point-in-time" in COMPLIANCE_SCOPE_NOTE
    assert "10.7.2" in COMPLIANCE_SCOPE_NOTE


# ---------------------------------------------------------------------------
# 8. v1.0.0 DSSE Golden Test Vectors Backward Compatibility
# ---------------------------------------------------------------------------


def test_v100_dsse_test_vectors_offline_verification():
    """Existing v1.0.0 DSSE test_vectors must verify cleanly offline and tampered vectors must fail closed."""
    tv_dir = REPO_ROOT / "test_vectors"
    pub = tv_dir / "test-signer.pub.pem"

    valid_cases = (
        ("valid_receipt_v1.dsse.json", "verimetry-vector-nonce-2026-01", DSSE_RECEIPT_PAYLOAD_TYPE),
        ("valid_compare_v1.dsse.json", "verimetry-compare-nonce-2026-01", DSSE_COMPARE_PAYLOAD_TYPE),
    )
    for fname, nonce, ptype in valid_cases:
        vec_path = tv_dir / fname
        ok, msg = verify(
            vec_path.read_text(encoding="utf-8"),
            pub,
            expected_nonce=nonce,
            expected_payload_type=ptype,
        )
        assert ok, f"{fname}: {msg}"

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
        assert proc.returncode == 0, f"{fname}: {proc.stdout}\n{proc.stderr}"

    # Confirm invalid/tampered vectors still fail closed
    for invalid_path in sorted(tv_dir.glob("invalid_*.dsse.json")):
        ok_bad, _msg_bad = verify(invalid_path.read_text(encoding="utf-8"), pub)
        assert not ok_bad, f"{invalid_path.name} unexpectedly verified!"


# ---------------------------------------------------------------------------
# 9. Wave 2: Collector False-PASS Hardening (LSA SACL, XProc, PPL Boot, ETW)
# ---------------------------------------------------------------------------


def _mock_windows_env(monkeypatch, responses, captured_scripts=None):
    monkeypatch.setattr(windows.platform, "system", lambda: "Windows")
    monkeypatch.setattr(windows.time, "sleep", lambda s: None)
    monkeypatch.setattr(windows, "read_audit_subcategory", lambda guid, label="": ("enabled", f"{label} enabled"))
    it = iter(responses)

    def _fake_ps(script, timeout=35):
        if captured_scripts is not None:
            captured_scripts.append(script)
        return next(it)

    monkeypatch.setattr(windows, "_run_ps_json", _fake_ps)


def test_lsa_ssp_sacl_requires_success_write_auditing(monkeypatch):
    """Failure-only, read-only, or empty LSA SACLs must never yield PASS."""
    non_effective = (
        [],
        [{"identity": "Everyone", "rights": "SetValue", "flags": "Failure"}],
        [{"identity": "Everyone", "rights": "QueryValues, ReadKey", "flags": "Success"}],
        [{"identity": "Everyone", "rights": "0x20019", "flags": "Success"}],  # KEY_READ
    )
    for rules in non_effective:
        assert windows._has_effective_lsa_write_sacl(rules) is False, rules
        _mock_windows_env(monkeypatch, [({
            "registry": {"status": "ok", "security_packages": ["kerberos"], "run_as_ppl": 1},
            "sacl": {"status": "ok", "rule_count": len(rules), "rules": rules},
        }, "ok")])
        obs = windows.run_lsa_ssp_audit()
        assert obs["sacl_present"] is False
        verdict, _codes, _rat = decide_detailed(obs, test_id="WIN-LSA-SSP-AUDIT")
        assert verdict == "FAIL", f"{rules!r} -> {verdict}"

    for good in (
        [{"identity": "Everyone", "rights": "SetValue", "flags": "Success"}],
        [{"identity": "Everyone", "rights": "FullControl", "flags": "Success, Failure"}],
        [{"identity": "Everyone", "rights": "0x2", "flags": "Success"}],
    ):
        assert windows._has_effective_lsa_write_sacl(good) is True, good


def test_xproc_handle_correlation_rejects_unrelated_events(monkeypatch):
    """Unrelated process handles, PID substring collisions, wrong types, and wrong access masks must not correlate."""
    parent, child = 4000, 123
    reject = (
        {"ProcessId": hex(parent), "ObjectType": "Process", "ObjectName": r"\Device\HarddiskVolume3\Windows\System32\auditpol.exe"},
        {"ProcessId": hex(parent), "ObjectType": "Process", "ObjectName": r"\Device\HarddiskVolume1234"},
        {"ProcessId": hex(parent), "ObjectType": "File", "ObjectName": r"\Device\HarddiskVolume3\Windows\System32\cmd.exe"},
        {"ProcessId": hex(9999), "ObjectType": "Process", "ObjectName": r"\Device\HarddiskVolume3\Windows\System32\cmd.exe"},
        {"ProcessId": hex(parent), "ObjectType": "Process", "ObjectName": "", "AccessMask": "0x1"},
        {"ProcessId": hex(parent), "ObjectType": "Process", "ObjectName": "", "AccessMask": ""},
    )
    for fields in reject:
        assert windows._matches_xproc_handle_fields(fields, parent, child) is False, fields

    accept = (
        {"ProcessId": hex(parent), "ObjectType": "Process", "ObjectName": r"\Device\HarddiskVolume3\Windows\System32\cmd.exe"},
        {"ProcessId": str(parent), "ObjectType": "Process", "ObjectName": "pid 123"},
        {"ProcessId": hex(parent), "ObjectType": "Process", "ObjectName": "", "AccessMask": "0x1000"},
    )
    for fields in accept:
        assert windows._matches_xproc_handle_fields(fields, parent, child) is True, fields

    # Collector-level: detailed handle_match for unrelated object must be discarded -> FAIL, never PASS
    class DummyChild:
        pid = child

        def wait(self, timeout=10):
            return 0

    monkeypatch.setattr(windows.subprocess, "Popen", lambda *a, **k: DummyChild())
    monkeypatch.setattr(windows, "_open_readonly_process_handle", lambda pid: (True, r"C:\Windows\System32\cmd.exe", 0))
    monkeypatch.setattr(windows.os, "getpid", lambda: parent)
    scripts: list[str] = []
    _mock_windows_env(monkeypatch, [({
        "status": "ok", "events_scanned": 3, "truncated": False,
        "handle_match": {"record_id": 9, "event_id": 4656, "object_type": "Process",
                         "object_name": r"\Device\HarddiskVolume3\Windows\System32\auditpol.exe",
                         "process_id": hex(parent), "access_mask": "0x1000"},
        "proc_match": {"record_id": 8, "event_id": 4688},
    }, "ok")], scripts)
    obs = windows.run_xproc_handle(window_seconds=1)
    assert obs["handle_event_matched"] is False
    verdict, _codes, _rat = decide_detailed(obs, test_id="WIN-XPROC-HANDLE")
    assert verdict != "PASS"

    # PowerShell query itself is tightened (1s lower bound, exact Process type, bounded PID match)
    ps = scripts[0]
    assert "AddSeconds(-5)" not in ps
    assert "AddSeconds(-1)" in ps
    assert "$objType -ieq 'Process'" in ps
    assert "(?i)process" not in ps
    assert "(?:^|[^0-9])123(?:[^0-9]|$)" in ps


def test_kernel_ppl_staged_without_reboot_not_pass(monkeypatch):
    """RunAsPPL=1 staged with RunAsPPLBoot=0 (not yet effective) must never PASS."""
    def _resp(ppl, boot):
        return [({
            "device_guard": {"status": "ok", "vbs_status": 2, "configured": [1, 2], "running": [1, 2]},
            "lsa": {"status": "ok", "run_as_ppl": ppl, "run_as_ppl_boot": boot},
            "code_integrity": {"status": "ok", "enabled": True, "readable": True, "record_count": 1, "events_sampled": 1},
            "hvci_registry": {"status": "ok", "enabled": 1, "value_present": True},
        }, "ok")]

    _mock_windows_env(monkeypatch, _resp(1, 0))
    obs = windows.run_kernel_ppl_hvci()
    assert obs["run_as_ppl_enabled"] is False
    verdict, _codes, _rat = decide_detailed(obs, test_id="WIN-KERNEL-PPL-HVCI")
    assert verdict == "FAIL"

    # Windows 10 hosts without RunAsPPLBoot still evaluate RunAsPPL alone
    _mock_windows_env(monkeypatch, _resp(1, None))
    assert windows.run_kernel_ppl_hvci()["run_as_ppl_enabled"] is True
    # Boolean coercion never counts as enabled
    _mock_windows_env(monkeypatch, _resp(True, None))
    assert windows.run_kernel_ppl_hvci()["run_as_ppl_enabled"] is False


def test_etw_marker_requires_exact_provider_and_event_id(monkeypatch):
    """A marker match from a spoofed provider or wrong Event ID must never yield PASS."""
    from datetime import datetime, timezone

    assert windows._is_valid_etw_marker_match({"provider": "WSH", "event_id": 4}, "WScript.Shell.LogEvent")
    assert windows._is_valid_etw_marker_match({"provider": "EventCreate", "event_id": 999}, "eventcreate")
    now_iso = datetime.now(timezone.utc).isoformat()
    loss_zero = "Events Lost: 0\nLog Buffers Lost: 0\nReal Time Buffers Lost: 0\n"
    for bad in (
        {"provider": "SpoofProvider", "event_id": 4, "event_time": now_iso},
        {"provider": "WSH", "event_id": 999, "event_time": now_iso},
        {"provider": "WSH", "event_id": True, "event_time": now_iso},
        {"provider": "WSH", "event_id": "4", "event_time": now_iso},
        {"provider": "WSH", "event_id": 4},  # Missing event_time provenance
        None,
    ):
        assert not windows._is_valid_etw_marker_match(bad, "WScript.Shell.LogEvent") or "event_time" not in bad

        _mock_windows_env(monkeypatch, [
            ({
                "status": "ok",
                "method": "Get-EtwTraceSession",
                "total_sessions": 20,
                "eventlog_system": True,
                "diagtrack_listener": True,
                "loss_eventlog_text": loss_zero,
                "loss_diagtrack_text": loss_zero,
            }, "ok"),
            ({"emitted": True, "method": "WScript.Shell.LogEvent"}, "ok"),
            ({"status": "ok", "events_scanned": 5, "truncated": False, "match": bad}, "ok"),
        ])
        obs = windows.run_etw_integrity(window_seconds=1)
        assert obs["marker_provenance_ok"] is False
        verdict, codes, _rat = decide_detailed(obs, test_id="WIN-ETW-INTEGRITY")
        assert verdict != "PASS", f"{bad!r} -> {verdict}"
        if bad is None:
            assert obs["marker_observed"] is False
            assert verdict == "FAIL" and "ETW_MARKER_NOT_OBSERVED" in codes
        else:
            assert obs["marker_observed"] is True
            assert verdict == "INCONCLUSIVE" and "ETW_MARKER_PROVENANCE_UNVERIFIED" in codes


# ---------------------------------------------------------------------------
# 10. Wave 2: Static Report Badge Honesty & LSA PCI Overclaim
# ---------------------------------------------------------------------------


def test_static_reports_do_not_claim_unverified_signature_and_render_scope_note(tmp_path):
    """Static HTML must not assert 'Verified Offline' without verifying, and must render COMPLIANCE_SCOPE_NOTE."""
    priv = tmp_path / "k.pem"
    init_keys(priv)
    rec = make_receipt("H1", internals_observation("WIN-ETW-INTEGRITY", "PASS"), "synthetic", test_id="WIN-ETW-INTEGRITY")
    signed = sign(rec, priv)
    env = json.loads(signed) if isinstance(signed, str) else signed

    out = tmp_path / "r.html"
    build_report([env], out)
    html_r = out.read_text(encoding="utf-8")
    assert "Ed25519 Verified Offline" not in html_r
    assert "Verify Offline via CLI" in html_r
    assert html.escape(COMPLIANCE_SCOPE_NOTE) in html_r

    cmp_rec = {
        "schema": "urn:verimetry:schema:receipt:v1",
        "receipt_id": "cmp-1",
        "created_at": "2026-12-04T00:00:00+00:00",
        "test": {"id": "WIN-ASSURANCE-COMPARE", "rule_version": "assurance-compare-v1"},
        "target": {"host": "H1"},
        "verdict": "PASS",
        "reason_codes": [],
        "rationale": "ok",
        "observation": {"before_directory": "b", "after_directory": "a",
                        "metrics": {"total_checks": 1, "before_pass_count": 0, "after_pass_count": 1, "elapsed_seconds": 1},
                        "transitions": []},
    }
    cmp_env = {
        "payloadType": DSSE_COMPARE_PAYLOAD_TYPE,
        "payload": base64.b64encode(json.dumps(cmp_rec).encode("utf-8")).decode("ascii"),
        "signatures": [{"keyid": "0" * 64, "sig": "AAAA"}],
    }
    out_c = tmp_path / "c.html"
    build_comparison_report(cmp_env, out_c)
    html_c = out_c.read_text(encoding="utf-8")
    assert "Ed25519 Verified Offline" not in html_c
    assert "Verify Offline via CLI" in html_c
    assert html.escape(COMPLIANCE_SCOPE_NOTE) in html_c


def test_lsa_ssp_mapping_does_not_claim_10_2_1_5():
    assert "PCI-DSS 4.0.1: 10.2.1.5" not in CHECK_MAPPINGS["WIN-LSA-SSP-AUDIT"].pci_dss_refs
