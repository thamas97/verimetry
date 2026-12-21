"""Live-host reliability, PR #2 registration, locale independence, privilege, and Windows smoke tests."""
from __future__ import annotations

from datetime import datetime, timezone
import http.client
import json
import platform
import subprocess
import sys
from types import SimpleNamespace

import pytest

from verimetry import cli, gui_server, inventory, t1685_live, windows
from verimetry.collect_parse import parse_bcdedit_enum, parse_fltmc_filters, sddl_blocks_unauthorized_service_stop
from verimetry.core import TEST_SPECS, assert_no_floats, decide_detailed
from verimetry.mappings import CHECK_MAPPINGS
from verimetry.receipts import extract_unverified_receipt, verify

EXPECTED_LIVE_CHECK_IDS = (
    "WIN-ETW-INTEGRITY",
    "WIN-KERNEL-PPL-HVCI",
    "WIN-XPROC-HANDLE",
    "WIN-LSA-SSP-AUDIT",
    "WIN-CMDLINE-WMI",
    "WIN-T1685-001-EDR-MINIFILTER",
    "WIN-T1685-006-VBS-VTL1-BCD",
    "WIN-T1685-007-SAFEBOOT-BCD",
)

SY_ONLY_SDDL = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)"
LOSS_ZERO_EN = (
    "Logger Name: EventLog-System\n"
    "Events Lost:             0\n"
    "Log Buffers Lost:        0\n"
    "Real Time Buffers Lost:  0\n"
)
FLTMC_DE_FRACTIONAL = (
    "Filtername                     Instanzen        H\u00f6he       Rahmen\n"
    "------------------------------  -------------  ------------  -----\n"
    "WdFilter                                6      328010.50       0\n"
    "SysmonDrv                               4      385201.25       0\n"
    "luafv                                   1      135000          0\n"
)
BCD_DE_WINLOAD = (
    "Windows-Startladeprogramm\n"
    "-------------------------\n"
    "Bezeichner              {aktuell}\n"
    "device                  partition=C:\n"
    "Pfad                    \\WINDOWS\\system32\\winload.efi\n"
    "hypervisorlaunchtype    Auto\n"
)


def _post_json(port: int, path: str, body: dict, token: str) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=240)
    try:
        conn.request(
            "POST",
            path,
            body=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Verimetry-Token": token},
        )
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


def _install_full_8_check_mocks(monkeypatch):
    """Mock all 8 live collectors cleanly on non-Windows hosts for end-to-end CLI + GUI wiring tests."""
    parent_pid, child_pid = 4100, 5200
    monkeypatch.setattr(windows.platform, "system", lambda: "Windows")
    monkeypatch.setattr(t1685_live.platform, "system", lambda: "Windows")
    monkeypatch.setattr(windows.time, "sleep", lambda _s: None)
    monkeypatch.setattr(windows.os, "getpid", lambda: parent_pid)

    class DummyChild:
        def __init__(self, pid):
            self.pid = pid
            self.stdin = SimpleNamespace(write=lambda _b: None, flush=lambda: None, close=lambda: None)

        def wait(self, timeout=15):
            return 0

    orig_popen = subprocess.Popen

    def _selective_popen(cmd, *a, **k):
        exe = str(cmd[0]).lower() if isinstance(cmd, (list, tuple)) and cmd else str(cmd).lower()
        if exe.endswith("cmd.exe"):
            return DummyChild(child_pid)
        return orig_popen(cmd, *a, **k)

    monkeypatch.setattr(windows.subprocess, "Popen", _selective_popen)
    monkeypatch.setattr(windows, "_open_readonly_process_handle", lambda pid: (True, r"C:\Windows\System32\cmd.exe", 0))
    monkeypatch.setattr(windows, "read_audit_subcategory", lambda guid, label="": ("enabled", f"{label} enabled"))
    monkeypatch.setattr(
        cli,
        "collect",
        lambda: {"kind": "real-windows-inventory", "collected_at": "2026-12-07T00:00:00Z", "status": "observed", "sections": {}},
    )

    now_iso = datetime.now(timezone.utc).isoformat()
    ps_script_responses = [
        # collect_host_fingerprint
        ({"machine_guid": "11111111-2222-4333-8444-555555555555", "smbios_uuid": "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"}, "ok"),
        # 1. WIN-ETW-INTEGRITY (step 1, step 2, step 3)
        ({
            "status": "ok", "method": "Get-EtwTraceSession", "total_sessions": 22,
            "eventlog_system": True, "diagtrack_listener": True,
            "loss_eventlog_text": LOSS_ZERO_EN, "loss_diagtrack_text": LOSS_ZERO_EN,
        }, "ok"),
        ({"emitted": True, "method": "WScript.Shell.LogEvent"}, "ok"),
        ({"status": "ok", "events_scanned": 3, "truncated": False,
          "match": {"record_id": 11, "event_id": 4, "provider": "WSH", "event_time": now_iso},
          "matches": [{"record_id": 11, "event_id": 4, "provider": "WSH", "event_time": now_iso}]}, "ok"),
        # 2. WIN-KERNEL-PPL-HVCI
        ({
            "device_guard": {"status": "ok", "vbs_status": 2, "configured": [1, 2], "running": [1, 2]},
            "lsa": {"status": "ok", "run_as_ppl": 1, "run_as_ppl_boot": 1},
            "code_integrity": {"status": "ok", "enabled": True, "readable": True, "record_count": 12, "events_sampled": 3},
            "hvci_registry": {"status": "ok", "enabled": 1, "value_present": True},
        }, "ok"),
        # 3. WIN-XPROC-HANDLE
        ({
            "status": "ok", "events_scanned": 5, "truncated": False,
            "handle_match": {
                "record_id": 22, "event_id": 4656, "object_type": "Process",
                "object_name": "-", "process_id": hex(parent_pid), "access_mask": "0x1000",
            },
            "proc_match": {"record_id": 21, "event_id": 4688},
        }, "ok"),
        # 4. WIN-LSA-SSP-AUDIT
        ({
            "registry": {"status": "ok", "security_packages": ["kerberos"], "run_as_ppl": 1},
            "sacl": {"status": "ok", "rule_count": 1, "rules": [{"identity": "Everyone", "rights": "-1073741824", "flags": "Success"}]},
        }, "ok"),
        # 5. WIN-CMDLINE-WMI (cmdline policy, wmi probe, log query)
        ({"status": "ok", "value": 1}, "ok"),
        ({"completed": True, "caption": "Microsoft Windows 11 Pro", "build": "26100"}, "ok"),
        ({
            "security": {"status": "ok", "events_scanned": 4, "truncated": False, "match": {"record_id": 33}, "cmdline_matched": True},
            "wmi_activity": {"status": "ok", "enabled": True, "readable": True, "events_scanned": 2, "truncated": False, "record_count": 40},
        }, "ok"),
        # 7. WIN-T1685-006
        ({
            "secure_boot": {"status": "ok", "enabled": 1},
            "device_guard": {"status": "ok", "vbs_status": 2, "running": [2]},
            "device_guard_reg": {"status": "ok", "enable_vbs": 1, "value_present": True},
            "bcd_text": BCD_DE_WINLOAD, "bcd_exit": 0,
            "bcd_wmi": {"status": "ok", "hypervisor_present": True, "hypervisor_int": 1, "safeboot_present": False, "safeboot_int": None},
        }, "ok"),
        # 8. WIN-T1685-007
        ({
            "bcd_text": BCD_DE_WINLOAD, "bcd_exit": 0,
            "bcd_wmi": {"status": "ok", "hypervisor_present": True, "hypervisor_int": 1, "safeboot_present": False, "safeboot_int": None},
            "minimal": {"status": "ok", "names": ["WdFilter", "SysmonDrv"]},
            "network": {"status": "ok", "names": []},
        }, "ok"),
    ]
    # Note each full run consumes 12 _run_ps_json calls + 2 fltmc runs; provide a factory for repeat runs
    state = {"idx": 0}

    def _fake_ps(_script, timeout=35):
        item = ps_script_responses[state["idx"] % len(ps_script_responses)]
        state["idx"] += 1
        return item

    monkeypatch.setattr(windows, "_run_ps_json", _fake_ps)
    monkeypatch.setattr(
        windows,
        "_run",
        lambda args, timeout=25: SimpleNamespace(returncode=0, stdout=FLTMC_DE_FRACTIONAL, stderr=""),
    )
    monkeypatch.setattr(
        t1685_live,
        "_query_scm_readonly",
        lambda names: {
            "status": "ok",
            "services": {
                n: {"query_status": "ok", "running": True, "dacl_status": "ok", "sddl": SY_ONLY_SDDL, "win32_error": 0}
                for n in names
            },
        },
    )


def test_all_eight_live_collectors_registered_in_cli_gui_mappings_and_verify(tmp_path, monkeypatch):
    """Verify all 5 internals + 3 PR #2 T1685 collectors wire through CLI assess, /api/assess, report.html, and verify."""
    assert len(EXPECTED_LIVE_CHECK_IDS) == 8
    assert set(EXPECTED_LIVE_CHECK_IDS).issubset(set(CHECK_MAPPINGS.keys()))

    # 1. CLI `assess`
    _install_full_8_check_mocks(monkeypatch)
    cli_out = tmp_path / "cli-assess"
    cli.main(["assess", "--window", "1", "--client", "Contoso Health", "--out", str(cli_out)])

    pub = cli_out / "signer.pub.pem"
    assert pub.exists()
    receipt_files = sorted(cli_out.glob("receipt-*.json"))
    assert len(receipt_files) == 8
    seen_ids = set()
    for rpath in receipt_files:
        pack = json.loads(rpath.read_text(encoding="utf-8"))
        ok, why = verify(pack, pub)
        assert ok, f"{rpath.name}: {why}"
        rec, _sha, _kid, _pt = extract_unverified_receipt(pack)
        assert_no_floats(rec)
        tid = rec["test"]["id"]
        seen_ids.add(tid)
        assert rec["verdict"] == "PASS", f"{tid}: {rec['rationale']}"
        assert rec["compliance_refs"] == list(CHECK_MAPPINGS[tid].compliance_refs)
    assert seen_ids == set(EXPECTED_LIVE_CHECK_IDS)

    rep_html = (cli_out / "report.html").read_text(encoding="utf-8")
    for tid in EXPECTED_LIVE_CHECK_IDS:
        assert tid in rep_html
        for tech in CHECK_MAPPINGS[tid].techniques:
            assert tech.id in rep_html
    oscal = json.loads((cli_out / "oscal-draft.json").read_text(encoding="utf-8"))
    assert len(oscal["assessment-results"]["results"][0]["observations"]) == 8

    # 2. Control Plane headless POST /api/assess (mode='live')
    _install_full_8_check_mocks(monkeypatch)
    ws = tmp_path / "gui-ws"
    srv = gui_server.create_control_plane_server(workdir=ws, quiet=True)
    srv.start_background()
    try:
        st, res = _post_json(srv.port, "/api/assess", {"mode": "live", "window": 1, "target_slot": "baseline"}, srv.token)
        assert st == 200, res
        assert res["ok"] is True
        assert [c["test_id"] for c in res["checks"]] == list(EXPECTED_LIVE_CHECK_IDS)
        assert res["counts"] == {"PASS": 8, "FAIL": 0, "INCONCLUSIVE": 0}
        for chk in res["checks"]:
            assert chk["mitre_techniques"]
            assert chk["pci_dss_refs"]
            assert chk["remediation"]["cmd"]
            st_v, vres = _post_json(srv.port, "/api/verify", {"receipt_path": chk["receipt_path"]}, srv.token)
            assert st_v == 200 and vres["valid"] is True
    finally:
        srv.stop()


def test_non_elevated_and_spawn_errors_return_inconclusive_across_all_collectors(monkeypatch):
    """Simulate PermissionError, ERROR_ACCESS_DENIED (5), and ERROR_PRIVILEGE_NOT_HELD (1314) across all 8 collectors."""
    monkeypatch.setattr(windows.platform, "system", lambda: "Windows")
    monkeypatch.setattr(t1685_live.platform, "system", lambda: "Windows")
    monkeypatch.setattr(windows.time, "sleep", lambda _s: None)
    monkeypatch.setattr(windows, "read_audit_subcategory", lambda guid, label="": ("unknown", f"{label}: access denied"))
    monkeypatch.setattr(windows.subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(PermissionError("WDAC blocked cmd.exe")))

    # WIN-4688-CANARY, WIN-XPROC-HANDLE, WIN-CMDLINE-WMI spawn failure -> INCONCLUSIVE, zero tracebacks
    for fn, tid in (
        (lambda: windows.run_canary(window_seconds=1), "WIN-4688-CANARY"),
        (lambda: windows.run_xproc_handle(window_seconds=1), "WIN-XPROC-HANDLE"),
        (lambda: windows.run_cmdline_wmi(window_seconds=1), "WIN-CMDLINE-WMI"),
    ):
        obs = fn()
        assert_no_floats(obs)
        assert obs["canary_completed"] is False
        verdict, codes, _ = decide_detailed(obs, tid)
        assert verdict == "INCONCLUSIVE" and "CANARY_INCOMPLETE" in codes

    # WIN-ETW-INTEGRITY access denied -> INCONCLUSIVE
    monkeypatch.setattr(windows, "_run_ps_json", lambda s, timeout=35: ({"status": "access_denied", "method": "Get-EtwTraceSession"}, "ok"))
    obs_etw = windows.run_etw_integrity(window_seconds=1)
    assert decide_detailed(obs_etw, "WIN-ETW-INTEGRITY")[0] == "INCONCLUSIVE"

    # WIN-KERNEL-PPL-HVCI access denied -> INCONCLUSIVE
    monkeypatch.setattr(windows, "_run_ps_json", lambda s, timeout=35: ({
        "device_guard": {"status": "access_denied", "vbs_status": None, "configured": [], "running": []},
        "lsa": {"status": "access_denied", "run_as_ppl": None, "run_as_ppl_boot": None},
        "code_integrity": {"status": "access_denied", "enabled": None, "readable": False},
        "hvci_registry": {"status": "access_denied", "enabled": None, "value_present": False},
    }, "ok"))
    assert decide_detailed(windows.run_kernel_ppl_hvci(), "WIN-KERNEL-PPL-HVCI")[0] == "INCONCLUSIVE"

    # WIN-LSA-SSP-AUDIT SACL privilege missing -> INCONCLUSIVE
    monkeypatch.setattr(windows, "_run_ps_json", lambda s, timeout=30: ({
        "registry": {"status": "ok", "security_packages": ["kerberos"], "run_as_ppl": 1},
        "sacl": {"status": "access_denied", "rule_count": 0, "rules": []},
    }, "ok"))
    assert decide_detailed(windows.run_lsa_ssp_audit(), "WIN-LSA-SSP-AUDIT")[0] == "INCONCLUSIVE"

    # WIN-T1685-001: PermissionError on fltmc.exe & localized access denied -> INCONCLUSIVE
    monkeypatch.setattr(windows, "_run", lambda *a, **k: (_ for _ in ()).throw(PermissionError("Access denied")))
    obs_001_perm = t1685_live.collect_t1685_001_edr_minifilter()
    assert decide_detailed(obs_001_perm, "WIN-T1685-001-EDR-MINIFILTER")[:2] == ("INCONCLUSIVE", ["FLTMC_QUERY_ACCESS_DENIED"])

    monkeypatch.setattr(windows, "_run", lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="Zugriff verweigert."))
    obs_001_de = t1685_live.collect_t1685_001_edr_minifilter()
    assert decide_detailed(obs_001_de, "WIN-T1685-001-EDR-MINIFILTER")[:2] == ("INCONCLUSIVE", ["FLTMC_QUERY_ACCESS_DENIED"])

    # WIN-T1685-001: SCM ERROR_PRIVILEGE_NOT_HELD (1314) via fake advapi32 -> access_denied
    fake_adv = SimpleNamespace(
        OpenSCManagerW=lambda *a: 0,
        OpenServiceW=lambda *a: 0,
        CloseServiceHandle=lambda *a: 1,
        QueryServiceStatusEx=lambda *a: 0,
        QueryServiceObjectSecurity=lambda *a: 0,
        ConvertSecurityDescriptorToStringSecurityDescriptorW=lambda *a: 0,
        LocalFree=lambda *a: 0,
    )
    import ctypes
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, use_last_error=True: fake_adv, raising=False)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 1314, raising=False)
    scm_res = t1685_live._query_scm_readonly(["WinDefend"])
    assert scm_res["status"] == "access_denied"

    # WIN-T1685-006 & 007: localized bcdedit error + bcd_wmi access_denied -> INCONCLUSIVE
    monkeypatch.setattr(windows, "_run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=FLTMC_DE_FRACTIONAL, stderr=""))
    monkeypatch.setattr(windows, "_run_ps_json", lambda s, timeout=35: ({
        "secure_boot": {"status": "access_denied", "enabled": None},
        "device_guard": {"status": "access_denied", "vbs_status": None, "running": []},
        "device_guard_reg": {"status": "access_denied", "enable_vbs": None, "value_present": False},
        "bcd_text": "Der Startkonfigurationsdatenspeicher konnte nicht ge\u00f6ffnet werden.",
        "bcd_exit": 1,
        "bcd_wmi": {"status": "access_denied"},
        "minimal": {"status": "access_denied", "names": []},
        "network": {"status": "access_denied", "names": []},
    }, "ok"))
    assert decide_detailed(t1685_live.collect_t1685_006_vbs_vtl1_bcd(), "WIN-T1685-006-VBS-VTL1-BCD")[0] == "INCONCLUSIVE"
    assert decide_detailed(t1685_live.collect_t1685_007_safeboot_bcd(), "WIN-T1685-007-SAFEBOOT-BCD")[0] == "INCONCLUSIVE"

    # Unhandled exception inside one collector is isolated to INCONCLUSIVE without breaking remaining 7
    monkeypatch.setattr(windows, "run_etw_integrity", lambda window_seconds=4: (_ for _ in ()).throw(RuntimeError("unexpected COM fault")))
    monkeypatch.setattr(windows, "run_kernel_ppl_hvci", lambda: {"mode": "live-windows", "device_guard_status": "query_error"})
    monkeypatch.setattr(windows, "run_xproc_handle", lambda window_seconds=4: {"mode": "live-windows", "canary_completed": False})
    monkeypatch.setattr(windows, "run_lsa_ssp_audit", lambda: {"mode": "live-windows", "registry_query_status": "query_error"})
    monkeypatch.setattr(windows, "run_cmdline_wmi", lambda window_seconds=4: {"mode": "live-windows", "canary_completed": False})
    monkeypatch.setattr(t1685_live, "collect_t1685_001_edr_minifilter", lambda: {"mode": "live-windows", "fltmc_query_status": "missing_provider"})
    monkeypatch.setattr(t1685_live, "collect_t1685_006_vbs_vtl1_bcd", lambda: {"mode": "live-windows", "device_guard_status": "query_error"})
    monkeypatch.setattr(t1685_live, "collect_t1685_007_safeboot_bcd", lambda: {"mode": "live-windows", "bcd_query_status": "query_error"})
    all_obs = windows.run_all_internals_checks(window_seconds=1)
    assert len(all_obs) == 8
    assert all_obs[0][2]["collector_status"] == "collector_exception"
    for _slug, tid, obs in all_obs:
        assert decide_detailed(obs, tid)[0] == "INCONCLUSIVE"


def test_missing_windows_features_fractional_altitudes_and_ps_resilience(monkeypatch):
    """Cover missing fltmc/Home editions/BIOS/BitLocker, fractional altitudes, protected empty SDDL, and pwsh/banner fallback."""
    # Fractional altitudes in German fltmc filters -> parsed as int, zero floats
    flt = parse_fltmc_filters(FLTMC_DE_FRACTIONAL)
    assert flt["status"] == "ok"
    assert [f["altitude"] for f in flt["filters"]] == [328010, 385201, 135000]
    assert_no_floats(flt)

    # Empty protected SDDL D:P / D:PAI denies everyone -> True
    assert sddl_blocks_unauthorized_service_stop("D:P") is True
    assert sddl_blocks_unauthorized_service_stop("D:PAI") is True

    # Localized German bcdedit output without English strings -> ok
    de_bcd = parse_bcdedit_enum(BCD_DE_WINLOAD)
    assert de_bcd["status"] == "ok" and de_bcd["hypervisorlaunchtype"] == "auto"

    monkeypatch.setattr(windows.platform, "system", lambda: "Windows")
    monkeypatch.setattr(t1685_live.platform, "system", lambda: "Windows")

    orig_win_run = windows._run
    # Missing fltmc.exe (FileNotFoundError) and fltmc TimeoutExpired -> INCONCLUSIVE
    monkeypatch.setattr(windows, "_run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("no fltmc")))
    obs_nf = t1685_live.collect_t1685_001_edr_minifilter()
    assert decide_detailed(obs_nf, "WIN-T1685-001-EDR-MINIFILTER")[:2] == ("INCONCLUSIVE", ["FLTMC_PROVIDER_MISSING"])

    monkeypatch.setattr(windows, "_run", lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired(["fltmc"], 25)))
    obs_to = t1685_live.collect_t1685_001_edr_minifilter()
    assert decide_detailed(obs_to, "WIN-T1685-001-EDR-MINIFILTER")[0] == "INCONCLUSIVE"
    monkeypatch.setattr(windows, "_run", orig_win_run)

    # Legacy BIOS VM + Windows Home absent EnableVirtualizationBasedSecurity + BitLocker locked BCD -> INCONCLUSIVE
    bios_obs = t1685_live.build_t1685_006_observation(
        {
            "secure_boot": {"status": "not_found", "enabled": None},
            "device_guard": {"status": "ok", "vbs_status": 0, "running": []},
            "device_guard_reg": {"status": "ok", "enable_vbs": None, "value_present": False},
        },
        {"status": "ok", "hypervisorlaunchtype": "auto"},
    )
    assert decide_detailed(bios_obs, "WIN-T1685-006-VBS-VTL1-BCD")[:2] == ("INCONCLUSIVE", ["FIRMWARE_NOT_UEFI"])

    locked_007 = t1685_live.build_t1685_007_observation(
        t1685_live.classify_bcdedit("BitLocker locked recovery key required", 1),
        "ok", ["WdFilter"], "ok", [], ["WdFilter"],
    )
    assert decide_detailed(locked_007, "WIN-T1685-007-SAFEBOOT-BCD")[:2] == ("INCONCLUSIVE", ["BCD_STORE_UNREADABLE"])

    missing_reg_007 = t1685_live.build_t1685_007_observation(
        {"status": "ok", "safeboot_absent": True},
        "not_found", [], "ok", [], ["WdFilter"],
    )
    assert decide_detailed(missing_reg_007, "WIN-T1685-007-SAFEBOOT-BCD")[:2] == ("INCONCLUSIVE", ["SAFEBOOT_STATE_UNREADABLE"])

    # _run_ps_json & inventory.collect: pwsh.exe fallback + banner warning lines before JSON
    seen_exes = []

    def _fake_subproc_run(cmd, **kwargs):
        seen_exes.append(cmd[0])
        if cmd[0] == "powershell.exe":
            raise FileNotFoundError("powershell.exe missing")
        return SimpleNamespace(returncode=0, stdout='WARNING: module banner\n{"ok": true, "os": {"status": "observed"}}\n', stderr="")

    monkeypatch.setattr(windows.subprocess, "run", _fake_subproc_run)
    parsed_ps, status_ps = windows._run_ps_json("Write-Output '{}'")
    assert status_ps == "ok" and parsed_ps == {"ok": True, "os": {"status": "observed"}}
    assert seen_exes == ["powershell.exe", "pwsh.exe"]

    seen_exes.clear()
    monkeypatch.setattr(inventory.platform, "system", lambda: "Windows")
    monkeypatch.setattr(inventory.subprocess, "run", _fake_subproc_run)
    inv_res = inventory.collect()
    assert inv_res["status"] == "observed" and inv_res["sections"]["ok"] is True
    assert seen_exes == ["powershell.exe", "pwsh.exe"]


def test_locale_independent_win32_etw_and_xproc_and_dotnet_lsa_sacl(monkeypatch):
    """Non-English logman output falls back to advapi32!ControlTraceW; ObjectName '-' and negative .NET masks work."""
    monkeypatch.setattr(windows.platform, "system", lambda: "Windows")
    monkeypatch.setattr(windows.time, "sleep", lambda _s: None)

    now_iso = datetime.now(timezone.utc).isoformat()
    german_logman = "Protokollname: EventLog-System\nVerlorene Ereignisse: 0\n"

    def _etw_run(loss_ev: int):
        responses = iter([
            ({
                "status": "ok", "method": "Get-EtwTraceSession", "total_sessions": 18,
                "eventlog_system": True, "diagtrack_listener": True,
                "loss_eventlog_text": german_logman, "loss_diagtrack_text": german_logman,
                "win32_etw_fallback_allowed": True,
            }, "ok"),
            ({"emitted": True, "method": "WScript.Shell.LogEvent"}, "ok"),
            ({"status": "ok", "events_scanned": 2, "truncated": False,
              "matches": [{"record_id": 5, "event_id": 4, "provider": "WSH", "event_time": now_iso}]}, "ok"),
        ])
        monkeypatch.setattr(windows, "_run_ps_json", lambda s, timeout=35: next(responses))
        monkeypatch.setattr(
            windows,
            "_query_etw_session_win32",
            lambda name: {"status": "ok", "active": True, "events_lost": loss_ev, "log_buffers_lost": 0, "realtime_buffers_lost": 0},
        )
        return windows.run_etw_integrity(window_seconds=1)

    obs_ok = _etw_run(0)
    assert decide_detailed(obs_ok, "WIN-ETW-INTEGRITY")[0] == "PASS"

    obs_loss = _etw_run(3)
    assert decide_detailed(obs_loss, "WIN-ETW-INTEGRITY")[:2] == ("FAIL", ["ETW_SESSION_LOSS_OBSERVED"])

    # ObjectName == '-' placeholder + padded hex PID in Event 4656 + numeric ProcessId comparison in PS
    assert windows._matches_xproc_handle_fields(
        {"ProcessId": "0x00000fa0", "ObjectType": "Process", "ObjectName": "-", "AccessMask": "0x1000"},
        parent_pid=4000,
        child_pid=123,
    ) is True
    assert windows._matches_xproc_handle_fields(
        {"ProcessId": "0x00000fa0", "ObjectType": "Process", "ObjectName": "-", "AccessMask": "0x0001"},
        parent_pid=4000,
        child_pid=123,
    ) is False

    # Signed negative 32-bit .NET RegistryRights mask (-1073741824 == 0xC0000000 GENERIC_READ|GENERIC_WRITE)
    assert windows._has_effective_lsa_write_sacl([{"identity": "Everyone", "rights": "-1073741824", "flags": "Success"}]) is True
    assert windows._has_effective_lsa_write_sacl([{"identity": "Everyone", "rights": "CreateSubKey", "flags": "Success"}]) is True
    assert windows._has_effective_lsa_write_sacl([{"identity": "Everyone", "rights": "-2147483648", "flags": "Success"}]) is False  # GENERIC_READ only


@pytest.mark.skipif(platform.system() != "Windows", reason="Live Windows smoke test runs on real Windows hosts/CI")
def test_real_windows_host_assess_cli_and_control_plane(tmp_path):
    """Live smoke test on real Windows: execute all 8 collectors via CLI assess and POST /api/assess, verifying every receipt."""
    cli_out = tmp_path / "live-win-cli"
    cli.main(["assess", "--window", "1", "--out", str(cli_out)])

    pub = cli_out / "signer.pub.pem"
    assert pub.exists()
    receipts = sorted(cli_out.glob("receipt-*.json"))
    assert len(receipts) == len(EXPECTED_LIVE_CHECK_IDS)

    for rpath in receipts:
        pack = json.loads(rpath.read_text(encoding="utf-8"))
        ok, why = verify(pack, pub)
        assert ok, f"{rpath.name}: {why}"
        rec, _sha, _kid, _pt = extract_unverified_receipt(pack)
        assert_no_floats(rec)
        obs = rec.get("observation") or {}
        assert obs.get("collector_status") != "collector_exception", rec
        assert rec["verdict"] in ("PASS", "FAIL", "INCONCLUSIVE")

        cli_ver = subprocess.run(
            [sys.executable, "-m", "verimetry", "verify", "--receipt", str(rpath), "--public", str(pub)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        assert cli_ver.returncode == 0, cli_ver.stdout + "\n" + cli_ver.stderr

    # Also exercise headless Control Plane POST /api/assess against this Windows host
    ws = tmp_path / "live-win-gui"
    srv = gui_server.create_control_plane_server(workdir=ws, quiet=True)
    srv.start_background()
    try:
        st, body = _post_json(srv.port, "/api/assess", {"mode": "live", "window": 1, "target_slot": "baseline"}, srv.token)
        assert st == 200, body
        assert body["ok"] is True
        assert len(body["checks"]) == len(EXPECTED_LIVE_CHECK_IDS)
        summary = [(c["test_id"], c["verdict"], c.get("reason_codes")) for c in body["checks"]]
        print("LIVE_WINDOWS_SMOKE_SUMMARY:", summary)
        for chk in body["checks"]:
            assert chk["verdict"] in ("PASS", "FAIL", "INCONCLUSIVE")
    finally:
        srv.stop()
