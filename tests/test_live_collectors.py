"""Mocked coverage for live collectors and the gates they feed.

Windows APIs are not called. Parser fixtures stand in for fltmc, logman,
bcdedit, and service SDDL text. Non-Windows execution of the collectors
must come back INCONCLUSIVE.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from verimetry import t1685_live, windows
from verimetry.collect_parse import (
    combine_session_loss,
    interpret_hvci_registry_enabled,
    marker_provenance_ok,
    parse_bcdedit_enum,
    parse_fltmc_filters,
    parse_logman_loss_counters,
    sddl_blocks_unauthorized_service_stop,
)
from verimetry.core import decide_detailed
from verimetry.simulate import internals_observation
from verimetry.t1685_live import (
    SCM_READ_ACCESS,
    SERVICE_READ_ACCESS,
    T1685_006_PS,
    T1685_007_PS,
    assert_scripts_are_read_only,
    build_t1685_001_observation,
    build_t1685_006_observation,
    build_t1685_007_observation,
    classify_bcdedit,
    collect_t1685_001_edr_minifilter,
    collect_t1685_006_vbs_vtl1_bcd,
    collect_t1685_007_safeboot_bcd,
)

ROOT = Path(__file__).resolve().parent.parent
LOSS_ZERO = (
    "Logger Name: EventLog-System\n"
    "Events Lost:             0\n"
    "Log Buffers Lost:        0\n"
    "Real Time Buffers Lost:  0\n"
)
LOSS_NONEMPTY = (
    "Logger Name: DiagTrack-Listener\n"
    "Events Lost:             4\n"
    "Log Buffers Lost:        0\n"
    "Real Time Buffers Lost:  1\n"
)
FLTMC_SAMPLE = """
Filter Name                     Num Instances    Altitude    Frame
------------------------------  -------------  ------------  -----
WdFilter                                6       328010         0
FileInfo                                8       405000         0
"""
BCD_AUTO = """
Windows Boot Loader
-------------------
identifier              {current}
device                  partition=C:
path                    \\Windows\\system32\\winload.efi
description             Windows 11
hypervisorlaunchtype    Auto
"""
BCD_OFF = BCD_AUTO.replace("Auto", "Off")
BCD_OMITTED = """
Windows Boot Loader
-------------------
identifier              {current}
device                  partition=C:
description             Windows 11
"""
BCD_SAFE = BCD_AUTO + "safeboot                Minimal\n"
SY_ONLY = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)"
SY_AND_BA = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
PROTECTED_EMPTY_STOP = "D:P(A;;CCLCSWRC;;;SY)"
DENY_THEN_ALLOW = "D:(D;;WP;;;WD)(A;;WP;;;SY)"


def test_license_file_is_unmodified_apache_2_0():
    # Normalize CRLF. A Windows checkout with core.autocrlf can rewrite the
    # working tree without changing the git blob GitHub's license detector reads.
    data = (ROOT / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(data).hexdigest() == "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
    text = data.decode("utf-8")
    assert "APPENDIX: How to apply the Apache License to your work." in text
    assert "You are solely responsible for determining the" in text
    assert "You are solely responsible for resolving the appropriateness" not in text
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'license = "Apache-2.0"' in pyproject
    assert 'license-files = ["LICENSE"]' in pyproject


def test_published_docs_do_not_hardcode_pytest_counts():
    forbidden = ("65/65", "65 / 65", "69/69", "69 passing", "65 tests", "65 passing", "69 tests")
    paths = [
        ROOT / "README.md",
        ROOT / ".github" / "workflows" / "ci.yml",
        ROOT / "docs" / "index.html",
        ROOT / "docs" / "sandbox.html",
        ROOT / "docs" / "carousel.html",
        ROOT / "docs" / "content-kit.md",
        ROOT / "docs" / "architecture.md",
        ROOT / "docs" / "live-test-guide.md",
    ]
    for path in paths:
        text = path.read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in text, f"{path} still hard-codes {token}"


def test_logman_loss_parser_does_not_invent_zero():
    parsed = parse_logman_loss_counters(LOSS_ZERO)
    assert parsed == {"events_lost": 0, "log_buffers_lost": 0, "realtime_buffers_lost": 0}
    dropped = parse_logman_loss_counters(LOSS_NONEMPTY)
    assert dropped["events_lost"] == 4 and dropped["realtime_buffers_lost"] == 1
    assert parse_logman_loss_counters("") is None
    assert parse_logman_loss_counters("Access is denied.") is None
    assert parse_logman_loss_counters("Events Lost: 0\n") is None
    status, totals = combine_session_loss({"EventLog-System": parsed, "DiagTrack-Listener": None})
    assert status == "unreadable" and totals is None
    status, totals = combine_session_loss({"EventLog-System": parsed, "DiagTrack-Listener": dropped})
    assert status == "ok" and totals["events_lost"] == 4


def test_marker_provenance_requires_provider_id_and_window():
    start = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
    end = start + timedelta(seconds=4)
    good = {"provider": "WSH", "event_id": 4, "event_time": (start + timedelta(seconds=1)).isoformat()}
    assert marker_provenance_ok(good, "WScript.Shell.LogEvent", start, end)
    wrong_provider = dict(good, provider="Application")
    assert not marker_provenance_ok(wrong_provider, "WScript.Shell.LogEvent", start, end)
    wrong_id = dict(good, event_id=1)
    assert not marker_provenance_ok(wrong_id, "WScript.Shell.LogEvent", start, end)
    outside = dict(good, event_time="2020-01-01T00:00:00+00:00")
    assert not marker_provenance_ok(outside, "WScript.Shell.LogEvent", start, end)
    naive = dict(good, event_time="2026-11-29T12:00:01")
    assert not marker_provenance_ok(naive, "WScript.Shell.LogEvent", start, end)
    assert not marker_provenance_ok(good, "not-a-method", start, end)
    eventcreate = {"provider": "EventCreate", "event_id": 999, "event_time": end.isoformat()}
    assert marker_provenance_ok(eventcreate, "eventcreate", start, end)


def test_fltmc_bcd_sddl_and_hvci_registry_parsers():
    parsed = parse_fltmc_filters(FLTMC_SAMPLE)
    assert parsed["status"] == "ok"
    assert parsed["filters"][0]["name"] == "WdFilter"
    assert parsed["filters"][0]["altitude"] == 328010
    assert parse_fltmc_filters("Access is denied.\n")["status"] == "access_denied"
    assert parse_fltmc_filters("Filter Name\n-----------\n")["status"] == "unparsed"

    auto = parse_bcdedit_enum(BCD_AUTO)
    assert auto["status"] == "ok" and auto["hypervisorlaunchtype"] == "auto" and auto["safeboot_absent"] is True
    off = parse_bcdedit_enum(BCD_OFF)
    assert off["hypervisorlaunchtype"] == "off"
    omitted = parse_bcdedit_enum(BCD_OMITTED)
    assert omitted["hypervisorlaunchtype"] == "omitted_default"
    safe = parse_bcdedit_enum(BCD_SAFE)
    assert safe["safeboot_absent"] is False and safe["safeboot"].lower() == "minimal"
    assert parse_bcdedit_enum("Access is denied.")["status"] == "access_denied"
    assert parse_bcdedit_enum("The volume is locked by BitLocker recovery.")["status"] == "bitlocker_locked"
    assert classify_bcdedit(BCD_AUTO, 1)["status"] == "query_error"
    assert classify_bcdedit("Access is denied.", 1)["status"] == "access_denied"

    assert sddl_blocks_unauthorized_service_stop(SY_ONLY) is True
    assert sddl_blocks_unauthorized_service_stop(SY_AND_BA) is False
    assert sddl_blocks_unauthorized_service_stop(PROTECTED_EMPTY_STOP) is True
    assert sddl_blocks_unauthorized_service_stop(DENY_THEN_ALLOW) is None
    assert sddl_blocks_unauthorized_service_stop("S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)") is False
    assert sddl_blocks_unauthorized_service_stop("D:") is True
    assert sddl_blocks_unauthorized_service_stop(
        "D:(A;;WP;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)"
    ) is True

    assert interpret_hvci_registry_enabled("ok", 1, True) == ("ok", True)
    assert interpret_hvci_registry_enabled("ok", 2, True) == ("ok", True)
    assert interpret_hvci_registry_enabled("ok", 0, True) == ("ok", False)
    assert interpret_hvci_registry_enabled("ok", None, False) == ("ok", False)
    assert interpret_hvci_registry_enabled("ok", 7, True)[0] == "unrecognized_value"
    assert interpret_hvci_registry_enabled("access_denied", None, False) == ("access_denied", None)
    assert interpret_hvci_registry_enabled("ok", "1", True) == ("query_error", None)


def test_hvci_gate_requires_agreement():
    both_on = internals_observation("WIN-KERNEL-PPL-HVCI", "PASS")
    verdict, codes, _ = decide_detailed(both_on, "WIN-KERNEL-PPL-HVCI")
    assert verdict == "PASS" and "KERNEL_VBS_HVCI_PPL_VERIFIED" in codes

    disagree = internals_observation("WIN-KERNEL-PPL-HVCI", "PASS")
    disagree["hvci_wmi_running"] = True
    disagree["hvci_registry_enabled"] = False
    verdict, codes, _ = decide_detailed(disagree, "WIN-KERNEL-PPL-HVCI")
    assert verdict == "FAIL" and codes == ["HVCI_SOURCE_DISAGREEMENT"]

    single = internals_observation("WIN-KERNEL-PPL-HVCI", "PASS")
    single["hvci_registry_status"] = "access_denied"
    single["hvci_registry_enabled"] = None
    verdict, codes, _ = decide_detailed(single, "WIN-KERNEL-PPL-HVCI")
    assert verdict == "INCONCLUSIVE" and "HVCI_CORROBORATION_UNAVAILABLE" in codes

    legacy = internals_observation("WIN-KERNEL-PPL-HVCI", "PASS")
    legacy.pop("hvci_wmi_running")
    legacy.pop("hvci_registry_enabled")
    legacy.pop("hvci_registry_status")
    verdict, codes, _ = decide_detailed(legacy, "WIN-KERNEL-PPL-HVCI")
    assert verdict == "INCONCLUSIVE" and "HVCI_CORROBORATION_UNAVAILABLE" in codes

    both_off = internals_observation("WIN-KERNEL-PPL-HVCI", "FAIL")
    both_off["run_as_ppl_enabled"] = True
    verdict, codes, _ = decide_detailed(both_off, "WIN-KERNEL-PPL-HVCI")
    assert verdict == "FAIL" and "HVCI_NOT_RUNNING" in codes and "HVCI_SOURCE_DISAGREEMENT" not in codes


def _etw_responses(match, loss_ev=LOSS_ZERO, loss_diag=LOSS_ZERO, include_loss=True):
    query = {
        "status": "ok",
        "method": "Get-EtwTraceSession",
        "total_sessions": 8,
        "eventlog_system": True,
        "diagtrack_listener": True,
    }
    if include_loss:
        query["loss_eventlog_text"] = loss_ev
        query["loss_diagtrack_text"] = loss_diag
    read = {"status": "ok", "events_scanned": 3, "truncated": False, "match": match, "matches": [match] if match else []}
    return iter([
        (query, "ok"),
        ({"emitted": True, "method": "WScript.Shell.LogEvent"}, "ok"),
        (read, "ok"),
    ])


def _bind_ps(monkeypatch, responses):
    monkeypatch.setattr(windows, "_run_ps_json", lambda script, timeout=35: next(responses))


def test_etw_live_collector_provenance_and_loss(monkeypatch):
    monkeypatch.setattr(windows.platform, "system", lambda: "Windows")
    monkeypatch.setattr(windows.time, "sleep", lambda _s: None)
    now = datetime.now(timezone.utc).isoformat()
    good = {"record_id": 9, "event_id": 4, "provider": "WSH", "event_time": now}
    _bind_ps(monkeypatch, _etw_responses(good))
    obs = windows.run_etw_integrity(window_seconds=1)
    verdict, codes, _ = decide_detailed(obs, "WIN-ETW-INTEGRITY")
    assert obs["marker_provenance_ok"] is True
    assert verdict == "PASS" and "ETW_SESSIONS_AND_MARKER_VERIFIED" in codes
    assert len(obs["marker_nonce"]) == 32

    _bind_ps(monkeypatch, _etw_responses(dict(good, provider="ForgedSource")))
    forged = windows.run_etw_integrity(window_seconds=1)
    verdict, codes, _ = decide_detailed(forged, "WIN-ETW-INTEGRITY")
    assert forged["marker_observed"] is True and forged["marker_provenance_ok"] is False
    assert verdict == "INCONCLUSIVE" and "ETW_MARKER_PROVENANCE_UNVERIFIED" in codes

    _bind_ps(monkeypatch, _etw_responses(good, include_loss=False))
    unread = windows.run_etw_integrity(window_seconds=1)
    verdict, codes, _ = decide_detailed(unread, "WIN-ETW-INTEGRITY")
    assert verdict == "INCONCLUSIVE" and "ETW_LOSS_COUNTERS_UNREADABLE" in codes

    _bind_ps(monkeypatch, _etw_responses(good, loss_diag=LOSS_NONEMPTY))
    lost = windows.run_etw_integrity(window_seconds=1)
    verdict, codes, _ = decide_detailed(lost, "WIN-ETW-INTEGRITY")
    assert verdict == "FAIL" and "ETW_SESSION_LOSS_OBSERVED" in codes


def test_etw_gate_simulated_pass_still_requires_new_fields():
    obs = internals_observation("WIN-ETW-INTEGRITY", "PASS")
    assert decide_detailed(obs, "WIN-ETW-INTEGRITY")[0] == "PASS"
    obs["etw_loss_counters_status"] = "unreadable"
    verdict, codes, _ = decide_detailed(obs, "WIN-ETW-INTEGRITY")
    assert verdict == "INCONCLUSIVE" and "ETW_LOSS_COUNTERS_UNREADABLE" in codes
    fail = internals_observation("WIN-ETW-INTEGRITY", "FAIL")
    assert decide_detailed(fail, "WIN-ETW-INTEGRITY")[0] == "FAIL"


def test_t1685_collectors_inconclusive_off_windows(monkeypatch):
    monkeypatch.setattr(t1685_live.platform, "system", lambda: "Linux")
    for fn, test_id in (
        (collect_t1685_001_edr_minifilter, "WIN-T1685-001-EDR-MINIFILTER"),
        (collect_t1685_006_vbs_vtl1_bcd, "WIN-T1685-006-VBS-VTL1-BCD"),
        (collect_t1685_007_safeboot_bcd, "WIN-T1685-007-SAFEBOOT-BCD"),
    ):
        obs = fn()
        verdict, codes, _ = decide_detailed(obs, test_id)
        assert obs["collector_status"] == "unsupported_platform"
        assert verdict == "INCONCLUSIVE" and "UNSUPPORTED_PLATFORM" in codes


def test_t1685_001_builder_pass_fail_and_unreadable():
    flt = parse_fltmc_filters(FLTMC_SAMPLE)
    scm_ok = {
        "status": "ok",
        "services": {
            "WdFilter": {"query_status": "ok", "running": True, "dacl_status": "ok", "sddl": SY_ONLY},
        },
    }
    obs = build_t1685_001_observation(flt, scm_ok)
    verdict, codes, _ = decide_detailed(obs, "WIN-T1685-001-EDR-MINIFILTER")
    assert verdict == "PASS" and "EDR_MINIFILTER_BAND_VERIFIED" in codes

    permissive = {
        "status": "ok",
        "services": {
            "WdFilter": {"query_status": "ok", "running": True, "dacl_status": "ok", "sddl": SY_AND_BA},
        },
    }
    obs = build_t1685_001_observation(flt, permissive)
    verdict, codes, _ = decide_detailed(obs, "WIN-T1685-001-EDR-MINIFILTER")
    assert verdict == "FAIL" and "SCM_DACL_PERMISSIVE" in codes

    no_band = parse_fltmc_filters(FLTMC_SAMPLE.replace("328010", "405000"))
    obs = build_t1685_001_observation(no_band, {"status": "ok", "services": {}})
    verdict, codes, _ = decide_detailed(obs, "WIN-T1685-001-EDR-MINIFILTER")
    assert verdict == "FAIL" and "EDR_MINIFILTER_MISSING" in codes
    assert "SCM_DACL_PERMISSIVE" not in codes

    denied = build_t1685_001_observation({"status": "access_denied", "filters": []}, {"status": "ok", "services": {}})
    verdict, codes, _ = decide_detailed(denied, "WIN-T1685-001-EDR-MINIFILTER")
    assert verdict == "INCONCLUSIVE" and "FLTMC_QUERY_ACCESS_DENIED" in codes

    missing = build_t1685_001_observation({"status": "missing_provider", "filters": []}, {"status": "ok", "services": {}})
    verdict, codes, _ = decide_detailed(missing, "WIN-T1685-001-EDR-MINIFILTER")
    assert verdict == "INCONCLUSIVE" and "FLTMC_PROVIDER_MISSING" in codes

    deny_ace = {
        "status": "ok",
        "services": {
            "WdFilter": {"query_status": "ok", "running": True, "dacl_status": "ok", "sddl": DENY_THEN_ALLOW},
        },
    }
    obs = build_t1685_001_observation(flt, deny_ace)
    verdict, codes, _ = decide_detailed(obs, "WIN-T1685-001-EDR-MINIFILTER")
    assert verdict == "INCONCLUSIVE" and "SCM_DACL_UNREADABLE" in codes

    scm_denied = build_t1685_001_observation(flt, {"status": "access_denied", "services": {}})
    verdict, codes, _ = decide_detailed(scm_denied, "WIN-T1685-001-EDR-MINIFILTER")
    assert verdict == "INCONCLUSIVE" and "SCM_QUERY_ACCESS_DENIED" in codes


def _ps006(**overrides):
    base = {
        "secure_boot": {"status": "ok", "enabled": 1},
        "device_guard": {"status": "ok", "vbs_status": 2, "running": [2]},
        "device_guard_reg": {"status": "ok", "enable_vbs": 1, "value_present": True},
    }
    base.update(overrides)
    return base


def test_t1685_006_builder_and_mocked_collector(monkeypatch):
    obs = build_t1685_006_observation(_ps006(), classify_bcdedit(BCD_AUTO, 0))
    verdict, codes, _ = decide_detailed(obs, "WIN-T1685-006-VBS-VTL1-BCD")
    assert verdict == "PASS" and "VTL1_AND_BCD_INTEGRITY_VERIFIED" in codes

    off = build_t1685_006_observation(_ps006(), classify_bcdedit(BCD_OFF, 0))
    verdict, codes, _ = decide_detailed(off, "WIN-T1685-006-VBS-VTL1-BCD")
    assert verdict == "FAIL" and "BCD_HYPERVISOR_STAGED_OFF" in codes

    omitted = build_t1685_006_observation(_ps006(), classify_bcdedit(BCD_OMITTED, 0))
    verdict, codes, _ = decide_detailed(omitted, "WIN-T1685-006-VBS-VTL1-BCD")
    assert verdict == "PASS" and "BCD_HYPERVISOR_OS_DEFAULT" in codes

    bios = build_t1685_006_observation(_ps006(secure_boot={"status": "not_found", "enabled": None}), classify_bcdedit(BCD_AUTO, 0))
    verdict, codes, _ = decide_detailed(bios, "WIN-T1685-006-VBS-VTL1-BCD")
    assert verdict == "INCONCLUSIVE" and "FIRMWARE_NOT_UEFI" in codes

    denied = build_t1685_006_observation(_ps006(), classify_bcdedit("Access is denied.", 5))
    verdict, codes, _ = decide_detailed(denied, "WIN-T1685-006-VBS-VTL1-BCD")
    assert verdict == "INCONCLUSIVE" and "BCD_STORE_UNREADABLE" in codes

    absent_reg = build_t1685_006_observation(
        _ps006(device_guard_reg={"status": "ok", "enable_vbs": None, "value_present": False}),
        classify_bcdedit(BCD_AUTO, 0),
    )
    verdict, codes, _ = decide_detailed(absent_reg, "WIN-T1685-006-VBS-VTL1-BCD")
    assert verdict == "INCONCLUSIVE" and "OBSERVATION_INCOMPLETE" in codes

    monkeypatch.setattr(t1685_live.platform, "system", lambda: "Windows")
    payload = {
        **_ps006(),
        "bcd_text": BCD_AUTO,
        "bcd_exit": 0,
    }
    monkeypatch.setattr(windows, "_run_ps_json", lambda script, timeout=35: (payload, "ok"))
    live = collect_t1685_006_vbs_vtl1_bcd()
    assert decide_detailed(live, "WIN-T1685-006-VBS-VTL1-BCD")[0] == "PASS"
    assert "bcdedit /set" not in T1685_006_PS.casefold()


def test_t1685_007_builder_and_script_is_read_only(monkeypatch):
    assert_scripts_are_read_only()
    assert SERVICE_READ_ACCESS & 0x0020 == 0
    assert SERVICE_READ_ACCESS & 0x0002 == 0
    assert SCM_READ_ACCESS == (0x0001 | 0x0004)
    assert "bcdedit /set" not in T1685_007_PS.casefold()

    bcd = classify_bcdedit(BCD_AUTO, 0)
    obs = build_t1685_007_observation(bcd, "ok", ["WdFilter", "Other"], "ok", [], ["WdFilter"])
    verdict, codes, _ = decide_detailed(obs, "WIN-T1685-007-SAFEBOOT-BCD")
    assert verdict == "PASS" and "BCD_SAFEBOOT_CLEAR" in codes

    staged = build_t1685_007_observation(classify_bcdedit(BCD_SAFE, 0), "ok", ["WdFilter"], "ok", [], ["WdFilter"])
    verdict, codes, _ = decide_detailed(staged, "WIN-T1685-007-SAFEBOOT-BCD")
    assert verdict == "FAIL" and "BCD_SAFEBOOT_STAGED" in codes

    missing_key = build_t1685_007_observation(bcd, "ok", ["Other"], "ok", [], ["WdFilter"])
    verdict, codes, _ = decide_detailed(missing_key, "WIN-T1685-007-SAFEBOOT-BCD")
    assert verdict == "FAIL" and "ACTIVE_EDR_SAFEBOOT_KEYS_MISSING" in codes

    unknown = build_t1685_007_observation(bcd, "ok", [], "ok", [], [])
    verdict, codes, _ = decide_detailed(unknown, "WIN-T1685-007-SAFEBOOT-BCD")
    assert verdict == "INCONCLUSIVE" and "OBSERVATION_INCOMPLETE" in codes

    no_flt = build_t1685_007_observation(bcd, "ok", [], "ok", [], None)
    verdict, codes, _ = decide_detailed(no_flt, "WIN-T1685-007-SAFEBOOT-BCD")
    assert verdict == "INCONCLUSIVE"

    locked = build_t1685_007_observation(
        classify_bcdedit("BitLocker recovery key required. Volume is locked.", 1),
        "ok",
        ["WdFilter"],
        "ok",
        [],
        ["WdFilter"],
    )
    verdict, codes, _ = decide_detailed(locked, "WIN-T1685-007-SAFEBOOT-BCD")
    assert verdict == "INCONCLUSIVE" and "BCD_STORE_UNREADABLE" in codes

    monkeypatch.setattr(t1685_live.platform, "system", lambda: "Windows")

    def _fake_run(args, timeout=25):
        from types import SimpleNamespace
        assert args[:2] == ["fltmc", "filters"]
        return SimpleNamespace(returncode=0, stdout=FLTMC_SAMPLE, stderr="")

    monkeypatch.setattr(windows, "_run", _fake_run)
    monkeypatch.setattr(
        windows,
        "_run_ps_json",
        lambda script, timeout=35: (
            {
                "bcd_text": BCD_AUTO,
                "bcd_exit": 0,
                "minimal": {"status": "ok", "names": ["WdFilter"]},
                "network": {"status": "ok", "names": []},
            },
            "ok",
        ),
    )
    live = collect_t1685_007_safeboot_bcd()
    assert decide_detailed(live, "WIN-T1685-007-SAFEBOOT-BCD")[0] == "PASS"


def test_simulated_t1685_mode_unchanged():
    for test_id, outcome in (
        ("WIN-T1685-001-EDR-MINIFILTER", "PASS"),
        ("WIN-T1685-001-EDR-MINIFILTER", "FAIL"),
        ("WIN-T1685-001-EDR-MINIFILTER", "INCONCLUSIVE"),
        ("WIN-T1685-006-VBS-VTL1-BCD", "PASS"),
        ("WIN-T1685-006-VBS-VTL1-BCD", "FAIL"),
        ("WIN-T1685-006-VBS-VTL1-BCD", "INCONCLUSIVE"),
        ("WIN-T1685-007-SAFEBOOT-BCD", "PASS"),
        ("WIN-T1685-007-SAFEBOOT-BCD", "FAIL"),
        ("WIN-T1685-007-SAFEBOOT-BCD", "INCONCLUSIVE"),
    ):
        obs = internals_observation(test_id, outcome)
        assert obs["simulated"] is True
        assert decide_detailed(obs, test_id)[0] == outcome
