"""Read-only live collectors for T1685 checks 001, 006, and 007.

Verdict gates stay in ``core.py``. These functions only fill observation
fields. They do not write registry keys, services, BCD, ETW sessions, or
audit policy, and they do not request elevation.

Every path that cannot read the required state returns an observation the
gate resolves to INCONCLUSIVE. Simulated fixtures in ``simulate.py`` are
unchanged and do not call this module.

UNVERIFIED-ON-LIVE-HOST: none of these collectors were executed on Windows
in this change. Parsers are covered with fixtures. API and command output
on a real host may differ.
"""
from __future__ import annotations

import platform
import subprocess

from .collect_parse import (
    altitude_in_security_band,
    interpret_hvci_registry_enabled,
    parse_bcdedit_enum,
    parse_fltmc_filters,
    sddl_blocks_unauthorized_service_stop,
)

# OpenSCManagerW / OpenServiceW access masks. SERVICE_STOP (0x0020),
# SERVICE_START (0x0010), SERVICE_CHANGE_CONFIG (0x0002), and
# SC_MANAGER_CREATE_SERVICE (0x0002) are intentionally absent.
# https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw
# https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openservicew
SCM_READ_ACCESS = 0x0001 | 0x0004  # SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE
SERVICE_READ_ACCESS = 0x0004 | 0x00020000  # SERVICE_QUERY_STATUS | READ_CONTROL

_PS_ERR_AND_BCD_HELPERS = r"""
function Test-VerimetryAccessDenied($err) {
  if ($null -eq $err) { return $false }
  $ex = $err.Exception
  if ($ex -is [System.UnauthorizedAccessException] -or $ex -is [System.Security.SecurityException]) { return $true }
  if ($err.CategoryInfo -and $err.CategoryInfo.Category -in @('PermissionDenied', 'SecurityError')) { return $true }
  if ([string]$err.FullyQualifiedErrorId -match 'UnauthorizedAccess|PermissionDenied|SecurityException|AccessDenied|PrivilegeNotHeld|0x80070005|0x80041003|0x80070522') { return $true }
  try {
    $hr = ([int64]$ex.HResult -band 0xFFFFFFFFL)
    if ($hr -in @(0x80070005L, 0x80041003L, 0x80070522L)) { return $true }
  } catch {}
  $msg = [string]$ex.Message
  return ($msg -match 'Access is denied|UnauthorizedAccess|Requested registry access is not allowed|PrivilegeNotHeld|SeSecurityPrivilege|0x80070005')
}
function Test-VerimetryNotFound($err) {
  if ($null -eq $err) { return $false }
  $ex = $err.Exception
  if ($ex -is [System.Management.Automation.ItemNotFoundException]) { return $true }
  if ($err.CategoryInfo -and $err.CategoryInfo.Category -eq 'ObjectNotFound') { return $true }
  if ([string]$err.FullyQualifiedErrorId -match 'PathNotFound|ItemNotFound|ObjectNotFound') { return $true }
  try {
    $hr = ([int64]$ex.HResult -band 0xFFFFFFFFL)
    if ($hr -eq 0x80070002L) { return $true }
  } catch {}
  $msg = [string]$ex.Message
  return ($msg -match 'Cannot find path|does not exist|ItemNotFound')
}
function Get-VerimetryBcdWmi {
  $res = @{status='query_error';hypervisor_present=$false;hypervisor_int=$null;safeboot_present=$false;safeboot_int=$null}
  try {
    $bcdClass = [wmiclass]'\\.\root\wmi:BcdStore'
    $openStore = $bcdClass.OpenStore('')
    if (-not $openStore.ReturnValue -or $null -eq $openStore.Store) {
      return $res
    }
    $openObj = $openStore.Store.OpenObject('{fa926493-6f1c-4193-a414-58f0b2456d1e}')
    if (-not $openObj.ReturnValue -or $null -eq $openObj.Object) {
      return $res
    }
    $obj = $openObj.Object
    $enum = $obj.EnumerateElements()
    if ($enum.ReturnValue -and $null -ne $enum.Elements) {
      $res.status = 'ok'
      foreach ($el in @($enum.Elements)) {
        try {
          $t = ([int64]$el.Type -band 0xFFFFFFFFL)
          if ($t -eq 0x250000f0L) {
            $res.hypervisor_present = $true
            try { $res.hypervisor_int = [int]$el.Integer } catch {}
          } elseif ($t -eq 0x25000080L) {
            $res.safeboot_present = $true
            try { $res.safeboot_int = [int]$el.Integer } catch {}
          }
        } catch {}
      }
      return $res
    }
    return $res
  } catch {
    if (Test-VerimetryAccessDenied $_) {
      $res.status = 'access_denied'
    }
    return $res
  }
}
"""

# Read-only. bcdedit /enum and BcdStore WMI OpenStore/EnumerateElements do not modify the store.
# https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--enum
# Secure Boot state: https://learn.microsoft.com/en-us/powershell/module/secureboot/confirm-securebootuefi
# Device Guard WMI: https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-deviceguard
# EnableVirtualizationBasedSecurity:
# https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity
T1685_006_PS = (
    "$ErrorActionPreference='Stop'\n"
    + _PS_ERR_AND_BCD_HELPERS
    + r"""
$sb = @{status='query_error';enabled=$null}
try {
  $p = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction Stop
  if ($p.PSObject.Properties['UEFISecureBootEnabled']) {
    $sb = @{status='ok';enabled=$p.UEFISecureBootEnabled}
  } else {
    $sb = @{status='ok';enabled=$null}
  }
} catch {
  if (Test-VerimetryAccessDenied $_) { $sb.status='access_denied' }
  elseif (Test-VerimetryNotFound $_) { $sb = @{status='not_found';enabled=$null} }
  else { $sb.status='query_error' }
}
$dg = @{status='query_error';vbs_status=$null;running=@()}
try {
  $inst = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop | Select-Object -First 1
  if ($null -ne $inst) {
    $dg = @{status='ok';vbs_status=$inst.VirtualizationBasedSecurityStatus;running=@($inst.SecurityServicesRunning)}
  }
} catch {
  if (Test-VerimetryAccessDenied $_) { $dg.status='access_denied' }
  else { $dg.status='query_error' }
}
$reg = @{status='query_error';enable_vbs=$null;value_present=$false}
try {
  $rp = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' -ErrorAction Stop
  if ($rp.PSObject.Properties['EnableVirtualizationBasedSecurity']) {
    $reg = @{status='ok';enable_vbs=$rp.EnableVirtualizationBasedSecurity;value_present=$true}
  } else {
    $reg = @{status='ok';enable_vbs=$null;value_present=$false}
  }
} catch {
  if (Test-VerimetryAccessDenied $_) { $reg.status='access_denied' }
  elseif (Test-VerimetryNotFound $_) { $reg = @{status='ok';enable_vbs=$null;value_present=$false} }
  else { $reg.status='query_error' }
}
$bcdWmi = Get-VerimetryBcdWmi
$bcdText = ''
$bcdExit = -1
try {
  $raw = & bcdedit.exe /enum '{current}' 2>&1 | Out-String
  $bcdExit = [int]$LASTEXITCODE
  $bcdText = [string]$raw
} catch {
  $bcdText = [string]$_.Exception.Message
  $bcdExit = -1
}
@{secure_boot=$sb;device_guard=$dg;device_guard_reg=$reg;bcd_text=$bcdText;bcd_exit=$bcdExit;bcd_wmi=$bcdWmi} | ConvertTo-Json -Compress -Depth 6
"""
)

# SafeBoot key enumeration is read-only (Get-ChildItem). No bcdedit /set.
# https://learn.microsoft.com/en-us/windows-hardware/drivers/install/testing-a-driver-in-safe-mode
T1685_007_PS = (
    "$ErrorActionPreference='Stop'\n"
    + _PS_ERR_AND_BCD_HELPERS
    + r"""
function Get-KeyNames([string]$Path) {
  try {
    $kids = @(Get-ChildItem -Path $Path -ErrorAction Stop | ForEach-Object { [string]$_.PSChildName })
    return @{status='ok';names=$kids}
  } catch {
    if (Test-VerimetryAccessDenied $_) {
      return @{status='access_denied';names=@()}
    }
    if (Test-VerimetryNotFound $_) {
      return @{status='not_found';names=@()}
    }
    return @{status='query_error';names=@()}
  }
}
$bcdWmi = Get-VerimetryBcdWmi
$bcdText = ''
$bcdExit = -1
try {
  $raw = & bcdedit.exe /enum '{current}' 2>&1 | Out-String
  $bcdExit = [int]$LASTEXITCODE
  $bcdText = [string]$raw
} catch {
  $bcdText = [string]$_.Exception.Message
  $bcdExit = -1
}
$min = Get-KeyNames 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal'
$net = Get-KeyNames 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network'
@{bcd_text=$bcdText;bcd_exit=$bcdExit;bcd_wmi=$bcdWmi;minimal=$min;network=$net} | ConvertTo-Json -Compress -Depth 5
"""
)

_WRITE_MARKERS = (
    "bcdedit /set",
    "bcdedit /delete",
    "reg add",
    "reg delete",
    "set-itemproperty",
    "new-itemproperty",
    "remove-item",
    "fltmc unload",
    "fltmc load",
    "sc.exe config",
    "sc.exe stop",
    "start-service",
    "stop-service",
)


def _unsupported(extra: dict) -> dict:
    return {
        "mode": "live-windows",
        "collector_status": "unsupported_platform",
        "platform": platform.system(),
        "evidence": {
            "reason": "Host is not Windows. No registry, SCM, BCD, or fltmc query was issued.",
        },
        **extra,
    }


def _windows_modules():
    from . import windows as windows_mod

    return windows_mod


def _run_fltmc_filters() -> tuple[dict, str | None]:
    """Run ``fltmc filters`` (read-only). Returns (parse_result, error_kind)."""
    windows_mod = _windows_modules()
    try:
        result = windows_mod._run(["fltmc", "filters"], timeout=25)
    except PermissionError as exc:
        return {"status": "access_denied", "filters": [], "error": type(exc).__name__}, "access_denied"
    except OSError as exc:
        return {"status": "missing_provider", "filters": [], "error": type(exc).__name__}, "missing_provider"
    except subprocess.SubprocessError as exc:
        return {"status": "query_error", "filters": [], "error": type(exc).__name__}, "query_error"
    text = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
    if result.returncode not in (0, None):
        parsed = parse_fltmc_filters(text)
        if parsed["status"] == "access_denied":
            return parsed, None
        return {"status": "query_error", "filters": [], "exit_code": result.returncode, "text": text}, None
    return parse_fltmc_filters(text), None


def _query_scm_readonly(service_names: list[str]) -> dict:
    """Read-only SCM query. On non-Windows, or on any API failure, do not guess."""
    if platform.system() != "Windows":
        return {"status": "unsupported_platform", "services": {}}
    try:
        return _query_scm_readonly_win32(service_names)
    except Exception as exc:  # noqa: BLE001 — live API failure must not become a PASS
        return {"status": "query_error", "services": {}, "error": type(exc).__name__}


def _query_scm_readonly_win32(service_names: list[str]) -> dict:
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenSCManagerW.restype = wintypes.HANDLE
    advapi32.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    advapi32.OpenServiceW.restype = wintypes.HANDLE
    advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    advapi32.CloseServiceHandle.restype = wintypes.BOOL
    advapi32.QueryServiceStatusEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.QueryServiceStatusEx.restype = wintypes.BOOL
    advapi32.QueryServiceObjectSecurity.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.QueryServiceObjectSecurity.restype = wintypes.BOOL
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    class _SERVICE_STATUS_PROCESS(ctypes.Structure):
        _fields_ = [
            ("dwServiceType", wintypes.DWORD),
            ("dwCurrentState", wintypes.DWORD),
            ("dwControlsAccepted", wintypes.DWORD),
            ("dwWin32ExitCode", wintypes.DWORD),
            ("dwServiceSpecificExitCode", wintypes.DWORD),
            ("dwCheckPoint", wintypes.DWORD),
            ("dwWaitHint", wintypes.DWORD),
            ("dwProcessId", wintypes.DWORD),
            ("dwServiceFlags", wintypes.DWORD),
        ]

    scm = advapi32.OpenSCManagerW(None, None, SCM_READ_ACCESS)
    if not scm:
        err = ctypes.get_last_error()
        status = "access_denied" if err in (5, 1314) else "query_error"
        return {"status": status, "services": {}, "win32_error": err}
    try:
        services = {name: _query_one_service(advapi32, kernel32, scm, name, _SERVICE_STATUS_PROCESS) for name in service_names}
    finally:
        advapi32.CloseServiceHandle(scm)
    return {"status": "ok", "services": services}


def _query_one_service(advapi32, kernel32, scm, name: str, status_type) -> dict:
    import ctypes
    from ctypes import wintypes

    handle = advapi32.OpenServiceW(scm, name, SERVICE_READ_ACCESS)
    if not handle:
        err = ctypes.get_last_error()
        if err == 1060:
            return {"query_status": "not_found", "running": False, "dacl_status": "not_read", "sddl": None, "win32_error": err}
        if err in (5, 1314):
            return {"query_status": "access_denied", "running": None, "dacl_status": "access_denied", "sddl": None, "win32_error": err}
        return {"query_status": "query_error", "running": None, "dacl_status": "not_read", "sddl": None, "win32_error": err}
    try:
        status = status_type()
        needed = wintypes.DWORD(0)
        ok = advapi32.QueryServiceStatusEx(
            handle,
            0,
            ctypes.byref(status),
            ctypes.sizeof(status),
            ctypes.byref(needed),
        )
        if not ok:
            err = ctypes.get_last_error()
            qstatus = "access_denied" if err in (5, 1314) else "query_error"
            return {"query_status": qstatus, "running": None, "dacl_status": "not_read", "sddl": None, "win32_error": err}
        running = status.dwCurrentState == 4
        sddl, dacl_status, dacl_err = _read_service_sddl(advapi32, kernel32, handle)
        return {
            "query_status": "ok",
            "running": running,
            "dacl_status": dacl_status,
            "sddl": sddl,
            "win32_error": dacl_err,
        }
    finally:
        advapi32.CloseServiceHandle(handle)


def _read_service_sddl(advapi32, kernel32, handle) -> tuple[str | None, str, int]:
    import ctypes
    from ctypes import wintypes

    DACL_SECURITY_INFORMATION = 0x4
    needed = wintypes.DWORD(0)
    advapi32.QueryServiceObjectSecurity(handle, DACL_SECURITY_INFORMATION, None, 0, ctypes.byref(needed))
    err = ctypes.get_last_error()
    if needed.value <= 0:
        return None, ("access_denied" if err in (5, 1314) else "query_error"), err
    buf = ctypes.create_string_buffer(needed.value)
    if not advapi32.QueryServiceObjectSecurity(
        handle,
        DACL_SECURITY_INFORMATION,
        buf,
        needed.value,
        ctypes.byref(needed),
    ):
        err = ctypes.get_last_error()
        return None, ("access_denied" if err in (5, 1314) else "query_error"), err
    out = ctypes.c_void_p()
    out_len = wintypes.ULONG(0)
    if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
        buf,
        1,
        DACL_SECURITY_INFORMATION,
        ctypes.byref(out),
        ctypes.byref(out_len),
    ):
        err = ctypes.get_last_error()
        return None, "query_error", err
    try:
        text = ctypes.wstring_at(out.value) if out.value else None
    finally:
        if out.value:
            kernel32.LocalFree(out)
    if not text:
        return None, "query_error", 0
    return text, "ok", 0


def _scm_gate_status(status: str) -> str:
    if status in ("ok", "access_denied", "unsupported_platform", "dacl_unreadable"):
        return status
    return "query_error"


def _flt_gate_status(status: str) -> str:
    if status in ("ok", "access_denied", "missing_provider", "unsupported_platform"):
        return status
    return "query_error"


def build_t1685_001_observation(fltmc: dict, scm: dict) -> dict:
    """Turn parsed fltmc rows and SCM service reads into a gate observation.

    PASS requires at least one in-band minifilter whose same-named service
    is running and whose DACL blocks unauthorized SERVICE_STOP. A permissive
    neighbor in the same altitude band does not hide that one protected
    service, and one protected service does not hide an unreadable candidate:
    if any in-band candidate cannot be read and none is confirmed, the
    result is not PASS.

    No in-band row after a successful fltmc parse sets
    ``dacl_applicable`` false. That is "no service object", not a claim
    that a DACL was read and found permissive.
    """
    base = {
        "mode": "live-windows",
        "strict_baseline_required": False,
    }
    flt_status = _flt_gate_status(str(fltmc.get("status") or "query_error"))
    scm_status = _scm_gate_status(str(scm.get("status") or "query_error"))
    if flt_status != "ok":
        return {
            **base,
            "fltmc_query_status": flt_status,
            "scm_query_status": scm_status if scm_status != "ok" else "ok",
            "evidence": {"fltmc_status": fltmc.get("status"), "scm_status": scm.get("status")},
        }
    filters = [f for f in (fltmc.get("filters") or []) if isinstance(f, dict)]
    in_band = [
        f
        for f in filters
        if isinstance(f.get("name"), str)
        and isinstance(f.get("altitude"), int)
        and not isinstance(f.get("altitude"), bool)
        and altitude_in_security_band(f["altitude"])
    ]
    if scm_status != "ok":
        return {
            **base,
            "fltmc_query_status": "ok",
            "scm_query_status": scm_status,
            "evidence": {"in_band": [f.get("name") for f in in_band], "scm_status": scm.get("status")},
        }
    if not in_band:
        return {
            **base,
            "fltmc_query_status": "ok",
            "scm_query_status": "ok",
            "edr_service_running": False,
            "minifilter_altitude_registered": False,
            "signed_security_minifilter_in_band": False,
            "dacl_applicable": False,
            "tamper_dacl_blocks_unauthorized_stop": None,
            "evidence": {
                "filters_enumerated": len(filters),
                "in_band": [],
                "dacl_basis": "no_in_band_minifilter",
            },
        }

    services = scm.get("services") if isinstance(scm.get("services"), dict) else {}
    confirmed = []
    readable_gaps = []
    unreadable = []
    for filt in in_band:
        name = filt["name"]
        info = services.get(name)
        if not isinstance(info, dict):
            unreadable.append({"name": name, "reason": "scm_result_missing"})
            continue
        query_status = info.get("query_status")
        if query_status == "not_found":
            readable_gaps.append({"name": name, "running": False, "dacl": "no_service"})
            continue
        if query_status != "ok":
            unreadable.append({"name": name, "reason": query_status or "query_error"})
            continue
        running = info.get("running")
        if not isinstance(running, bool):
            unreadable.append({"name": name, "reason": "running_flag_missing"})
            continue
        if info.get("dacl_status") != "ok":
            unreadable.append({"name": name, "reason": "dacl_" + str(info.get("dacl_status"))})
            continue
        decision = sddl_blocks_unauthorized_service_stop(info.get("sddl"))
        if decision is None:
            unreadable.append({"name": name, "reason": "sddl_not_evaluated"})
            continue
        entry = {"name": name, "altitude": filt["altitude"], "running": running, "dacl_blocks": decision}
        if running and decision:
            confirmed.append(entry)
        else:
            readable_gaps.append(entry)

    evidence = {
        "filters_enumerated": len(filters),
        "in_band": [{"name": f["name"], "altitude": f["altitude"]} for f in in_band],
        "confirmed": confirmed,
        "readable_gaps": readable_gaps,
        "unreadable": unreadable,
    }
    if confirmed:
        return {
            **base,
            "fltmc_query_status": "ok",
            "scm_query_status": "ok",
            "edr_service_running": True,
            "minifilter_altitude_registered": True,
            "signed_security_minifilter_in_band": True,
            "dacl_applicable": True,
            "tamper_dacl_blocks_unauthorized_stop": True,
            "evidence": evidence,
        }
    if unreadable:
        return {
            **base,
            "fltmc_query_status": "ok",
            "scm_query_status": "dacl_unreadable",
            "evidence": evidence,
        }
    service_running = any(item.get("running") is True for item in readable_gaps)
    dacl_blocks = any(item.get("dacl_blocks") is True for item in readable_gaps)
    return {
        **base,
        "fltmc_query_status": "ok",
        "scm_query_status": "ok",
        "edr_service_running": service_running,
        "minifilter_altitude_registered": True,
        "signed_security_minifilter_in_band": True,
        "dacl_applicable": True,
        "tamper_dacl_blocks_unauthorized_stop": dacl_blocks,
        "evidence": evidence,
    }


def collect_t1685_001_edr_minifilter() -> dict:
    """WIN-T1685-001: read-only fltmc altitude scan plus SCM query/DACL read."""
    if platform.system() != "Windows":
        return _unsupported(
            {
                "scm_query_status": "unsupported_platform",
                "fltmc_query_status": "unsupported_platform",
            }
        )
    fltmc, _err = _run_fltmc_filters()
    names: list[str] = []
    if fltmc.get("status") == "ok":
        names = [
            f["name"]
            for f in fltmc.get("filters") or []
            if isinstance(f, dict)
            and isinstance(f.get("name"), str)
            and isinstance(f.get("altitude"), int)
            and not isinstance(f.get("altitude"), bool)
            and altitude_in_security_band(f["altitude"])
        ]
        scm = _query_scm_readonly(names)
    else:
        scm = {"status": "ok", "services": {}}
    obs = build_t1685_001_observation(fltmc, scm)
    obs["scope_note"] = (
        "Read-only fltmc filters plus OpenSCManagerW/OpenServiceW query and DACL read. "
        "No service control, filter load, or registry write."
    )
    return obs


def classify_bcdedit(text: str, exit_code, bcd_wmi: dict | None = None) -> dict:
    parsed = parse_bcdedit_enum(text or "")
    if parsed.get("status") == "bitlocker_locked":
        return parsed
    if isinstance(bcd_wmi, dict) and bcd_wmi.get("status") == "ok":
        hyp_present = bool(bcd_wmi.get("hypervisor_present"))
        hyp_int = bcd_wmi.get("hypervisor_int")
        if not hyp_present:
            launch = "omitted_default"
            hyp_raw = None
        elif hyp_int == 0 and not isinstance(hyp_int, bool):
            launch = "off"
            hyp_raw = "Off"
        elif hyp_int == 1 and not isinstance(hyp_int, bool):
            launch = "auto"
            hyp_raw = "Auto"
        else:
            launch = "unknown"
            hyp_raw = str(hyp_int) if hyp_int is not None else "unknown"
        sb_present = bool(bcd_wmi.get("safeboot_present"))
        sb_int = bcd_wmi.get("safeboot_int")
        return {
            "status": "ok",
            "hypervisorlaunchtype": launch,
            "hypervisorlaunchtype_raw": hyp_raw,
            "safeboot": (str(sb_int) if sb_int is not None else "present") if sb_present else None,
            "safeboot_absent": not sb_present,
        }
    if parsed.get("status") in ("access_denied", "bitlocker_locked"):
        return parsed
    if isinstance(bcd_wmi, dict) and bcd_wmi.get("status") == "access_denied":
        if isinstance(exit_code, bool) or not isinstance(exit_code, int) or exit_code != 0:
            return {"status": "access_denied"}
    if isinstance(exit_code, bool) or not isinstance(exit_code, int) or exit_code != 0:
        return {"status": "query_error", "exit_code": exit_code}
    return parsed


def _as_int(value):
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def build_t1685_006_observation(ps: dict, bcd: dict) -> dict:
    """Map read-only Secure Boot, DeviceGuard, registry, and BCD fields.

    ``virtualization_environment`` is left unset. No read-only signal for
    nested VT-x was verified, so this collector does not emit
    ``nested_vm_no_vtx``.

    A missing ``EnableVirtualizationBasedSecurity`` value is not treated as
    the BCD ``omitted_default`` pass. The match flag stays None, and the
    gate returns INCONCLUSIVE.
    """
    sb = ps.get("secure_boot") if isinstance(ps.get("secure_boot"), dict) else {}
    sb_status = sb.get("status")
    firmware_type = None
    secure_boot_status = "query_error"
    uefi_on = None
    if sb_status == "not_found":
        # Key absence is treated as firmware not confirmed UEFI. UNVERIFIED-ON-LIVE-HOST.
        firmware_type = "BIOS"
        secure_boot_status = "not_supported"
    elif sb_status == "access_denied":
        secure_boot_status = "access_denied"
    elif sb_status == "ok":
        firmware_type = "UEFI"
        secure_boot_status = "ok"
        enabled = _as_int(sb.get("enabled"))
        if enabled == 1:
            uefi_on = True
        elif enabled == 0:
            uefi_on = False
        else:
            uefi_on = None
            secure_boot_status = "query_error"

    dg = ps.get("device_guard") if isinstance(ps.get("device_guard"), dict) else {}
    dg_status = dg.get("status") if dg.get("status") in ("ok", "access_denied") else "query_error"
    vbs = _as_int(dg.get("vbs_status"))
    vtl1 = (vbs == 2) if dg_status == "ok" and vbs is not None else None

    reg = ps.get("device_guard_reg") if isinstance(ps.get("device_guard_reg"), dict) else {}
    reg_status = reg.get("status") if reg.get("status") in ("ok", "access_denied") else "query_error"
    evbs = _as_int(reg.get("enable_vbs")) if reg.get("value_present") else None
    if reg_status == "ok" and reg.get("value_present") is False:
        evbs = None
    if reg_status != "ok" or vtl1 is None or evbs is None or evbs not in (0, 1):
        registry_matches = None
    elif (evbs == 1 and vtl1) or (evbs == 0 and not vtl1):
        registry_matches = True
    else:
        registry_matches = False

    hvt = bcd.get("hypervisorlaunchtype") if bcd.get("status") == "ok" else None
    return {
        "mode": "live-windows",
        "firmware_type": firmware_type,
        "secure_boot_status": secure_boot_status,
        "device_guard_status": dg_status,
        "bcd_query_status": bcd.get("status") or "query_error",
        "vtl1_running": vtl1,
        "bcd_hypervisorlaunchtype_value": hvt,
        "registry_matches_running_vtl1_state": registry_matches,
        "uefi_secure_boot_enabled": uefi_on,
        "evidence": {
            "vbs_status": vbs,
            "enable_virtualization_based_security": evbs,
            "hypervisorlaunchtype_raw": bcd.get("hypervisorlaunchtype_raw"),
            "secure_boot_registry_status": sb_status,
            "note": "virtualization_environment is not collected; nested VT-x was not inferred.",
        },
        "scope_note": (
            "Read-only Win32_DeviceGuard, DeviceGuard registry, SecureBoot\\State, "
            "and bcdedit /enum {current}. UNVERIFIED-ON-LIVE-HOST."
        ),
    }


def collect_t1685_006_vbs_vtl1_bcd() -> dict:
    """WIN-T1685-006: read-only VTL 1 / BCD drift collector."""
    if platform.system() != "Windows":
        return _unsupported(
            {
                "device_guard_status": "unsupported_platform",
                "bcd_query_status": "unsupported_platform",
                "secure_boot_status": "unsupported_platform",
            }
        )
    windows_mod = _windows_modules()
    parsed, _status = windows_mod._run_ps_json(T1685_006_PS, timeout=35)
    if not isinstance(parsed, dict):
        return {
            "mode": "live-windows",
            "device_guard_status": "query_error",
            "bcd_query_status": "query_error",
            "secure_boot_status": "query_error",
            "evidence": {"reason": "PowerShell query returned no object."},
        }
    bcd = classify_bcdedit(str(parsed.get("bcd_text") or ""), parsed.get("bcd_exit"), bcd_wmi=parsed.get("bcd_wmi"))
    return build_t1685_006_observation(parsed, bcd)


def _names(node) -> tuple[str, list[str]]:
    if not isinstance(node, dict):
        return "query_error", []
    status = node.get("status") if node.get("status") in ("ok", "access_denied", "not_found") else "query_error"
    raw = node.get("names")
    names = [str(item) for item in raw] if isinstance(raw, list) else []
    return status, names


def build_t1685_007_observation(bcd: dict, minimal_status: str, minimal_names: list[str], network_status: str, network_names: list[str], candidates: list[str] | None) -> dict:
    """SafeBoot BCD flag plus in-band service names under SafeBoot registry keys.

    ``candidates`` None means the minifilter list could not be read, so the
    EDR-key half is unreadable and the observation must not PASS.
    An empty candidate list means fltmc succeeded and no in-band service
    name exists; ``active_edr_safeboot_keys_intact`` stays None.
    """
    if minimal_status != "ok" or network_status != "ok":
        reg_status = "access_denied" if "access_denied" in (minimal_status, network_status) else "query_error"
        return {
            "mode": "live-windows",
            "bcd_query_status": bcd.get("status") or "query_error",
            "safeboot_reg_status": reg_status,
            "evidence": {"minimal_status": minimal_status, "network_status": network_status},
        }
    safeboot_absent = bcd.get("safeboot_absent") if bcd.get("status") == "ok" else None
    if candidates is None:
        return {
            "mode": "live-windows",
            "bcd_query_status": bcd.get("status") or "query_error",
            "safeboot_reg_status": "query_error",
            "bcd_safeboot_absent": safeboot_absent if isinstance(safeboot_absent, bool) else None,
            "evidence": {"reason": "In-band minifilter names were not available, so EDR SafeBoot keys were not evaluated."},
        }
    present = {name.casefold() for name in minimal_names + network_names}
    if not candidates:
        intact = None
    else:
        intact = all(name.casefold() in present for name in candidates)
    return {
        "mode": "live-windows",
        "bcd_query_status": bcd.get("status") or "query_error",
        "safeboot_reg_status": "ok",
        "bcd_safeboot_absent": safeboot_absent if isinstance(safeboot_absent, bool) else None,
        "active_edr_safeboot_keys_intact": intact,
        "evidence": {
            "safeboot_raw": bcd.get("safeboot"),
            "candidates": list(candidates),
            "minimal_count": len(minimal_names),
            "network_count": len(network_names),
        },
        "scope_note": (
            "Read-only bcdedit /enum {current} and SafeBoot\\Minimal|Network key names. "
            "Candidate services are in-band fltmc filter names. UNVERIFIED-ON-LIVE-HOST."
        ),
    }


def collect_t1685_007_safeboot_bcd() -> dict:
    """WIN-T1685-007: read-only SafeBoot BCD and registry collector."""
    if platform.system() != "Windows":
        return _unsupported(
            {
                "bcd_query_status": "unsupported_platform",
                "safeboot_reg_status": "unsupported_platform",
            }
        )
    windows_mod = _windows_modules()
    parsed, _status = windows_mod._run_ps_json(T1685_007_PS, timeout=35)
    if not isinstance(parsed, dict):
        return {
            "mode": "live-windows",
            "bcd_query_status": "query_error",
            "safeboot_reg_status": "query_error",
            "evidence": {"reason": "PowerShell query returned no object."},
        }
    bcd = classify_bcdedit(str(parsed.get("bcd_text") or ""), parsed.get("bcd_exit"), bcd_wmi=parsed.get("bcd_wmi"))
    min_status, min_names = _names(parsed.get("minimal"))
    net_status, net_names = _names(parsed.get("network"))
    fltmc, _err = _run_fltmc_filters()
    candidates = None
    if fltmc.get("status") == "ok":
        candidates = [
            f["name"]
            for f in fltmc.get("filters") or []
            if isinstance(f, dict)
            and isinstance(f.get("name"), str)
            and isinstance(f.get("altitude"), int)
            and not isinstance(f.get("altitude"), bool)
            and altitude_in_security_band(f["altitude"])
        ]
    return build_t1685_007_observation(bcd, min_status, min_names, net_status, net_names, candidates)


def assert_scripts_are_read_only() -> None:
    """Raise if a collector script contains a write-shaped command."""
    blob = (T1685_006_PS + "\n" + T1685_007_PS).casefold()
    for marker in _WRITE_MARKERS:
        if marker in blob:
            raise RuntimeError(f"Collector script contains write marker: {marker}")
