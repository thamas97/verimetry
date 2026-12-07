"""Pure parsers for read-only Windows collector output.

These functions do not call Windows APIs. Collectors in ``windows.py`` and
``t1685_live.py`` own the queries; verdict gates in ``core.py`` own PASS /
FAIL / INCONCLUSIVE. Nothing here writes to the host.

Live output shapes (``fltmc``, ``logman query -ets``, ``bcdedit /enum``,
``WScript.Shell.LogEvent`` provider name) are parsed as documented and are
UNVERIFIED-ON-LIVE-HOST until run on a real Windows machine.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta

# WScript.Shell.LogEvent type 4 is an informational Application event.
# eventcreate /T INFORMATION /ID 999 /L APPLICATION uses the id we pass.
# Provider names below are the usual sources for those tools.
# UNVERIFIED-ON-LIVE-HOST: confirm WSH / event id 4 and EventCreate / 999.
# Docs: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/eventcreate
MARKER_METHOD_PROVENANCE = {
    "WScript.Shell.LogEvent": {"provider": "WSH", "event_id": 4},
    "eventcreate": {"provider": "EventCreate", "event_id": 999},
}

# Five seconds covers event-timestamp rounding between the collector clock
# and the log record. It is not a measured Windows guarantee.
MARKER_TIME_TOLERANCE_SECONDS = 5

# Microsoft FSFilter altitude allocations:
# https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/allocated-altitudes
# https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/load-order-groups-and-altitudes
FSFILTER_ANTIVIRUS_MIN = 320000
FSFILTER_ANTIVIRUS_MAX = 329999
FSFILTER_ACTIVITY_MONITOR_MIN = 360000
FSFILTER_ACTIVITY_MONITOR_MAX = 389999

# Service SDDL two-letter rights. WP is SERVICE_STOP.
# https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights
# https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-string-format
SERVICE_STOP = 0x0020
GENERIC_ALL = 0x10000000

# SDDL aliases that may hold SERVICE_STOP without counting as unauthorized.
# BA (Administrators), WD (Everyone), AU, IU, and SU are not in this set:
# the T1685.001 gate treats non-TrustedInstaller / non-service stop rights
# as permissive.
# https://learn.microsoft.com/en-us/windows/win32/secauthz/sid-strings
_PROTECTED_SDDL_ALIASES = frozenset({"SY", "LS", "NS"})
_TRUSTED_INSTALLER_SID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

_LOSS_LINE = re.compile(
    r"^\s*(Events Lost|Log Buffers Lost|Real Time Buffers Lost)\s*:\s*(\d+)\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_ACCESS_DENIED = re.compile(
    r"access is denied|0x80070005|0x801f0005|0x80070522|zugriff verweigert|acc[eè]s refus[eé]|acceso denegado",
    re.IGNORECASE,
)
_ACE_RE = re.compile(r"\(([A-Za-z]+);([^;]*);([^;]*);([^;]*);([^;]*);([^)]*)\)")
_BCD_FIELD = re.compile(r"^(\S+)\s{2,}(\S.*)$")


def parse_logman_loss_counters(text: str | None) -> dict | None:
    """Parse ``logman query <session> -ets`` loss lines.

    Returns integers for Events Lost, Log Buffers Lost, and Real Time
    Buffers Lost, or None when the text is missing, access-denied, or
    incomplete. Never substitutes zero for an unreadable counter.

    ``logman query -ets`` is a query of an existing session.
    https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/logman-query
    The counters come from EVENT_TRACE_PROPERTIES and are session-lifetime
    totals, not a count limited to this run. UNVERIFIED-ON-LIVE-HOST.
    """
    if not isinstance(text, str) or not text.strip():
        return None
    if _ACCESS_DENIED.search(text):
        return None
    found: dict[str, int] = {}
    for match in _LOSS_LINE.finditer(text):
        found[match.group(1).casefold()] = int(match.group(2))
    needed = ("events lost", "log buffers lost", "real time buffers lost")
    if any(key not in found for key in needed):
        return None
    return {
        "events_lost": found["events lost"],
        "log_buffers_lost": found["log buffers lost"],
        "realtime_buffers_lost": found["real time buffers lost"],
    }


def combine_session_loss(parsed_by_session: dict[str, dict | None]) -> tuple[str, dict | None]:
    """Combine per-session loss counters.

    ``parsed_by_session`` values are parser results or None when that
    session's counters could not be read. If any required session is
    unreadable, the combined status is ``unreadable`` and totals are None.
    """
    if not parsed_by_session:
        return "unreadable", None
    totals = {"events_lost": 0, "log_buffers_lost": 0, "realtime_buffers_lost": 0}
    for parsed in parsed_by_session.values():
        if not isinstance(parsed, dict):
            return "unreadable", None
        for key in totals:
            value = parsed.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                return "unreadable", None
            totals[key] += value
    return "ok", totals


def marker_provenance_ok(
    record,
    method: str,
    start: datetime,
    end: datetime,
    tolerance_seconds: int = MARKER_TIME_TOLERANCE_SECONDS,
) -> bool:
    """True only when provider, event id, and record time all match this run.

    A copied marker string from another source or outside the run window is
    not provenance. Timezone-naive timestamps are rejected.
    """
    spec = MARKER_METHOD_PROVENANCE.get(method)
    if spec is None or not isinstance(record, dict):
        return False
    provider = record.get("provider")
    event_id = record.get("event_id")
    event_time = record.get("event_time")
    if not isinstance(provider, str) or provider.casefold() != spec["provider"].casefold():
        return False
    if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id != spec["event_id"]:
        return False
    if not isinstance(event_time, str) or not event_time.strip():
        return False
    if start.tzinfo is None or end.tzinfo is None:
        return False
    try:
        stamp = datetime.fromisoformat(event_time)
    except ValueError:
        return False
    if stamp.tzinfo is None:
        return False
    slack = timedelta(seconds=tolerance_seconds)
    return (start - slack) <= stamp <= (end + slack)


def altitude_in_security_band(altitude: int) -> bool:
    """True for FSFilter Anti-Virus or Activity Monitor altitudes."""
    if isinstance(altitude, bool) or not isinstance(altitude, int):
        return False
    return (FSFILTER_ANTIVIRUS_MIN <= altitude <= FSFILTER_ANTIVIRUS_MAX) or (
        FSFILTER_ACTIVITY_MONITOR_MIN <= altitude <= FSFILTER_ACTIVITY_MONITOR_MAX
    )


def parse_fltmc_filters(text: str | None) -> dict:
    """Parse ``fltmc filters`` text into ``{status, filters}``.

    Status is ``ok`` only when at least one data row was parsed. A header
    with no data rows is ``unparsed`` so an empty or unexpected layout
    cannot be treated as "no minifilter". Access denied is separate.

    Column layout used here (name, instance count, altitude, frame) follows
    ``fltmc filters`` as documented with Filter Manager. UNVERIFIED-ON-LIVE-HOST.
    https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/filter-manager-concepts
    """
    if not isinstance(text, str) or not text.strip():
        return {"status": "query_error", "filters": []}
    if _ACCESS_DENIED.search(text):
        return {"status": "access_denied", "filters": []}
    filters = []
    for line in text.splitlines():
        raw = line.strip()
        if not raw or raw.lower().startswith("filter name") or set(raw) <= set("- "):
            continue
        parts = raw.split()
        if len(parts) < 4:
            continue
        name, inst_s, alt_s, frame_s = parts[0], parts[-3], parts[-2], parts[-1]
        if not (
            inst_s.isascii()
            and inst_s.isdigit()
            and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", alt_s)
            and frame_s.isascii()
            and frame_s.isdigit()
        ):
            continue
        filters.append(
            {
                "name": name,
                "instances": int(inst_s),
                "altitude": int(alt_s.split(".", 1)[0]),
                "frame": int(frame_s),
            }
        )
    if not filters:
        return {"status": "unparsed", "filters": []}
    return {"status": "ok", "filters": filters}


def _rights_include_service_stop(rights: str) -> bool | None:
    token = rights.strip().upper()
    if not token:
        return False
    if token.startswith("0X"):
        try:
            mask = int(token, 16)
        except ValueError:
            return None
        return bool(mask & SERVICE_STOP or mask & GENERIC_ALL)
    if len(token) % 2 != 0:
        return None
    pairs = [token[i : i + 2] for i in range(0, len(token), 2)]
    return "WP" in pairs or "GA" in pairs


def _sid_may_hold_service_stop(sid: str) -> bool:
    token = sid.strip().upper()
    if token in _PROTECTED_SDDL_ALIASES:
        return True
    if token == _TRUSTED_INSTALLER_SID.upper():
        return True
    return token.startswith("S-1-5-80-")


def sddl_blocks_unauthorized_service_stop(sddl: str | None) -> bool | None:
    """Return whether a service SDDL DACL blocks unauthorized SERVICE_STOP.

    True: DACL is present and every allow ACE that grants SERVICE_STOP
    (``WP`` or ``GA``) names only Local System, Local Service, Network
    Service, TrustedInstaller, or an NT SERVICE SID (``S-1-5-80-*``).
    An empty DACL (``D:`` with no ACEs) denies everyone and returns True.
    A missing ``D:`` section is a NULL DACL, which grants all access, so
    the result is False.
    https://learn.microsoft.com/en-us/windows/win32/secauthz/null-dacls-and-empty-dacls

    None: the SDDL has a deny ACE, an ACE this parser does not understand,
    or a rights token that is not a clean two-letter list. Full Windows
    ACL canonical order is not implemented. Callers must not turn None
    into PASS or FAIL.
    """
    if not isinstance(sddl, str) or not sddl.strip():
        return None
    if "D:" not in sddl:
        return False
    rest = sddl.split("D:", 1)[1]
    sacl_at = rest.find("S:")
    dacl_body = rest if sacl_at < 0 else rest[:sacl_at]
    dacl_body = re.sub(r"\s+", "", dacl_body)
    # Protected / auto-inherit flags sit in front of the first ACE: D:P(...), D:AI(...), or empty D:P / D:PAI.
    dacl_body = re.sub(r"^(?:P|AR|AI)+(?=\(|$)", "", dacl_body, flags=re.IGNORECASE)
    dacl_body = re.sub(r"^[A-Za-z]+(?=\()", "", dacl_body)
    if "(" not in dacl_body:
        return True if dacl_body == "" else None
    aces = list(_ACE_RE.finditer(dacl_body))
    if not aces:
        return None
    consumed = "".join(match.group(0) for match in aces)
    if consumed != dacl_body:
        return None
    saw_stop_allow = False
    for match in aces:
        ace_type = match.group(1).upper()
        rights = match.group(3)
        sid = match.group(6)
        if ace_type == "D":
            return None
        if ace_type != "A":
            return None
        includes = _rights_include_service_stop(rights)
        if includes is None:
            return None
        if not includes:
            continue
        saw_stop_allow = True
        if not _sid_may_hold_service_stop(sid):
            return False
    if not saw_stop_allow and any(match.group(1).upper() == "A" for match in aces):
        # Allow ACEs exist but none grant SERVICE_STOP. That blocks stop.
        return True
    return True


def parse_bcdedit_enum(text: str | None) -> dict:
    """Parse ``bcdedit /enum {current}`` text.

    ``hypervisorlaunchtype`` maps to ``auto``, ``off``, ``omitted_default``,
    or ``unknown``. A missing key is ``omitted_default`` only when the
    text looks like a boot-loader enum (contains ``Windows Boot Loader``,
    ``{current}``, localized equivalents, or ``winload``). Other values
    are ``unknown`` and must not be coerced.

    ``bcdedit /enum`` is read-only.
    https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--enum
    Element ``safeboot`` is BcdOSLoaderBoolean_SafeBoot (0x25000080) when
    present. https://learn.microsoft.com/en-us/windows/win32/bcd/bcd-enumerations
    Output layout is UNVERIFIED-ON-LIVE-HOST.
    """
    if not isinstance(text, str) or not text.strip():
        return {"status": "query_error"}
    if _ACCESS_DENIED.search(text):
        return {"status": "access_denied"}
    lowered = text.casefold()
    if "bitlocker" in lowered and any(token in lowered for token in ("lock", "recovery", "protected")):
        return {"status": "bitlocker_locked"}
    boot_markers = (
        "windows boot loader",
        "{current}",
        "{aktuell}",
        "{actuel}",
        "{actual}",
        "{fa926493-6f1c-4193-a414-58f0b2456d1e}",
        "winload",
    )
    if not any(marker in lowered for marker in boot_markers):
        return {"status": "query_error"}
    fields: dict[str, str] = {}
    for line in text.splitlines():
        match = _BCD_FIELD.match(line.rstrip())
        if not match:
            continue
        fields[match.group(1).casefold()] = match.group(2).strip()
    raw = fields.get("hypervisorlaunchtype")
    if raw is None:
        launch = "omitted_default"
    elif raw.casefold() == "auto":
        launch = "auto"
    elif raw.casefold() == "off":
        launch = "off"
    else:
        launch = "unknown"
    safeboot = fields.get("safeboot")
    return {
        "status": "ok",
        "hypervisorlaunchtype": launch,
        "hypervisorlaunchtype_raw": raw,
        "safeboot": safeboot,
        "safeboot_absent": safeboot is None,
    }


def interpret_hvci_registry_enabled(status: str, enabled, value_present: bool) -> tuple[str, bool | None]:
    """Map the HVCI scenario registry value to a boolean.

    ``HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity``
    value ``Enabled``. Microsoft documents ``1`` as on.
    https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity

    ``0`` is off. ``1`` and ``2`` are treated as configured-on (``2`` is the
    UEFI-lock form used by some baselines). Any other integer is
    ``unrecognized_value`` and does not become true or false. A readable
    key or value that is absent is off (successfully read, not enabled).
    Access errors stay unreadable. UNVERIFIED-ON-LIVE-HOST.
    """
    if status != "ok":
        return status or "query_error", None
    if enabled is None and not value_present:
        return "ok", False
    if isinstance(enabled, bool) or not isinstance(enabled, int):
        return "query_error", None
    if enabled in (1, 2):
        return "ok", True
    if enabled == 0:
        return "ok", False
    return "unrecognized_value", None
