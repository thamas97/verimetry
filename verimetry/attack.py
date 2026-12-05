"""ATT&CK v20 mappings for Verimetry checks.

Verified against Enterprise ATT&CK STIX collection 20.1 (the current v20
line) and the technique pages on https://attack.mitre.org/. T1562 Impair
Defenses is revoked-by T1685. Check id strings such as
``WIN-T1685-003-ETW-SYSCALL`` stay unchanged so existing receipts still
verify. ``attack_id`` is the current technique. ``attack_alias`` records a
number embedded in the check id when that number is not the current technique.

``fit`` is ``match`` when the technique describes the behavior the check
measures, ``partial`` when only part of the check has a current technique,
and ``none`` when the check is not an adversary technique.
"""
from __future__ import annotations

ATTACK_VERSION = "v20"
ATTACK_STIX_VERSION = "20.1"

# Inventory rows are not assessment checks. They use the same version.
INVENTORY_ATTACK = {
    "os": {
        "attack_ids": ["T1082"],
        "fit": "match",
        "note": "Reading Win32_OperatingSystem is system information discovery. T1082 is still current.",
    },
    "defender": {
        "attack_ids": ["T1685"],
        "fit": "match",
        "note": "Defender on/off is disable-or-modify-tools. T1562.001 was revoked-by T1685. T1685.001 is Windows Event Log, not antivirus.",
    },
    "firewall": {
        "attack_ids": ["T1686.003"],
        "fit": "match",
        "note": "Windows firewall profiles. T1562.004 was revoked-by T1686. T1686.003 is Windows Host Firewall.",
    },
    "hotfixes": {
        "attack_ids": ["T1068"],
        "fit": "partial",
        "note": "A hotfix list is not an exploit. T1068 is still Exploitation for Privilege Escalation and is only a loose label for patch posture.",
    },
    "audit_process_creation": {
        "attack_ids": ["T1685.001"],
        "fit": "match",
        "note": "Process-creation audit policy is Windows Event Log configuration. T1685.001 names that audit policy. T1059 and T1047 do not.",
    },
}

ATTACK_MAPPING = {
    "WIN-4688-CANARY": {
        "attack_ids": ["T1685.001"],
        "attack_alias": "",
        "fit": "match",
        "previous_ids": ["T1059"],
        "note": "The canary checks that a process-creation event was recorded. T1685.001 Disable or Modify Windows Event Log names process creation and audit policy. T1059 is use of a command interpreter and is still current, but it is not what this check measures.",
    },
    "WIN-ETW-INTEGRITY": {
        "attack_ids": ["T1685"],
        "attack_alias": "",
        "fit": "partial",
        "previous_ids": ["T1562.006"],
        "note": "T1562.006 Indicator Blocking was revoked-by T1685. The T1685 description names disabling or redirecting ETW. No v20 subtechnique is ETW-specific. T1685.003 is Modify or Spoof Tool UI.",
    },
    "WIN-KERNEL-PPL-HVCI": {
        "attack_ids": ["T1553.006"],
        "attack_alias": "",
        "fit": "partial",
        "previous_ids": ["T1068", "T1562.001"],
        "note": "The check reads HVCI / code-integrity enforcement. T1553.006 Code Signing Policy Modification is the closest current Windows technique (it cites bcdedit and signature enforcement). T1068 is exploitation and does not match. T1562.001 was revoked-by T1685, which is security-tool tampering rather than HVCI. RunAsPPL and CodeIntegrity log readability have no dedicated v20 technique.",
    },
    "WIN-XPROC-HANDLE": {
        "attack_ids": ["T1106", "T1055"],
        "attack_alias": "",
        "fit": "match",
        "previous_ids": ["T1106", "T1055"],
        "note": "The check opens a process with kernel32.OpenProcess and looks for handle telemetry. T1106 Native API and T1055 Process Injection are still current.",
    },
    "WIN-LSA-SSP-AUDIT": {
        "attack_ids": ["T1547.005"],
        "attack_alias": "",
        "fit": "match",
        "previous_ids": ["T1547.005"],
        "note": "The check inspects the LSA Security Packages key and its audit SACL. T1547.005 Security Support Provider is still current and was not revoked.",
    },
    "WIN-CMDLINE-WMI": {
        "attack_ids": ["T1047", "T1685.001"],
        "attack_alias": "",
        "fit": "match",
        "previous_ids": ["T1047"],
        "note": "The WMI-Activity half is T1047, still current. The Event 4688 command-line half is Windows event-log audit policy, T1685.001.",
    },
    "WIN-ASSURANCE-COMPARE": {
        "attack_ids": [],
        "attack_alias": "",
        "fit": "none",
        "previous_ids": ["T1685", "T1562", "T1068", "T1055", "T1547", "T1047"],
        "note": "A comparison of two assessment runs is not an adversary technique. The previous label included revoked T1562. Child checks carry their own attack_id values.",
    },
    "WIN-T1685-001-EDR-MINIFILTER": {
        "attack_ids": ["T1685"],
        "attack_alias": "T1685.001",
        "fit": "partial",
        "previous_ids": ["T1685.001", "T1562.001"],
        "note": "The check looks for an in-band security minifilter and a service DACL. That is Disable or Modify Tools, parent T1685, whose description names EDR, antivirus, and stopping services. T1685.001 is now Disable or Modify Windows Event Log. The 001 in the check id is an alias, not that subtechnique. No v20 subtechnique is minifilter unload.",
    },
    "WIN-T1685-002-CLOUD-LOG": {
        "attack_ids": ["T1685.002"],
        "attack_alias": "",
        "fit": "partial",
        "previous_ids": ["T1685.002", "T1562.008"],
        "note": "T1562.008 was revoked-by T1685.002 Disable or Modify Cloud Log. The check's sink-hash, multi-region, and log-validation gates match that description. v20 platforms for T1685.002 are IaaS, SaaS, Identity Provider, and Office Suite, not a Windows host forwarder.",
    },
    "WIN-T1685-003-ETW-SYSCALL": {
        "attack_ids": ["T1685"],
        "attack_alias": "T1685.003",
        "fit": "partial",
        "previous_ids": ["T1685.003", "T1562.006", "T1562.003"],
        "note": "The check classifies ntdll!NtTraceEvent patches and autologgers. T1685 names ETW bypasses. T1685.003 is Modify or Spoof Tool UI. T1562.006 was revoked-by T1685. T1562.003 was revoked-by T1690 Prevent Command History Logging, which is not this check. The 003 in the check id is an alias.",
    },
    "WIN-T1685-004-FIREWALL-WFP": {
        "attack_ids": ["T1686.003"],
        "attack_alias": "T1685.004",
        "fit": "match",
        "previous_ids": ["T1685.004", "T1562.004"],
        "note": "The check reads Windows Firewall profiles and WFP filters. T1686.003 is Windows Host Firewall. T1562.004 was revoked-by T1686. T1685.004 is Disable or Modify Linux Audit System Log. The 004 in the check id is an alias.",
    },
    "WIN-T1685-005-USN-EVTX": {
        "attack_ids": ["T1685.005", "T1070"],
        "attack_alias": "",
        "fit": "partial",
        "previous_ids": ["T1685.005", "T1070.001"],
        "note": "Event 1102/104 and .evtx continuity are T1685.005 Clear Windows Event Logs. T1070.001 was revoked-by T1685.005. The USN journal half has no v20 subtechnique; T1070 Indicator Removal is the current parent and is not revoked. The 005 in the check id matches T1685.005 for the event-log half only.",
    },
    "WIN-T1685-006-VBS-VTL1-BCD": {
        "attack_ids": ["T1689"],
        "attack_alias": "T1685.006",
        "fit": "partial",
        "previous_ids": ["T1685.006", "T1562.001", "T1068"],
        "note": "The Secure Boot reading is closest to T1689 Downgrade Attack, which names bypassing Secure Boot via the boot manager. Staged hypervisorlaunchtype Off and VTL 1 not running have no dedicated v20 technique. T1685.006 is Clear Linux or Mac System Logs. T1562.001 was revoked-by T1685. T1068 is exploitation. The 006 in the check id is an alias.",
    },
    "WIN-T1685-007-SAFEBOOT-BCD": {
        "attack_ids": ["T1688"],
        "attack_alias": "T1685.007",
        "fit": "match",
        "previous_ids": ["T1685.007", "T1562.009"],
        "note": "The check reads a staged BCD safeboot value and SafeBoot service keys. T1688 Safe Mode Boot describes BCD safe-mode staging. T1562.009 was revoked-by T1688. T1685.007 is Impair Autonomous Defenses. The 007 in the check id is an alias.",
    },
}


def apply_attack_mapping(specs: dict) -> None:
    """Copy the mapping onto check specs. Check ids and rule versions are not changed."""
    missing = sorted(set(specs) - set(ATTACK_MAPPING))
    extra = sorted(set(ATTACK_MAPPING) - set(specs))
    if missing or extra:
        raise RuntimeError(f"ATTACK_MAPPING does not match TEST_SPECS missing={missing} extra={extra}")
    for check_id, spec in specs.items():
        row = ATTACK_MAPPING[check_id]
        attack_ids = list(row["attack_ids"])
        spec["attack_ids"] = attack_ids
        spec["attack_id"] = attack_ids[0] if attack_ids else ""
        spec["attack_version"] = ATTACK_VERSION
        spec["attack_alias"] = row.get("attack_alias") or ""
        spec["attack_fit"] = row["fit"]
        spec["attack_note"] = row["note"]
        spec["mitre_attack"] = " / ".join(attack_ids)
