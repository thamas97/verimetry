"""Central, immutable MITRE ATT&CK and PCI-DSS v4.0.1 / SOC 2 crosswalk registry."""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
import re
from types import MappingProxyType
from typing import Any

MITRE_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


@dataclass(frozen=True)
class MitreTechnique(Mapping[str, str]):
    """Immutable MITRE ATT&CK technique reference supporting both attribute and dict access."""

    id: str
    name: str

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not MITRE_TECHNIQUE_ID_RE.match(self.id):
            raise ValueError(f"Invalid MITRE ATT&CK technique ID {self.id!r}; expected ^T\\d{{4}}(\\.\\d{{3}})?$")
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError(f"MITRE technique {self.id} must have a non-empty name")

    def __getitem__(self, key: str) -> str:
        if key == "id":
            return self.id
        if key == "name":
            return self.name
        raise KeyError(key)

    def __iter__(self) -> Iterator[str]:
        yield "id"
        yield "name"

    def __len__(self) -> int:
        return 2

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "name": self.name}


@dataclass(frozen=True)
class CheckMapping(Mapping[str, Any]):
    """Immutable MITRE ATT&CK + PCI-DSS v4.0.1 + SOC 2 mapping entry for a single Verimetry check."""

    tactic: str
    techniques: tuple[MitreTechnique, ...]
    pci_dss_refs: tuple[str, ...]
    soc2_refs: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.tactic, str) or not self.tactic.strip():
            raise ValueError("CheckMapping.tactic must be a non-empty string")
        if not self.techniques:
            raise ValueError("CheckMapping.techniques must not be empty")
        if not self.pci_dss_refs:
            raise ValueError("CheckMapping.pci_dss_refs must not be empty")
        if not self.soc2_refs:
            raise ValueError("CheckMapping.soc2_refs must not be empty")

    def __getitem__(self, key: str) -> Any:
        if key == "tactic":
            return self.tactic
        if key == "techniques":
            return self.techniques
        if key == "pci_dss_refs":
            return self.pci_dss_refs
        if key == "soc2_refs":
            return self.soc2_refs
        raise KeyError(key)

    def __iter__(self) -> Iterator[str]:
        yield "tactic"
        yield "techniques"
        yield "pci_dss_refs"
        yield "soc2_refs"

    def __len__(self) -> int:
        return 4

    @property
    def technique_ids(self) -> tuple[str, ...]:
        return tuple(t.id for t in self.techniques)

    @property
    def mitre_attack_str(self) -> str:
        return " / ".join(t.id for t in self.techniques)

    @property
    def compliance_refs(self) -> tuple[str, ...]:
        return self.pci_dss_refs + self.soc2_refs

    def to_receipt_mitre(self) -> dict[str, Any]:
        return {
            "tactic": self.tactic,
            "techniques": [t.to_dict() for t in self.techniques],
        }


def compact_compliance_pills(refs: Iterable[str] | None) -> tuple[str, ...]:
    """Group atomic control refs (e.g. 'PCI-DSS 4.0.1: 10.2') into compact framework pills for Customer View."""
    if not refs:
        return ()
    grouped: dict[str, list[str]] = {}
    ungrouped: list[str] = []
    for raw in refs:
        text = str(raw).strip()
        if not text:
            continue
        if ":" in text:
            framework, item = text.split(":", 1)
            fw = framework.strip()
            parts = [p.strip() for p in item.split(",") if p.strip()]
            bucket = grouped.setdefault(fw, [])
            for p in parts:
                if p not in bucket:
                    bucket.append(p)
        else:
            if text not in ungrouped:
                ungrouped.append(text)
    result = [f"{fw}: {', '.join(items)}" for fw, items in grouped.items() if items]
    result.extend(ungrouped)
    return tuple(result)


_TECH_T1003_001 = MitreTechnique("T1003.001", "OS Credential Dumping: LSASS Memory")
_TECH_T1047 = MitreTechnique("T1047", "Windows Management Instrumentation")
_TECH_T1055 = MitreTechnique("T1055", "Process Injection")
_TECH_T1059 = MitreTechnique("T1059", "Command and Scripting Interpreter")
_TECH_T1068 = MitreTechnique("T1068", "Exploitation for Privilege Escalation")
_TECH_T1070_001 = MitreTechnique("T1070.001", "Indicator Removal: Clear Windows Event Logs")
_TECH_T1082 = MitreTechnique("T1082", "System Information Discovery")
_TECH_T1106 = MitreTechnique("T1106", "Native API")
_TECH_T1190 = MitreTechnique("T1190", "Exploit Public-Facing Application")
_TECH_T1547_005 = MitreTechnique("T1547.005", "Boot or Logon Autostart Execution: Security Support Provider")
_TECH_T1556 = MitreTechnique("T1556", "Modify Authentication Process")
_TECH_T1562_001 = MitreTechnique("T1562.001", "Impair Defenses: Disable or Modify Tools")
_TECH_T1562_002 = MitreTechnique("T1562.002", "Impair Defenses: Disable Windows Event Logging")
_TECH_T1562_003 = MitreTechnique("T1562.003", "Impair Defenses: Impair Command History Logging")
_TECH_T1562_004 = MitreTechnique("T1562.004", "Impair Defenses: Disable or Modify System Firewall")
_TECH_T1562_006 = MitreTechnique("T1562.006", "Impair Defenses: Indicator Blocking")
_TECH_T1562_008 = MitreTechnique("T1562.008", "Impair Defenses: Disable or Modify Cloud Logs")
_TECH_T1562_009 = MitreTechnique("T1562.009", "Impair Defenses: Safe Mode Boot")
_TECH_T1685 = MitreTechnique("T1685", "Impair Defenses: Telemetry & Control Drift")
_TECH_T1685_001 = MitreTechnique("T1685.001", "Endpoint Security Service & Driver Tampering")
_TECH_T1685_002 = MitreTechnique("T1685.002", "Cloud & Hybrid Audit Log Pipeline Blindness")
_TECH_T1685_003 = MitreTechnique("T1685.003", "Windows Event Log & ETW Session Blinding")
_TECH_T1685_004 = MitreTechnique("T1685.004", "Host Firewall & Network Telemetry Filtering")
_TECH_T1685_005 = MitreTechnique("T1685.005", "Indicators on Host Removal & USN Journal Truncation")
_TECH_T1685_006 = MitreTechnique("T1685.006", "Boot Configuration & VBS / VTL 1 Downgrade")
_TECH_T1685_007 = MitreTechnique("T1685.007", "Safe Mode & Recovery Environment Boot Tampering")


CHECK_MAPPINGS: Mapping[str, CheckMapping] = MappingProxyType(
    {
        "WIN-4688-CANARY": CheckMapping(
            tactic="Execution / Defense Evasion",
            techniques=(_TECH_T1059, _TECH_T1562_002),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1.2",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2",),
        ),
        "WIN-ETW-INTEGRITY": CheckMapping(
            tactic="Defense Evasion",
            techniques=(_TECH_T1562_006, _TECH_T1562_002),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.3",
                "PCI-DSS 4.0.1: 10.5",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2",),
        ),
        "WIN-KERNEL-PPL-HVCI": CheckMapping(
            tactic="Defense Evasion / Credential Access",
            techniques=(_TECH_T1068, _TECH_T1562_001, _TECH_T1003_001),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 8.2",
                "PCI-DSS 4.0.1: 8.3",
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC6.1", "SOC 2: CC7.2"),
        ),
        "WIN-XPROC-HANDLE": CheckMapping(
            tactic="Credential Access / Defense Evasion",
            techniques=(_TECH_T1003_001, _TECH_T1055, _TECH_T1106),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 8.2",
                "PCI-DSS 4.0.1: 8.3",
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
            ),
            soc2_refs=("SOC 2: CC6.1", "SOC 2: CC7.2"),
        ),
        "WIN-LSA-SSP-AUDIT": CheckMapping(
            tactic="Credential Access / Persistence",
            techniques=(_TECH_T1547_005, _TECH_T1003_001, _TECH_T1556, _TECH_T1562_002),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 8.2",
                "PCI-DSS 4.0.1: 8.3",
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.3",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC6.1", "SOC 2: CC7.2"),
        ),
        "WIN-CMDLINE-WMI": CheckMapping(
            tactic="Execution / Persistence",
            techniques=(_TECH_T1059, _TECH_T1047, _TECH_T1562_002),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 6.4.3",
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1.2",
                "PCI-DSS 4.0.1: 11.6.1",
            ),
            soc2_refs=("SOC 2: CC7.2", "SOC 2: CC8.1"),
        ),
        "WIN-ASSURANCE-COMPARE": CheckMapping(
            tactic="Defense Evasion / Post-Change Assurance",
            techniques=(_TECH_T1685, _TECH_T1562_001, _TECH_T1562_002, _TECH_T1562_006),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 6.3",
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.7.2",
                "PCI-DSS 4.0.1: 11.3",
                "PCI-DSS 4.0.1: 11.4",
            ),
            soc2_refs=("SOC 2: CC7.2", "SOC 2: CC8.1"),
        ),
        "WIN-T1685-001-EDR-MINIFILTER": CheckMapping(
            tactic="Defense Evasion",
            techniques=(_TECH_T1685_001, _TECH_T1562_001),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 5.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC6.8", "SOC 2: CC7.2"),
        ),
        "WIN-T1685-002-CLOUD-LOG": CheckMapping(
            tactic="Defense Evasion",
            techniques=(_TECH_T1685_002, _TECH_T1562_008, _TECH_T1562_002),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.3",
                "PCI-DSS 4.0.1: 10.5",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2",),
        ),
        "WIN-T1685-003-ETW-SYSCALL": CheckMapping(
            tactic="Defense Evasion",
            techniques=(_TECH_T1685_003, _TECH_T1562_006, _TECH_T1562_002, _TECH_T1562_003),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.3",
                "PCI-DSS 4.0.1: 10.5",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2",),
        ),
        "WIN-T1685-004-FIREWALL-WFP": CheckMapping(
            tactic="Defense Evasion",
            techniques=(_TECH_T1685_004, _TECH_T1562_004),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 1.4",
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC6.6", "SOC 2: CC7.2"),
        ),
        "WIN-T1685-005-USN-EVTX": CheckMapping(
            tactic="Defense Evasion",
            techniques=(_TECH_T1685_005, _TECH_T1070_001, _TECH_T1562_002),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.3",
                "PCI-DSS 4.0.1: 10.5",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2", "SOC 2: CC7.3"),
        ),
        "WIN-T1685-006-VBS-VTL1-BCD": CheckMapping(
            tactic="Defense Evasion / Credential Access",
            techniques=(_TECH_T1685_006, _TECH_T1562_001, _TECH_T1068, _TECH_T1003_001),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 2.2",
                "PCI-DSS 4.0.1: 8.2",
                "PCI-DSS 4.0.1: 8.3",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC6.1", "SOC 2: CC7.1", "SOC 2: CC7.2"),
        ),
        "WIN-T1685-007-SAFEBOOT-BCD": CheckMapping(
            tactic="Defense Evasion",
            techniques=(_TECH_T1685_007, _TECH_T1562_009, _TECH_T1562_001),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 2.2",
                "PCI-DSS 4.0.1: 5.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC6.8", "SOC 2: CC7.2"),
        ),
    }
)


COMPARISON_DRIFT_CONTEXT: Mapping[str, Any] = MappingProxyType(
    {
        "techniques": (_TECH_T1190,),
        "pci_dss_refs": (
            "PCI-DSS 4.0.1: 6.3",
            "PCI-DSS 4.0.1: 11.3",
            "PCI-DSS 4.0.1: 11.4",
        ),
        "soc2_refs": ("SOC 2: CC7.2", "SOC 2: CC8.1"),
        "note": (
            "Post-change, post-patch, and penetration-test remediation assurance context: "
            "verifies that host security telemetry and kernel/LSA protections remain intact and unblinded "
            "before and after patching or remediation (supports T1190 post-exploitation visibility & "
            "PCI-DSS 4.0.1 6.3 / 11.3 / 11.4 re-verification without claiming network vulnerability scanning)."
        ),
    }
)


INVENTORY_SECTION_MAPPINGS: Mapping[str, tuple[MitreTechnique, ...]] = MappingProxyType(
    {
        "os": (_TECH_T1082,),
        "defender": (_TECH_T1562_001,),
        "firewall": (_TECH_T1562_004,),
        "hotfixes": (_TECH_T1068,),
        "audit_process_creation": (_TECH_T1059, _TECH_T1047),
    }
)


def _build_technique_name_index() -> Mapping[str, str]:
    index: dict[str, str] = {}
    for entry in CHECK_MAPPINGS.values():
        for tech in entry.techniques:
            index[tech.id] = tech.name
    for tech in COMPARISON_DRIFT_CONTEXT["techniques"]:
        index[tech.id] = tech.name
    for techs in INVENTORY_SECTION_MAPPINGS.values():
        for tech in techs:
            index[tech.id] = tech.name
    return MappingProxyType(index)


TECHNIQUE_NAME_INDEX: Mapping[str, str] = _build_technique_name_index()
