"""Central, immutable MITRE ATT&CK and PCI-DSS v4.0.1 / SOC 2 crosswalk registry."""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
import re
from types import MappingProxyType
from typing import Any

MITRE_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def mitre_attack_url(technique_id: str) -> str:
    """Convert a MITRE ATT&CK technique ID (e.g. T1003.001) into its official attack.mitre.org URL."""
    clean = str(technique_id or "").strip().upper()
    if not MITRE_TECHNIQUE_ID_RE.match(clean):
        raise ValueError(f"Invalid MITRE ATT&CK technique ID {technique_id!r}; expected ^T\\d{{4}}(\\.\\d{{3}})?$")
    return f"https://attack.mitre.org/techniques/{clean.replace('.', '/')}/"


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

    @property
    def url(self) -> str:
        return mitre_attack_url(self.id)

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "name": self.name}


@dataclass(frozen=True)
class CheckMapping(Mapping[str, Any]):
    """Immutable MITRE ATT&CK + PCI-DSS v4.0.1 + SOC 2 + ELI5 + How-It-Works mapping entry for a single Verimetry check."""

    tactic: str
    techniques: tuple[MitreTechnique, ...]
    pci_dss_refs: tuple[str, ...]
    soc2_refs: tuple[str, ...]
    eli5_title: str = ""
    eli5_risk: str = ""
    exec_summary: str = ""
    how_it_works: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}), hash=False)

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
        if key == "eli5_title":
            return self.eli5_title
        if key == "eli5_risk":
            return self.eli5_risk
        if key == "exec_summary":
            return self.exec_summary
        if key == "how_it_works":
            return self.how_it_works
        raise KeyError(key)

    def __iter__(self) -> Iterator[str]:
        yield "tactic"
        yield "techniques"
        yield "pci_dss_refs"
        yield "soc2_refs"
        yield "eli5_title"
        yield "eli5_risk"
        yield "exec_summary"
        yield "how_it_works"

    def __len__(self) -> int:
        return 8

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


COMPLIANCE_SCOPE_NOTE: str = (
    "Point-in-time technical telemetry verification supporting the listed PCI-DSS v4.0.1 "
    "(e.g., 10.2 audit log generation and 10.7.2 security-control failure detection) and SOC 2 "
    "(e.g., CC7.2 system monitoring) criteria. Verimetry does not provide continuous 24/7 alerting "
    "SLAs, 12-month log retention verification (10.5), payment-page script integrity (6.4.3/11.6.1), "
    "or a QSA/CPA compliance attestation."
)


_TECH_T1003_001 = MitreTechnique("T1003.001", "OS Credential Dumping: LSASS Memory")
_TECH_T1047 = MitreTechnique("T1047", "Windows Management Instrumentation")
_TECH_T1055 = MitreTechnique("T1055", "Process Injection")
_TECH_T1059 = MitreTechnique("T1059", "Command and Scripting Interpreter")
_TECH_T1068 = MitreTechnique("T1068", "Exploitation for Privilege Escalation")
_TECH_T1070 = MitreTechnique("T1070", "Indicator Removal")
_TECH_T1082 = MitreTechnique("T1082", "System Information Discovery")
_TECH_T1106 = MitreTechnique("T1106", "Native API")
_TECH_T1190 = MitreTechnique("T1190", "Exploit Public-Facing Application")
_TECH_T1547_005 = MitreTechnique("T1547.005", "Boot or Logon Autostart Execution: Security Support Provider")
_TECH_T1553_006 = MitreTechnique("T1553.006", "Subvert Trust Controls: Code Signing Policy Modification")
_TECH_T1556 = MitreTechnique("T1556", "Modify Authentication Process")
# ATT&CK v20 current ids only; revoked ids are documented in verimetry/attack.py.
_TECH_T1685 = MitreTechnique("T1685", "Disable or Modify Tools")
_TECH_T1685_001 = MitreTechnique("T1685.001", "Disable or Modify Windows Event Log")
_TECH_T1685_002 = MitreTechnique("T1685.002", "Disable or Modify Cloud Log")
_TECH_T1685_005 = MitreTechnique("T1685.005", "Clear Windows Event Logs")
_TECH_T1686_003 = MitreTechnique("T1686.003", "Disable or Modify System Firewall: Windows Host Firewall")
_TECH_T1688 = MitreTechnique("T1688", "Safe Mode Boot")
_TECH_T1689 = MitreTechnique("T1689", "Downgrade Attack")


_RAW_ELI5_CHECK_DESCRIPTIONS: dict[str, dict[str, str]] = {
    "WIN-4688-CANARY": {
        "eli5_title": "Is Windows Recording Program Launches?",
        "eli5_risk": "If it's off, attackers can start programs and leave no trace.",
        "exec_summary": "This check runs a harmless test program and confirms Windows wrote it to the security log. If the entry is missing, investigators lose the record of what ran, and audit evidence is incomplete.",
    },
    "WIN-ETW-INTEGRITY": {
        "eli5_title": "Are Security Sensors Still Connected?",
        "eli5_risk": "Stops attackers from quietly unplugging the cameras watching your computers.",
        "exec_summary": "This check confirms Windows' built-in event feeds are still flowing to your security tools. If they are cut, monitoring goes blind without any alarm, and incident response has gaps.",
    },
    "WIN-KERNEL-PPL-HVCI": {
        "eli5_title": "Is the Password Vault Locked?",
        "eli5_risk": "Blocks attackers from stealing admin passwords out of memory.",
        "exec_summary": "This check confirms Windows' core protections are on and guarding the system's secrets. If they are off, stolen credentials can spread an attack across the network, and auditors expect these controls to be enforced.",
    },
    "WIN-XPROC-HANDLE": {
        "eli5_title": "Can Programs Spy on Each Other?",
        "eli5_risk": "Stops bad programs from sneaking inside trusted ones to hide.",
        "exec_summary": "This check confirms Windows records when one program reaches into another. Without that record, hidden attacker activity inside trusted software goes unseen by your monitoring team.",
    },
    "WIN-LSA-SSP-AUDIT": {
        "eli5_title": "Is Login Tampering Being Watched?",
        "eli5_risk": "Catches attackers who plant secret add-ons to steal passwords at login.",
        "exec_summary": "This check confirms Windows logs changes to the add-ons that handle sign-ins. If unlogged, an attacker can quietly capture credentials and stay in the system, and the change would leave no audit trail.",
    },
    "WIN-CMDLINE-WMI": {
        "eli5_title": "Are Commands and Remote Tasks Logged?",
        "eli5_risk": "Shows exactly what commands attackers typed, instead of leaving a blank page.",
        "exec_summary": "This check confirms Windows records command details and built-in remote-management activity. Without them, responders cannot reconstruct what an intruder did, and attackers can persist using tools that are already installed.",
    },
    "WIN-ASSURANCE-COMPARE": {
        "eli5_title": "Did Fixes Break Our Logging?",
        "eli5_risk": "Catches updates that quietly turn your security cameras back off.",
        "exec_summary": "This check compares logging health before and after a patch or change. It gives auditors and MSSPs proof that remediation did not weaken monitoring.",
    },
    "WIN-T1685-001-EDR-MINIFILTER": {
        "eli5_title": "Is Antivirus Still Plugged In?",
        "eli5_risk": "Stops attackers from blinding your antivirus without anyone noticing.",
        "exec_summary": "This check confirms the security agent's low-level connection to Windows is intact and in its expected position. If it is removed or altered, the agent can look healthy while seeing nothing, which weakens your protection and your evidence.",
    },
    "WIN-T1685-002-CLOUD-LOG": {
        "eli5_title": "Are Cloud Activity Logs Still On?",
        "eli5_risk": "Keeps attackers from switching off the record of what happens in your cloud.",
        "exec_summary": "This check confirms that cloud logging tied to this machine is still enabled and reporting. If it is disabled, cloud account misuse can go unrecorded, and compliance reviews will find gaps.",
    },
    "WIN-T1685-003-ETW-SYSCALL": {
        "eli5_title": "Can Security Tools Still See Deep Activity?",
        "eli5_risk": "Stops attackers from hiding their moves from your security tools.",
        "exec_summary": "This check confirms the deepest layer of system activity is still visible to monitoring. If it is blocked, advanced attacks can run unseen, and your detection tools quietly lose coverage.",
    },
    "WIN-T1685-004-FIREWALL-WFP": {
        "eli5_title": "Is the Firewall Awake and Logging?",
        "eli5_risk": "Prevents attackers from turning off the door guard and the visitor log.",
        "exec_summary": "This check confirms the Windows firewall is on and recording network activity. If it is off, attackers can communicate freely, and investigators lose the record of who connected.",
    },
    "WIN-T1685-005-USN-EVTX": {
        "eli5_title": "Has Anyone Erased the Logs?",
        "eli5_risk": "Catches attackers who shred the diary of what they did.",
        "exec_summary": "This check looks for signs that Windows event logs were cleared or wiped. Erased logs usually point to a cover-up and destroy evidence that auditors and responders depend on.",
    },
    "WIN-T1685-006-VBS-VTL1-BCD": {
        "eli5_title": "Is the Hardware-Backed Shield Still On?",
        "eli5_risk": "Stops attackers from quietly turning off Windows' strongest password protection.",
        "exec_summary": "This check confirms the startup settings that enable Windows' isolated security layer have not been downgraded. If they have, credential theft protections can be silently disabled at the next reboot.",
    },
    "WIN-T1685-007-SAFEBOOT-BCD": {
        "eli5_title": "Is Safe Mode Booby-Trapped?",
        "eli5_risk": "Stops attackers from rebooting into a mode where security tools are asleep.",
        "exec_summary": "This check confirms the computer is not set to restart into Safe Mode, where most monitoring does not run. Ransomware operators use this trick to work unwatched, so an unexpected setting is a warning sign.",
    },
}

ELI5_CHECK_DESCRIPTIONS: Mapping[str, Mapping[str, str]] = MappingProxyType(
    {cid: MappingProxyType(dict(desc)) for cid, desc in _RAW_ELI5_CHECK_DESCRIPTIONS.items()}
)

HOW_IT_WORKS_STEP_KEYS: tuple[str, ...] = ("gate", "policy", "signal", "verdict")

_RAW_HOW_IT_WORKS_STEPS: dict[str, dict[str, str]] = {
    "WIN-4688-CANARY": {
        "gate": "Confirm the runner has permission to read the Security Event Log; if not, stop and return INCONCLUSIVE.",
        "policy": "Query the Windows Audit Policy for Process Creation (Event ID 4688) and command-line logging settings.",
        "signal": "Launch a harmless, read-only test process and search the Security log for its matching 4688 record.",
        "verdict": "PASS if the 4688 event is recorded; FAIL if the audit policy is off or the canary event is missing.",
    },
    "WIN-ETW-INTEGRITY": {
        "gate": "Confirm elevated rights to inspect active ETW trace sessions; otherwise return INCONCLUSIVE.",
        "policy": "Enumerate Windows Event Tracing (ETW) sessions and security-relevant provider subscriptions via read-only APIs.",
        "signal": "Verify that expected security providers are actively bound and emitting telemetry without being stopped or muted.",
        "verdict": "PASS if core ETW sessions are active and subscribed; FAIL if sessions are stopped, disabled, or missing providers.",
    },
    "WIN-KERNEL-PPL-HVCI": {
        "gate": "Confirm administrative read access to OS protection and Code Integrity status; otherwise return INCONCLUSIVE.",
        "policy": "Inspect Virtualization-Based Security (VBS), HVCI, and LSASS Protected Process Light (PPL) registry/OS configuration.",
        "signal": "Cross-check running state against configured policy to detect if protections are declared on paper but inactive.",
        "verdict": "PASS if protections are both configured and running; FAIL if disabled, bypassed, or missing enforcement.",
    },
    "WIN-XPROC-HANDLE": {
        "gate": "Confirm permission to read process-access telemetry and audit configuration; otherwise return INCONCLUSIVE.",
        "policy": "Query Windows audit settings and available process-access logging channels (e.g., handle/injection monitoring).",
        "signal": "Check whether cross-process memory handle events are actively captured by the host's telemetry stack.",
        "verdict": "PASS if cross-process visibility is enabled and recording; FAIL if the monitoring channel is off or unconfigured.",
    },
    "WIN-LSA-SSP-AUDIT": {
        "gate": "Confirm administrative rights to read LSA authentication package configuration and logs; otherwise return INCONCLUSIVE.",
        "policy": "Read Security Support Provider (SSP) and LSA registry keys plus related authentication audit settings.",
        "signal": "Compare active SSP/authentication entries against expected defaults and confirm changes are logged.",
        "verdict": "PASS if SSP logging is intact with no unmonitored gaps; FAIL if auditing is disabled or unexpected entries go unlogged.",
    },
    "WIN-CMDLINE-WMI": {
        "gate": "Confirm permission to query audit policy, PowerShell/command-line logging, and WMI event channels; otherwise return INCONCLUSIVE.",
        "policy": "Inspect command-line inclusion in 4688 logs and WMI-Activity operational log enablement.",
        "signal": "Verify that both command arguments and remote-management activity are configured to write to Windows logs.",
        "verdict": "PASS if command-line and WMI logging are active; FAIL if disabled or configured without arguments.",
    },
    "WIN-ASSURANCE-COMPARE": {
        "gate": "Confirm both a valid baseline receipt and a current receipt exist and pass signature checks; otherwise return INCONCLUSIVE.",
        "policy": "Load the signed baseline and post-change Verimetry receipts using read-only canonical JSON parsing.",
        "signal": "Diff every check verdict between time t0 and time t1 to detect silent drift or newly closed gaps.",
        "verdict": "PASS if no previously clean check regressed; FAIL if any check flipped from PASS to FAIL/INCONCLUSIVE after changes.",
    },
    "WIN-T1685-001-EDR-MINIFILTER": {
        "gate": "Confirm administrative rights to enumerate loaded filesystem minifilter drivers; otherwise return INCONCLUSIVE.",
        "policy": "Query registered filesystem minifilter drivers and their altitudes via read-only Windows APIs.",
        "signal": "Verify that expected security/AV filter instances are present, attached, and running at their expected altitude.",
        "verdict": "PASS if expected security filters are attached and active; FAIL if missing, detached, or altered.",
    },
    "WIN-T1685-002-CLOUD-LOG": {
        "gate": "Confirm permission to read local cloud/forwarding agent configuration and log status; otherwise return INCONCLUSIVE.",
        "policy": "Inspect Windows Event Forwarding, cloud telemetry connectors, or configured agent service states (read-only).",
        "signal": "Check that the forwarding/cloud logging service is running and actively queuing or shipping events.",
        "verdict": "PASS if cloud log forwarding is active; FAIL if stopped, disabled, or misconfigured.",
    },
    "WIN-T1685-003-ETW-SYSCALL": {
        "gate": "Confirm elevated rights to query deep ETW/kernel-event provider state; otherwise return INCONCLUSIVE.",
        "policy": "Inspect read-only configuration and active state of syscall-level ETW providers.",
        "signal": "Verify the telemetry pipeline has not been suppressed, unhooked, or filtered out of active trace sessions.",
        "verdict": "PASS if deep telemetry providers are active; FAIL if suppressed, missing, or disabled.",
    },
    "WIN-T1685-004-FIREWALL-WFP": {
        "gate": "Confirm permission to read Windows Firewall profiles and WFP logging configuration; otherwise return INCONCLUSIVE.",
        "policy": "Query Domain, Private, and Public firewall profile states plus Windows Filtering Platform (WFP) audit settings.",
        "signal": "Verify that firewall enforcement and connection logging are enabled without silent profile gaps.",
        "verdict": "PASS if firewall profiles and logging are enabled; FAIL if any profile or required WFP log is disabled.",
    },
    "WIN-T1685-005-USN-EVTX": {
        "gate": "Confirm permission to read Security/System event logs and USN journal metadata; otherwise return INCONCLUSIVE.",
        "policy": "Inspect event log clearing indicators (e.g., Event ID 1102 / 104) and journal continuity settings.",
        "signal": "Check for recent log-wipe markers, abrupt timestamp gaps, or disabled event log retention.",
        "verdict": "PASS if logs show intact continuity with no wipe indicators; FAIL if logs were cleared or disabled.",
    },
    "WIN-T1685-006-VBS-VTL1-BCD": {
        "gate": "Confirm administrative rights to read Boot Configuration Data (BCD) and VBS settings; otherwise return INCONCLUSIVE.",
        "policy": "Read boot-time VBS/VTL1 flags (e.g., hypervisorlaunchtype, VBS registry state) via read-only queries.",
        "signal": "Verify boot parameters have not been downgraded to disable hardware-backed isolation on the next reboot.",
        "verdict": "PASS if VBS/VTL1 boot protections remain enforced; FAIL if downgraded or scheduled to disable.",
    },
    "WIN-T1685-007-SAFEBOOT-BCD": {
        "gate": "Confirm administrative rights to read Boot Configuration Data (BCD); otherwise return INCONCLUSIVE.",
        "policy": "Inspect BCD boot options for unexpected `safeboot` flags via read-only queries.",
        "signal": "Confirm the host is not staged to reboot into Safe Mode where most monitoring and EDR services stay asleep.",
        "verdict": "PASS if normal boot is configured with no unexpected Safe Mode flag; FAIL if Safe Mode boot is unexpectedly armed.",
    },
}

HOW_IT_WORKS_STEPS: Mapping[str, Mapping[str, str]] = MappingProxyType(
    {cid: MappingProxyType(dict(steps)) for cid, steps in _RAW_HOW_IT_WORKS_STEPS.items()}
)


def _make_check_mapping(
    check_id: str,
    *,
    tactic: str,
    techniques: tuple[MitreTechnique, ...],
    pci_dss_refs: tuple[str, ...],
    soc2_refs: tuple[str, ...],
) -> CheckMapping:
    eli5 = ELI5_CHECK_DESCRIPTIONS[check_id]
    hiw = HOW_IT_WORKS_STEPS[check_id]
    return CheckMapping(
        tactic=tactic,
        techniques=techniques,
        pci_dss_refs=pci_dss_refs,
        soc2_refs=soc2_refs,
        eli5_title=eli5["eli5_title"],
        eli5_risk=eli5["eli5_risk"],
        exec_summary=eli5["exec_summary"],
        how_it_works=hiw,
    )


CHECK_MAPPINGS: Mapping[str, CheckMapping] = MappingProxyType(
    {
        "WIN-4688-CANARY": _make_check_mapping(
            "WIN-4688-CANARY",
            tactic="Execution / Defense Evasion",
            techniques=(_TECH_T1685_001,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.2.1.2",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2",),
        ),
        "WIN-ETW-INTEGRITY": _make_check_mapping(
            "WIN-ETW-INTEGRITY",
            tactic="Defense Evasion",
            techniques=(_TECH_T1685,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2",),
        ),
        "WIN-KERNEL-PPL-HVCI": _make_check_mapping(
            "WIN-KERNEL-PPL-HVCI",
            tactic="Defense Evasion / Credential Access",
            techniques=(_TECH_T1553_006, _TECH_T1003_001,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 2.2",
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC6.1", "SOC 2: CC7.2"),
        ),
        "WIN-XPROC-HANDLE": _make_check_mapping(
            "WIN-XPROC-HANDLE",
            tactic="Defense Evasion / Execution",
            techniques=(_TECH_T1106, _TECH_T1055),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2",),
        ),
        "WIN-LSA-SSP-AUDIT": _make_check_mapping(
            "WIN-LSA-SSP-AUDIT",
            tactic="Credential Access / Persistence",
            techniques=(_TECH_T1547_005, _TECH_T1556),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.2.1.7",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2",),
        ),
        "WIN-CMDLINE-WMI": _make_check_mapping(
            "WIN-CMDLINE-WMI",
            tactic="Execution / Persistence",
            techniques=(_TECH_T1047, _TECH_T1685_001, _TECH_T1059,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.2.1.2",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2",),
        ),
        "WIN-ASSURANCE-COMPARE": _make_check_mapping(
            "WIN-ASSURANCE-COMPARE",
            tactic="Defense Evasion / Post-Change Assurance",
            techniques=(_TECH_T1190,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2", "SOC 2: CC8.1"),
        ),
        "WIN-T1685-001-EDR-MINIFILTER": _make_check_mapping(
            "WIN-T1685-001-EDR-MINIFILTER",
            tactic="Defense Evasion",
            techniques=(_TECH_T1685,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 5.2",
                "PCI-DSS 4.0.1: 5.3",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC6.8", "SOC 2: CC7.2"),
        ),
        "WIN-T1685-002-CLOUD-LOG": _make_check_mapping(
            "WIN-T1685-002-CLOUD-LOG",
            tactic="Defense Evasion",
            techniques=(_TECH_T1685_002,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.3",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2",),
        ),
        "WIN-T1685-003-ETW-SYSCALL": _make_check_mapping(
            "WIN-T1685-003-ETW-SYSCALL",
            tactic="Defense Evasion",
            techniques=(_TECH_T1685,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.3",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2",),
        ),
        "WIN-T1685-004-FIREWALL-WFP": _make_check_mapping(
            "WIN-T1685-004-FIREWALL-WFP",
            tactic="Defense Evasion",
            techniques=(_TECH_T1686_003,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 1.4",
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC6.6", "SOC 2: CC7.2"),
        ),
        "WIN-T1685-005-USN-EVTX": _make_check_mapping(
            "WIN-T1685-005-USN-EVTX",
            tactic="Defense Evasion",
            techniques=(_TECH_T1685_005, _TECH_T1070,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 10.2",
                "PCI-DSS 4.0.1: 10.2.1",
                "PCI-DSS 4.0.1: 10.2.1.6",
                "PCI-DSS 4.0.1: 10.3",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC7.2", "SOC 2: CC7.3"),
        ),
        "WIN-T1685-006-VBS-VTL1-BCD": _make_check_mapping(
            "WIN-T1685-006-VBS-VTL1-BCD",
            tactic="Defense Evasion / Credential Access",
            techniques=(_TECH_T1689,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 2.2",
                "PCI-DSS 4.0.1: 10.7.2",
            ),
            soc2_refs=("SOC 2: CC6.1", "SOC 2: CC7.1", "SOC 2: CC7.2"),
        ),
        "WIN-T1685-007-SAFEBOOT-BCD": _make_check_mapping(
            "WIN-T1685-007-SAFEBOOT-BCD",
            tactic="Defense Evasion",
            techniques=(_TECH_T1688,),
            pci_dss_refs=(
                "PCI-DSS 4.0.1: 2.2",
                "PCI-DSS 4.0.1: 5.3",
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
        "defender": (_TECH_T1685,),
        "firewall": (_TECH_T1686_003,),
        "hotfixes": (_TECH_T1068,),
        "audit_process_creation": (_TECH_T1685_001,),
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
