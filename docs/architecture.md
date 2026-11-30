# Verimetry Architecture & Verification Specification

## 1. Evidence-Gated Three-Valued Logic (`PASS`, `FAIL`, `INCONCLUSIVE`)

Traditional security posture dashboards enforce a **false-binary model**: every endpoint check resolves to `PASS` or `FAIL`. When a local collector lacks privileges (`ERROR_ACCESS_DENIED`, missing `SeSecurityPrivilege`), hits a Windows Event Log query cap (`MaxEvents >= 2000`), or encounters an unconfigured prerequisite audit subcategory, binary tools either fail open (silently reporting green) or fail noisy (emitting unactionable false failures).

Verimetry enforces **deterministic evidence gates** prior to evaluating any positive or negative rule:

```mermaid
flowchart LR
    A["Windows Host Canary / Read-Only Query"] --> B{"Evidence Gates Passed?\n(Privilege · Un-truncated · Policy Prereq)"}
    B -- "No (Access Denied / Truncated / Policy Off)" --> C["INCONCLUSIVE\n(Never fabricates FAIL or PASS)"]
    B -- "Yes (All Prerequisites Confirmed)" --> D{"Expected Telemetry\nObserved in Window?"}
    D -- "Yes (Matched PID / Marker / SACL / State)" --> E["PASS\n(Verified Telemetry Delivery)"]
    D -- "No (Absent Within Bounded Window)" --> F["FAIL\n(Confirmed Blind Spot)"]
    C & E & F --> G["DSSE v1 Envelope + Ed25519 PAE\n(application/vnd.verimetry.receipt.v1+json)"]
```

## 2. Cryptographic Receipt Format (DSSE v1 + Zero-Float Schema)

Every assessment and comparison emits a standalone, offline-verifiable **DSSE v1** (Dead Simple Signing Envelope) JSON artifact compatible with **in-toto / Sigstore** tooling:
1. **Strict Zero-Float Schema (`urn:verimetry:schema:receipt:v1`):** Floating-point numbers are recursively forbidden (`assert_no_floats`). Percentages use integer basis points (e.g., `5000` = `50.0%`) and elapsed intervals use integer milliseconds/seconds to eliminate cross-language float divergence permanently.
2. **Exact-Byte Signing via DSSE PAE (Domain Separation):** The UTF-8 receipt JSON bytes are base64-encoded inside the DSSE `payload` field and signed using **DSSE Pre-Authentication Encoding** (`DSSEv1 <len(payloadType)> <payloadType> <len(payload)> <payload>`):
   - Single-check receipts: `application/vnd.verimetry.receipt.v1+json`
   - Multi-run comparisons: `application/vnd.verimetry.compare.v1+json`
   Verifiers never re-canonicalize JSON to validate the signature—they verify the exact signed bytes first, then parse.
3. **Host Binding & Replay Freshness (Zero-PKI):**
   - `target.host_fingerprint_sha256` hashes stable local hardware/OS identifiers (`SHA-256("verimetry-host-v1:" + MachineGuid + ":" + SMBIOS_UUID)`), avoiding raw `MachineGuid` disclosure while letting `verimetry compare` verify same-host continuity (`host_fingerprint_consistent`).
   - `target.challenge_nonce` (nullable string, passed via `--nonce`) binds on-demand audits/MSSP requests to a caller-supplied freshness token (`verimetry verify --nonce <token>`).
4. **Hardened Dual Offline Verification (`verimetry verify`):**
   - Rejects duplicate JSON keys at any nesting depth and non-standard `NaN`/`Infinity` constants via `parse_json_strict()`.
   - Verifies DSSE `payloadType`, Ed25519 signature over PAE, trusted public key fingerprint (`keyid`), and optional `--nonce`.
   - Invokes `validate_receipt(receipt)` which fails closed on unknown `test.id` or `test.rule_version` and asserts equality strictly on **`verdict` and sorted `reason_codes[]`** (decoupled from human-readable `rationale` prose so copy edits never invalidate historical receipts).

## 3. Multi-Run Assurance Metrics (`verimetry compare`)

`verimetry compare --before <dir1> --after <dir2>` verifies every `receipt-*.json` in both directories before computing integer basis-point assurance metrics:

1. **Verified Telemetry Coverage Rate (`before_coverage_bps` / `after_coverage_bps`):** Before vs. After verified `PASS` ratio in integer basis points (`0`–`10000`).
2. **`INCONCLUSIVE` Burn-Down Rate (`inconclusive_burndown_bps`):** Basis-point reduction in `INCONCLUSIVE` verdicts between baseline and follow-up runs.
3. **Hardening Verification Rate (`hardening_verification_bps`):** Basis-point share of non-`PASS` baseline checks that transitioned to verified `PASS`.
4. **Telemetry Drift & Host Continuity:** Flags any `PASS -> FAIL` or `PASS -> INCONCLUSIVE` regression (forcing an overall `FAIL` comparison verdict) and checks `host_fingerprint_consistent` across paired runs.
5. **Elapsed Time (`elapsed_ms` / `elapsed_seconds`):** Exact integer wall-clock interval between earliest baseline and latest follow-up receipt timestamps.

## 4. 12-Check Assurance Taxonomy

### Core 5 Live Windows Internals Canaries (`verimetry assess`)
All audit policy checks query **`advapi32!AuditQuerySystemPolicy`** (with `AuditFree`) directly via `ctypes` for locale-independent bitmask reading (`POLICY_AUDIT_EVENT_SUCCESS` / `FAILURE`), falling back to numeric CSV column parsing—eliminating English-only `auditpol` string assumptions on German, French, Japanese, and other localized Windows fleets.

| Check ID | MITRE ATT&CK | Native Windows Primitives | OSCAL Controls |
| :--- | :--- | :--- | :--- |
| `WIN-ETW-INTEGRITY` | `T1685` (partial; no ETW subtechnique) | `Get-EtwTraceSession` / `logman query -ets`, per-run nonce marker, `Get-WinEvent` provenance | `au-9`, `au-12` |
| `WIN-KERNEL-PPL-HVCI` | `T1553.006` (partial; RunAsPPL has no technique) | `Win32_DeviceGuard` plus `HypervisorEnforcedCodeIntegrity\Enabled`, `HKLM\...\Lsa\RunAsPPL`, `CodeIntegrity/Operational` | `si-7`, `au-12` |
| `WIN-XPROC-HANDLE` | `T1106` / `T1055` | `kernel32.OpenProcess(0x1000)`, `advapi32!AuditQuerySystemPolicy`, Security Event `4656`/`4663`/`4688` | `au-12`, `si-4` |
| `WIN-LSA-SSP-AUDIT` | `T1547.005` | `HKLM\...\Control\Lsa`, `Get-Acl -Audit` (`SeSecurityPrivilege`), `advapi32!AuditQuerySystemPolicy` | `au-2`, `ac-6` |
| `WIN-CMDLINE-WMI` | `T1047` | `cmd.exe /d /c echo VERIMETRY_CANARY_PING`, `ProcessCreationIncludeCmdLine_Enabled`, Event `4688`, `WMI-Activity/Operational` | `au-12`, `au-3` |

### 7 defense-impairment checks (`demo --suite t1685`, stable check ids, ATT&CK v20)

Check ids are not renamed. Where the id embeds a technique number that v20 reused for something else, `attack_alias` records that number and `attack_id` is the current technique. The table is `verimetry/attack.py` (`ATTACK_VERSION = "v20"`, STIX collection 20.1).

| Check ID | ATT&CK v20 | Alias embedded in the check id | What the check measures | OSCAL Controls |
| :--- | :--- | :--- | :--- | :--- |
| `WIN-T1685-001-EDR-MINIFILTER` | `T1685` (partial) | `T1685.001` is Windows Event Log, not this check | In-band minifilter altitude and service DACL. No minifilter subtechnique. | `si-7`, `au-9`, `ac-6` |
| `WIN-T1685-002-CLOUD-LOG` | `T1685.002` (partial) | none | Cloud log sink, bypass, and validation flags. v20 platforms are cloud control planes, not a Windows forwarder. | `au-4`, `au-6`, `au-9`, `si-4` |
| `WIN-T1685-003-ETW-SYSCALL` | `T1685` (partial) | `T1685.003` is Modify or Spoof Tool UI | `ntdll!NtTraceEvent` classification and autologgers. No ETW subtechnique. | `au-9`, `au-12`, `si-7` |
| `WIN-T1685-004-FIREWALL-WFP` | `T1686.003` | `T1685.004` is Linux audit log | Windows Firewall profiles and WFP filters. | `sc-7`, `au-12`, `si-4` |
| `WIN-T1685-005-USN-EVTX` | `T1685.005` / `T1070` (partial) | none for the event-log half | Event 1102/104 and `.evtx` continuity are `T1685.005`. USN journal deletion has no subtechnique. | `au-9`, `au-11`, `si-12` |
| `WIN-T1685-006-VBS-VTL1-BCD` | `T1689` (partial) | `T1685.006` is Linux/Mac log clearing | Secure Boot is the part `T1689` names. `hypervisorlaunchtype` / VTL 1 has no v20 technique. | `si-7`, `cm-6`, `sc-39` |
| `WIN-T1685-007-SAFEBOOT-BCD` | `T1688` | `T1685.007` is Impair Autonomous Defenses | Staged BCD safeboot value and SafeBoot service keys. | `cm-7`, `si-7`, `ac-3` |

## 5. Live collector rules added after v1.0.0

These rules are evaluated by the gates in `verimetry/core.py`. Collectors only fill observations. Anything the collector cannot read stays INCONCLUSIVE. The live command output and API results below are UNVERIFIED-ON-LIVE-HOST.

### ETW marker provenance and loss counters (`etw-integrity-v2`)

PASS requires the previous session and marker checks, plus:

1. `marker_provenance_ok` is true: the matched Application record's provider and event id are the ones expected for the emit method (`WSH` / 4 for `WScript.Shell.LogEvent`, `EventCreate` / 999 for `eventcreate`), and the record time falls within the run window plus a 5-second timestamp tolerance.
2. `etw_loss_counters_status` is `ok` and `etw_events_lost`, `etw_log_buffers_lost`, and `etw_realtime_buffers_lost` are all zero.

A marker string with the wrong provider or time is not PASS (`ETW_MARKER_PROVENANCE_UNVERIFIED`). Missing or non-integer counters are not PASS (`ETW_LOSS_COUNTERS_UNREADABLE`). A readable non-zero counter is FAIL (`ETW_SESSION_LOSS_OBSERVED`). Those counters are session-lifetime values from `logman query <session> -ets`, not a count limited to the run window.

### HVCI dual source (`kernel-ppl-hvci-v2`)

PASS for the HVCI portion requires both of the following to say HVCI is on:

1. `Win32_DeviceGuard.SecurityServicesRunning` contains `2` (`hvci_wmi_running`).
2. `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity` value `Enabled` is `1` or `2` (`hvci_registry_enabled`, `hvci_registry_status=ok`).

Both off is FAIL `HVCI_NOT_RUNNING`. The two sources disagreeing is FAIL `HVCI_SOURCE_DISAGREEMENT` and is not PASS. Either source unreadable, or a legacy observation that only has `hvci_running`, is INCONCLUSIVE `HVCI_CORROBORATION_UNAVAILABLE` and is not PASS.

### WIN-T1685-001, WIN-T1685-006, and WIN-T1685-007 live collectors

`verimetry assess` runs these three collectors in addition to the five internals checks. `demo --suite t1685` is still synthetic and still sets `"simulated": true`.

- **001:** `fltmc filters` plus read-only `OpenSCManagerW` / `OpenServiceW` (`SC_MANAGER_CONNECT|SC_MANAGER_ENUMERATE_SERVICE` and `SERVICE_QUERY_STATUS|READ_CONTROL` only). PASS needs at least one FSFilter Anti-Virus (`320000-329999`) or Activity Monitor (`360000-389999`) minifilter whose same-named service is running and whose SDDL DACL grants `SERVICE_STOP` only to Local System, Local Service, Network Service, TrustedInstaller, or an `S-1-5-80-*` SID. A deny ACE is not evaluated and cannot PASS or FAIL (`SCM_DACL_UNREADABLE`). No in-band filter after a successful parse is FAIL `EDR_MINIFILTER_MISSING`, with `dacl_applicable` false so a DACL is not invented.
- **006:** read-only `Win32_DeviceGuard`, `EnableVirtualizationBasedSecurity`, `SecureBoot\State`, and `bcdedit /enum {current}`. A missing Secure Boot state key is treated as firmware not confirmed UEFI (`FIRMWARE_NOT_UEFI`). A missing `EnableVirtualizationBasedSecurity` value is not treated as the BCD omitted-default pass. Nested VT-x is not inferred.
- **007:** read-only `bcdedit /enum {current}` and child names of `SafeBoot\Minimal` and `SafeBoot\Network`. Candidate service names are the in-band fltmc filter names from 001's altitude rule. No candidate list, or an empty candidate list, cannot PASS.
