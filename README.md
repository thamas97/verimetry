# Verimetry — Evidence Before Assurance

[![PyPI](https://img.shields.io/pypi/v/verimetry?style=flat-square&color=0ea5e9)](https://pypi.org/project/verimetry/)
![Tests](https://img.shields.io/badge/tests-pytest-10b981?style=flat-square)
![Python](https://img.shields.io/badge/python-3.11%2B-38bdf8?style=flat-square)
![Runtime Dependencies](https://img.shields.io/badge/runtime%20deps-1%20(cryptography)-6366f1?style=flat-square)
![Drivers](https://img.shields.io/badge/kernel%20drivers-0-10b981?style=flat-square)
![Envelope](https://img.shields.io/badge/envelope-DSSE%20v1%20Ed25519-0ea5e9?style=flat-square)
![License](https://img.shields.io/badge/license-Apache--2.0-10b981?style=flat-square)

Verimetry checks whether a Windows host is silently dropping security telemetry (ETW, Event `4688`, LSA auditing) without installing drivers, agents, or changing a single registry key. Every check uses strict three-valued logic (`PASS` / `FAIL` / `INCONCLUSIVE`) backed by locale-independent `advapi32!AuditQuerySystemPolicy` queries and offline-verifiable DSSE v1 Ed25519 receipts.

**Strictly read-only · Zero host mutations · Single dependency (`cryptography`) · One-way hashed hostnames.**

---

## 60-Second Live Windows Test

Run inside a disposable test VM or a Windows 10/11 / Server host you are authorized to assess (`python -m verimetry gui` launches a zero-extra-dependency local browser-based **Control Plane UI** on `127.0.0.1` with a per-session auth token, switching live between **MSSP Multi-Tenant Command** and **Customer Trust Portal** backed by the exact same signed DSSE receipt):

1. **Install (or upgrade) from PyPI:**
   ```powershell
   py -3 -m venv .venv; .\.venv\Scripts\Activate.ps1; python -m pip install --upgrade verimetry
   ```
   Already installed `v1.0.1` or `v1.0.2`? Activate your existing `.venv` and upgrade: `.\.venv\Scripts\Activate.ps1; python -m pip install --upgrade verimetry`
2. **Launch the local browser-based Control Plane UI:**
   ```powershell
   python -m verimetry gui
   ```
   *(Pass `--no-browser` to print the ephemeral `http://127.0.0.1:<port>/` URL without auto-opening a tab.)*
3. **Run the 1-click Non-Elevated → Elevated delta & Matching Receipt proof:**
   Click **Run Live Assessment** → **Relaunch Elevated (UAC)** → **Run Live Assessment** → **Compare Before → After**, switch **MSSP Multi-Tenant Command ↔ Customer Trust Portal**, click **Inspect & Simulate 1-Byte Tamper**, or **Copy Issue #1 Summary**.

> [!IMPORTANT]
> **Help map Windows telemetry drift across real-world hosts!**
> Paste your anonymized summary (with hostnames stripped; `host_fingerprint_sha256` is already one-way hashed) in the **[pinned Live Fleet Test Issue #1](https://github.com/thamas97/verimetry/issues/1)**—especially if you are testing on non-English OS locales, third-party EDRs, nested VMs, or Windows Server 2022/2025.

Need troubleshooting or a step-by-step walkthrough? See [`docs/live-test-guide.md`](./docs/live-test-guide.md).

---

## Real Windows 11 Empirical Result (Host: `Tha`)

| Assessment Run | `PASS` | `FAIL` | `INCONCLUSIVE` | Key Finding |
| :--- | :---: | :---: | :---: | :--- |
| **Non-Elevated (`.\evidence`)** | `1/5` (`20%`) | `0` | `4/5` | Confirmed `WIN-KERNEL-PPL-HVCI = PASS`; gated 4 privilege-dependent checks as `INCONCLUSIVE` (**0 fabricated failures**). |
| **Elevated Admin (`.\evidence-elevated`)** | `1/5` (`20%`) | `2/5` | `2/5` | **50% `INCONCLUSIVE` burn-down** (`4 -> 2`); exposed **2 genuine blind spots**: inactive `DiagTrack-Listener` ETW and missing LSA Registry auditing/SACLs (`T1547.005`), while keeping unconfigured `4688` & Handle policies accurately gated as `INCONCLUSIVE`. |

Open [`docs/sample-comparison-report.html`](./docs/sample-comparison-report.html) to inspect the signed **Customer View** and **MSSP Operations View** generated from this exact transition.

The table is the v1.0.0 single-source observation recorded on host `Tha`. It is not a result from the later dual-source HVCI rule or the WIN-T1685-001 / WIN-T1685-006 / WIN-T1685-007 live collectors. Those collectors are UNVERIFIED-ON-LIVE-HOST.

---

## Other Ways to Run & Verify

### Interactive Browser Sandbox (Zero Install)
Open the [live GitHub Pages sandbox](https://thamas97.github.io/verimetry/sandbox.html) (or local [`docs/sandbox.html`](./docs/sandbox.html)) to replay real Windows 11 (`Tha`) runs, switch **Customer View ↔ MSSP Operations View**, and trigger the live **DSSE SHA-256 / Ed25519 Tamper Trap**.

<details>
<summary><strong>Track B — PowerShell CLI (Non-Elevated → Elevated Delta)</strong></summary>

- **Step 1 (Standard user, zero risk):** generate a keypair and run `assess` non-elevated; privilege-gated checks cleanly output `INCONCLUSIVE` instead of fabricating `FAIL`s or crashing.
- **Step 2 (Elevated, test VM / lab host):** run `assess` as Administrator, `compare` against Step 1 (`--public` is required with an external `--key`), then `verify` the offline DSSE v1 receipt.

```powershell
# Step 1 (Standard user, zero risk — observe honest INCONCLUSIVE gates):
python -m verimetry keygen --private .\verimetry-key.pem
python -m verimetry assess --out .\evidence --key .\verimetry-key.pem

# Step 2 (Elevated Administrator PowerShell on a test VM or lab host):
python -m verimetry assess --out .\evidence-elevated --key .\verimetry-key.pem
python -m verimetry compare --before .\evidence --after .\evidence-elevated --out .\evidence-comparison --key .\verimetry-key.pem --public .\verimetry-key.pub.pem
python -m verimetry verify --receipt .\evidence-comparison\comparison-receipt.json --public .\verimetry-key.pub.pem --show
```

</details>

<details>
<summary><strong>Offline <code>pytest</code> &amp; DSSE v1 Conformance Verification</strong></summary>

```bash
python3 -m pip install -e ".[dev]"
pytest -q                                              # 83/83 tests passing (incl. test_vectors/)
python3 -m verimetry verify \
  --receipt ./docs/sample-pack/sample-comparison-receipt.json \
  --public ./docs/sample-pack/sample-signer.pub.pem \
  --show
```

Building a Go, Rust, or TypeScript verifier? See the 8 golden pass/fail DSSE conformance vectors in [`test_vectors/`](./test_vectors/README.md).

</details>

---

## Why Verimetry Exists

According to *Mandiant M-Trends 2026*, organizations detect intrusions internally only **52%** of the time (**48%** learn from an external party) and median attacker hand-off time dropped to **22 seconds**, while *IBM's 2026 Cost of a Data Breach Report* puts average breach identification and containment at **247 days** (**\$4.99M**). On standard Windows builds, Event `4688` command-line logging, LSA registry SACLs (`T1547.005`), and cross-process handle auditing (`4656`/`4663`) are **off by default**—and domain Group Policy refreshes every **90 minutes**, silently creating telemetry drift without crashing any endpoint agent.

---

## Core Architecture: 5 Live Canaries + 7 `T1685` Scenarios

### 5 Live Windows Internals Canaries (`verimetry assess`)
1. **`WIN-ETW-INTEGRITY`** (`T1685`) — Enumerates active ETW sessions (`EventLog-System`, `DiagTrack-Listener`), checks a per-run nonce marker for provider, event id, and record time, and reads session loss counters when `logman query -ets` returns them. No v20 subtechnique is ETW-specific.
2. **`WIN-KERNEL-PPL-HVCI`** (`T1553.006`, partial) — Inspects `Win32_DeviceGuard` (VBS/HVCI) and corroborates HVCI with `HKLM\...\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`, plus `HKLM\...\Control\Lsa\RunAsPPL` and `CodeIntegrity/Operational` log readability. One HVCI source, or disagreement between the two, cannot PASS. RunAsPPL has no dedicated v20 technique.
3. **`WIN-XPROC-HANDLE`** (`T1106` / `T1055`) — Opens a strictly read-only `PROCESS_QUERY_LIMITED_INFORMATION (0x1000)` handle via `kernel32.OpenProcess` to a harmless child process and checks Security Event `4656`/`4663`.
4. **`WIN-LSA-SSP-AUDIT`** (`T1547.005`) — Read-only inspection of `HKLM\...\Control\Lsa` (`Security Packages`, `RunAsPPL`), Registry SACLs (`SeSecurityPrivilege`), and `Audit Registry` policy.
5. **`WIN-CMDLINE-WMI`** (`T1047`) — Runs `cmd.exe /d /c echo VERIMETRY_CANARY_PING` + read-only WMI query, verifying Event `4688` command-line capture (`ProcessCreationIncludeCmdLine_Enabled`) and `WMI-Activity/Operational` readability.

### 7 Structured `T1685` (Disable or Modify Tools) Assurance Scenarios (`demo --suite t1685`)
Deterministic rules, NIST SP 800-53 OSCAL mappings, dual-persona playbooks, and synthetic fixtures are implemented for seven checks whose ids stay `WIN-T1685-001` through `WIN-T1685-007`. Those numbers are not all current subtechniques. ATT&CK v20 labels are parent `T1685` (EDR minifilter; ETW stubs), `T1685.002` (cloud log), `T1686.003` (Windows host firewall), `T1685.005` plus `T1070` (event log clear and USN), `T1689` (Secure Boot downgrade, partial for VTL 1), and `T1688` (Safe Mode boot). See [`docs/architecture.md`](./docs/architecture.md).

---

## Non-Destructive Guarantee & Explicit Boundaries

- **Zero host mutations:** `inspect`, `assess`, `compare`, and `verify` never modify registry keys, audit policies, firewall rules, or BCD entries, and install `0` kernel drivers or background daemons.
- **Scoped point-in-time proof:** A `PASS` receipt covers only its recorded bounded observation window—not comprehensive endpoint security or formal compliance certification.
- **Local trust boundary:** Local collection and Ed25519 signing share a host trust boundary. Signatures verify post-collection integrity and deterministic rule evaluation; pin `.pub.pem` keys out-of-band in production.
- **Experimental OSCAL:** `oscal-draft.json` is an experimental NIST SP 800-53 Rev.5 mapping and is not schema-validated OSCAL.
- **Synthetic transparency:** `demo` receipts are always marked `"mode": "simulation"` and `"simulated": true`.

---

## Open Roadmap (`good first issue` Contributors Welcome)

- [ ] Confirm the read-only `OpenSCManagerW` / `fltmc` collector for `WIN-T1685-001-EDR-MINIFILTER` on a real Windows host (code is wired; UNVERIFIED-ON-LIVE-HOST)
- [ ] Wire live `FSCTL_QUERY_USN_JOURNAL` continuity collector for `WIN-T1685-005-USN-EVTX`
- [ ] Confirm the read-only `bcdedit /enum {current}` collectors for `WIN-T1685-006` and `WIN-T1685-007` on a real Windows host (code is wired; UNVERIFIED-ON-LIVE-HOST)

License: [Apache-2.0](./LICENSE) ([NOTICE](./NOTICE)) · Security Policy: [SECURITY.md](./SECURITY.md)
