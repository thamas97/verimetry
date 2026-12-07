"""Security-first local web Control Plane server for Verimetry (`python -m verimetry gui`).

Zero external runtime dependencies beyond Python stdlib (`http.server.ThreadingHTTPServer`,
`webbrowser`, `secrets`, `json`, `urllib`) and Verimetry's single dependency (`cryptography`).

Security invariants:
- Binds strictly to `127.0.0.1` on an ephemeral port (`port=0`).
- Rejects missing or non-localhost `Host` headers on every request (`403 Forbidden`).
- Rejects cross-origin `Origin` headers on `POST` requests (`403 Forbidden`).
- Requires a per-session `secrets.token_urlsafe(32)` header (`X-Verimetry-Token`) on all `POST` endpoints (`403`).
- Serves a 100% self-contained offline dashboard (zero external CDN scripts, stylesheets, or fonts).
- Performs strictly read-only host assessments and in-memory 1-byte tamper verification.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html as html_lib
import json
import platform
import re
import secrets
import sys
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import __version__, cli
from .core import TEST_SPECS, WINDOWS_INTERNALS_CHECK_IDS, sanitize_client_label
from .gui import (
    ISSUE_FEEDBACK_URL,
    READONLY_BANNER_TEXT,
    _is_key_readable,
    _resolve_dir_public_key,
    count_verdicts,
    format_issue_summary,
    get_privilege_context,
    load_directory_verdicts,
    relaunch_as_admin,
)
from .mappings import (
    CHECK_MAPPINGS,
    COMPARISON_DRIFT_CONTEXT,
    COMPLIANCE_SCOPE_NOTE,
    compact_compliance_pills,
)
from .receipts import extract_unverified_receipt, init_keys, load_json_strict, verify
from .report import CHECK_REMEDIATION_GUIDANCE, _check_playbook

DEFAULT_MSSP_NAME = "SecValMSSP"
DEFAULT_CLIENT_NAME = "Acme Corp"
_MAX_BODY_BYTES = 1_048_576
_MAX_RECEIPT_FILE_BYTES = 4_194_304
_SLUG_SAFE_RE = re.compile(r"[^a-z0-9]+")


def _slugify_tenant(name: str) -> str:
    cleaned = _SLUG_SAFE_RE.sub("-", name.strip().lower()).strip("-")
    return (cleaned[:48] or "tenant")


def _js_string_literal(value: str) -> str:
    """Serialize a string as an ASCII JS literal safe inside HTML <script> tags."""
    return (
        json.dumps(value, ensure_ascii=True)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _is_valid_localhost_host(host_header: str | None, expected_port: int) -> bool:
    """Allow only `127.0.0.1:<port>` or `localhost:<port>` matching the bound port."""
    if not host_header:
        return False
    raw = host_header.strip().lower()
    if not raw or any(ch.isspace() for ch in raw) or "/" in raw or "@" in raw:
        return False
    allowed = {f"127.0.0.1:{expected_port}", f"localhost:{expected_port}"}
    if expected_port == 80:
        allowed.update({"127.0.0.1", "localhost"})
    return raw in allowed


def _is_valid_localhost_origin(origin_header: str | None, expected_port: int) -> bool:
    """Validate an explicit Origin header against exact http://127.0.0.1:<port> or http://localhost:<port>."""
    if origin_header is None:
        return True
    raw = origin_header.strip()
    if not raw:
        return False
    try:
        parsed = urlsplit(raw)
    except Exception:
        return False
    allowed_netlocs = {f"127.0.0.1:{expected_port}", f"localhost:{expected_port}"}
    if expected_port == 80:
        allowed_netlocs.update({"127.0.0.1", "localhost"})
    return (
        parsed.scheme == "http"
        and parsed.username is None
        and parsed.password is None
        and parsed.netloc.lower() in allowed_netlocs
        and parsed.path == ""
        and not parsed.query
        and not parsed.fragment
    )


def _is_valid_localhost_referer(referer_header: str | None, expected_port: int) -> bool:
    """When Referer is present on a POST, require its origin to match this localhost server."""
    if referer_header is None:
        return True
    raw = referer_header.strip()
    if not raw:
        return False
    try:
        parsed = urlsplit(raw)
    except Exception:
        return False
    allowed_netlocs = {f"127.0.0.1:{expected_port}", f"localhost:{expected_port}"}
    if expected_port == 80:
        allowed_netlocs.update({"127.0.0.1", "localhost"})
    return (
        parsed.scheme == "http"
        and parsed.username is None
        and parsed.password is None
        and parsed.netloc.lower() in allowed_netlocs
    )


def _is_valid_fetch_site(sec_fetch_site: str | None) -> bool:
    """Reject cross-site and cross-port same-site browser fetches on API endpoints."""
    if sec_fetch_site is None:
        return True
    return sec_fetch_site.strip().lower() in ("same-origin", "none")


def _resolve_within_workdir(raw_path: str | Path, workdir: Path) -> Path | None:
    """Resolve a user-supplied path and return it only if strictly contained within workdir."""
    try:
        base = workdir.resolve()
        candidate = Path(str(raw_path))
        resolved = candidate.resolve() if candidate.is_absolute() else (base / candidate).resolve()
        if not resolved.is_relative_to(base):
            return None
        return resolved
    except Exception:
        return None


def _enrich_check_item(item: dict[str, Any], public_key_path: str | None = None) -> dict[str, Any]:
    """Attach MITRE crosswalk, PCI-DSS / SOC 2 refs, remediation drawer guidance, and customer summary."""
    tid = str(item.get("test_id") or "")
    verdict = str(item.get("verdict") or "INCONCLUSIVE").upper()
    rationale = str(item.get("rationale") or "")
    mapping = CHECK_MAPPINGS.get(tid)
    guidance = CHECK_REMEDIATION_GUIDANCE.get(tid, {})
    playbook = _check_playbook(tid, verdict, rationale)

    comp_refs = list(item.get("compliance_refs") or (mapping.compliance_refs if mapping else ()))
    pci_refs = (
        list(mapping.pci_dss_refs)
        if mapping is not None
        else [r for r in comp_refs if str(r).strip().upper().startswith("PCI")]
    )
    soc2_refs = (
        list(mapping.soc2_refs)
        if mapping is not None
        else [r for r in comp_refs if "SOC 2" in str(r).upper() or str(r).strip().upper().startswith("SOC2")]
    )
    mitre_techniques = (
        [t.to_dict() for t in mapping.techniques]
        if mapping is not None
        else []
    )
    mitre_tactic = mapping.tactic if mapping is not None else ""
    mitre_str = mapping.mitre_attack_str if mapping is not None else str(item.get("mitre_attack") or "")

    return {
        **item,
        "verdict": verdict,
        "receipt_sha256": str(item.get("payload_sha256") or ""),
        "pubkey_fingerprint": str(item.get("signer_keyid") or ""),
        "public_key_path": public_key_path or "",
        "mitre_attack": mitre_str,
        "mitre_tactic": mitre_tactic,
        "mitre_techniques": mitre_techniques,
        "compliance_refs": comp_refs,
        "pci_dss_refs": pci_refs,
        "soc2_refs": soc2_refs,
        "compact_compliance": list(compact_compliance_pills(comp_refs)),
        "remediation": {
            "gpo_path": guidance.get("gpo_path")
            or "Apply baseline Windows audit/hardening GPO via Group Policy or Intune",
            "cmd": guidance.get("cmd")
            or playbook.get("cmd")
            or "python -m verimetry assess --out .\\evidence-elevated",
            "why_inconclusive": guidance.get("why_inconclusive")
            or "Missing Administrator privilege, audit policy precondition, or event log ACL prevented deterministic verification; never treat INCONCLUSIVE as PASS.",
            "blocker": playbook.get("blocker") or rationale,
        },
        "customer_summary": {
            "headline": playbook.get("headline") or f"{tid} — {verdict}",
            "body": playbook.get("customer") or rationale,
        },
    }


def _resolve_receipt_public_key(receipt_path: Path, workdir: Path, explicit_pub: str | None = None) -> Path | None:
    """Resolve the trusted Ed25519 public key strictly within workdir for a given receipt file."""
    if explicit_pub:
        p = _resolve_within_workdir(explicit_pub, workdir)
        if p is not None and p.exists() and p.is_file() and p.suffix.lower() == ".pem":
            return p
        return None
    shared_pub = workdir / "verimetry-key.pub.pem"
    candidates: list[Path] = []
    for cand in (
        receipt_path.parent / "signer.pub.pem",
        shared_pub,
        *sorted(receipt_path.parent.glob("*.pub.pem")),
        *sorted(workdir.glob("*.pub.pem")),
    ):
        if cand.exists() and cand.is_file() and cand not in candidates:
            candidates.append(cand)
    if not candidates:
        return None
    try:
        pack = load_json_strict(receipt_path)
    except Exception:
        return candidates[0]
    for pub in candidates:
        ok, _why = verify(pack, pub)
        if ok:
            return pub
    return candidates[0]


def _verify_receipt_file_status(receipt_path: Path, pub_path: Path | None) -> tuple[bool, str]:
    """Run real DSSE Ed25519 + deterministic rule verification on a local receipt file."""
    if pub_path is None or not pub_path.exists() or not pub_path.is_file():
        return False, "No trusted Ed25519 public key found in workspace"
    try:
        if receipt_path.stat().st_size > _MAX_RECEIPT_FILE_BYTES:
            return False, "Receipt file exceeds maximum allowed size"
        pack = load_json_strict(receipt_path)
        ok, why = verify(pack, pub_path)
        return bool(ok), str(why)
    except Exception as exc:
        return False, f"Verification failed: {exc}"


def _load_comparison_bundle(compare_dir: Path, workdir: Path) -> dict[str, Any] | None:
    """Load comparison-receipt.json from compare_dir into structured API payload."""
    rec_path = compare_dir / "comparison-receipt.json"
    if not rec_path.exists() or not rec_path.is_file():
        return None
    try:
        if rec_path.stat().st_size > _MAX_RECEIPT_FILE_BYTES:
            return None
        pack = load_json_strict(rec_path)
        rec, payload_sha, keyid, payload_type = extract_unverified_receipt(pack)
    except Exception:
        return None
    pub_path = _resolve_receipt_public_key(rec_path, workdir)
    sig_ok, sig_msg = _verify_receipt_file_status(rec_path, pub_path)
    obs = rec.get("observation") or {}
    raw_transitions = obs.get("transitions") or []
    enriched_transitions: list[dict[str, Any]] = []
    after_checks_like: list[dict[str, Any]] = []
    for tr in raw_transitions:
        tid = str(tr.get("test_id") or "")
        after_v = str(tr.get("after_verdict") or "INCONCLUSIVE").upper()
        after_rat = str(tr.get("after_rationale") or "")
        mapping = CHECK_MAPPINGS.get(tid)
        guidance = CHECK_REMEDIATION_GUIDANCE.get(tid, {})
        playbook = _check_playbook(tid, after_v, after_rat)
        comp_refs = list(tr.get("compliance_refs") or (mapping.compliance_refs if mapping else ()))
        pci_refs = list(tr.get("pci_dss_refs") or (mapping.pci_dss_refs if mapping else ()))
        soc2_refs = list(tr.get("soc2_refs") or (mapping.soc2_refs if mapping else ()))
        mitre_techs = list(tr.get("mitre_techniques") or ([t.to_dict() for t in mapping.techniques] if mapping else []))
        tactic = str(tr.get("mitre_tactic") or (mapping.tactic if mapping else ""))

        enriched = {
            **tr,
            "mitre_tactic": tactic,
            "mitre_techniques": mitre_techs,
            "compliance_refs": comp_refs,
            "pci_dss_refs": pci_refs,
            "soc2_refs": soc2_refs,
            "compact_compliance": list(compact_compliance_pills(comp_refs)),
            "remediation": {
                "gpo_path": guidance.get("gpo_path")
                or "Apply baseline Windows audit/hardening GPO via Group Policy or Intune",
                "cmd": guidance.get("cmd") or playbook.get("cmd") or "",
                "why_inconclusive": guidance.get("why_inconclusive")
                or "Missing Administrator privilege, audit policy precondition, or event log ACL.",
                "blocker": playbook.get("blocker") or after_rat,
            },
            "customer_summary": {
                "headline": playbook.get("headline") or f"{tid} — {after_v}",
                "body": str(tr.get("customer_impact") or playbook.get("customer") or after_rat),
            },
        }
        enriched_transitions.append(enriched)
        after_checks_like.append(
            {
                "test_id": tid,
                "title": str(tr.get("title") or tid),
                "verdict": after_v,
                "before_verdict": str(tr.get("before_verdict") or ""),
                "transition_class": str(tr.get("transition_class") or ""),
                "reason_codes": list(tr.get("after_reason_codes") or []),
                "rationale": after_rat,
                "mitre_attack": str(tr.get("mitre_attack") or (mapping.mitre_attack_str if mapping else "")),
                "mitre_tactic": tactic,
                "mitre_techniques": mitre_techs,
                "compliance_refs": comp_refs,
                "pci_dss_refs": pci_refs,
                "soc2_refs": soc2_refs,
                "compact_compliance": list(compact_compliance_pills(comp_refs)),
                "receipt_path": str(rec_path),
                "public_key_path": str(pub_path) if pub_path else "",
                "receipt_sha256": str(tr.get("after_sha256") or payload_sha),
                "pubkey_fingerprint": str(tr.get("after_signer_fingerprint") or keyid),
                "signature_verified": sig_ok,
                "verification_message": sig_msg,
                "remediation": enriched["remediation"],
                "customer_summary": enriched["customer_summary"],
            }
        )

    target_meta = rec.get("target") or {}
    return {
        "receipt_path": str(rec_path),
        "public_key_path": str(pub_path) if pub_path else "",
        "report_path": str(compare_dir / "comparison-report.html"),
        "receipt_sha256": payload_sha,
        "pubkey_fingerprint": keyid,
        "signature_verified": sig_ok,
        "verification_message": sig_msg,
        "payload_type": payload_type,
        "created_at": str(rec.get("created_at") or ""),
        "host": str(target_meta.get("host") or platform.node()),
        "client": str(target_meta.get("client") or ""),
        "verdict": str(rec.get("verdict") or "INCONCLUSIVE"),
        "rationale": str(rec.get("rationale") or ""),
        "metrics": obs.get("metrics") or {},
        "transitions": enriched_transitions,
        "checks": after_checks_like,
        "counts": count_verdicts(after_checks_like),
        "drift_alignment": obs.get("drift_alignment")
        or {
            "techniques": [t.to_dict() for t in COMPARISON_DRIFT_CONTEXT["techniques"]],
            "pci_dss_refs": list(COMPARISON_DRIFT_CONTEXT["pci_dss_refs"]),
            "soc2_refs": list(COMPARISON_DRIFT_CONTEXT["soc2_refs"]),
            "note": str(COMPARISON_DRIFT_CONTEXT["note"]),
        },
        "compliance_refs": list(
            rec.get("compliance_refs") or CHECK_MAPPINGS["WIN-ASSURANCE-COMPARE"].compliance_refs
        ),
        "mitre_attack": rec.get("mitre_attack") or CHECK_MAPPINGS["WIN-ASSURANCE-COMPARE"].to_receipt_mitre(),
    }


def _load_run_bundle(
    run_dir: Path,
    workdir: Path,
    *,
    run_id: str,
    label: str,
    run_kind: str,
    is_live_host: bool,
    default_mssp: str,
    default_client: str,
) -> dict[str, Any] | None:
    """Load an assessment directory of signed receipt-*.json files into a fleet/active-run bundle."""
    raw_checks = load_directory_verdicts(run_dir)
    all_receipt_files = sorted(
        p for p in run_dir.glob("receipt-*.json") if p.name != "comparison-receipt.json"
    ) if run_dir.exists() and run_dir.is_dir() else []
    if not raw_checks:
        return None
    shared_pub = workdir / "verimetry-key.pub.pem"
    pub_path = _resolve_dir_public_key(run_dir, shared_pub)
    pub_str = str(pub_path) if pub_path else ""
    checks: list[dict[str, Any]] = []
    parsed_paths: set[Path] = set()
    for raw_chk in raw_checks:
        enriched = _enrich_check_item(raw_chk, public_key_path=pub_str)
        rec_p = Path(enriched["receipt_path"])
        parsed_paths.add(rec_p.resolve())
        chk_ok, chk_msg = _verify_receipt_file_status(rec_p, pub_path)
        enriched["signature_verified"] = chk_ok
        enriched["verification_message"] = chk_msg
        checks.append(enriched)
    corrupted_files = [p.name for p in all_receipt_files if p.resolve() not in parsed_paths]
    counts = count_verdicts(checks)
    primary = checks[0]
    bundle_verified = (not corrupted_files) and all(bool(c.get("signature_verified")) for c in checks)
    first_failure = next((c["verification_message"] for c in checks if not c.get("signature_verified")), "")
    if corrupted_files:
        bundle_ver_msg = f"Corrupted or unreadable receipt file(s): {', '.join(corrupted_files)}"
    elif bundle_verified:
        bundle_ver_msg = primary.get("verification_message", "DSSE Ed25519 signature verified")
    else:
        bundle_ver_msg = first_failure or "One or more receipts failed DSSE Ed25519 verification"

    mitre_ids: list[str] = []
    all_pci: list[str] = []
    all_soc2: list[str] = []
    all_comp: list[str] = []
    for chk in checks:
        for t in chk.get("mitre_techniques") or []:
            tid = str(t.get("id") or "")
            if tid and tid not in mitre_ids:
                mitre_ids.append(tid)
        for ref in chk.get("pci_dss_refs") or []:
            if ref not in all_pci:
                all_pci.append(ref)
        for ref in chk.get("soc2_refs") or []:
            if ref not in all_soc2:
                all_soc2.append(ref)
        for ref in chk.get("compliance_refs") or []:
            if ref not in all_comp:
                all_comp.append(ref)

    tenant = next((c["client"] for c in checks if c.get("client")), "") or default_client
    host_name = next((c["target_host"] for c in checks if c.get("target_host")), "") or platform.node()
    created_at = max((c.get("created_at") or "" for c in checks), default="")

    return {
        "id": run_id,
        "label": label,
        "tenant": tenant,
        "mssp": default_mssp,
        "host": host_name,
        "is_live_host": is_live_host,
        "run_kind": run_kind,
        "directory": str(run_dir),
        "report_path": str(run_dir / "report.html"),
        "primary_receipt_path": primary["receipt_path"],
        "public_key_path": pub_str,
        "receipt_sha256": primary["receipt_sha256"],
        "pubkey_fingerprint": primary["pubkey_fingerprint"],
        "signature_verified": bundle_verified,
        "verification_message": bundle_ver_msg,
        "created_at": created_at,
        "counts": counts,
        "mitre_ids": mitre_ids,
        "pci_dss_refs": all_pci,
        "soc2_refs": all_soc2,
        "compact_compliance": list(compact_compliance_pills(all_comp)),
        "checks": checks,
        "simulated": any(bool(c.get("simulated")) for c in checks),
    }


def _discover_workspace_state(
    workdir: Path,
    mssp_label: str,
    client_label: str,
) -> dict[str, Any]:
    """Scan local workspace for live host evidence, comparison deltas, and saved local tenant bundles."""
    fleet: list[dict[str, Any]] = []
    receipts_index: list[dict[str, Any]] = []
    seen_dirs: set[Path] = set()

    comparison = _load_comparison_bundle(workdir / "evidence-comparison", workdir)
    elevated = _load_run_bundle(
        workdir / "evidence-elevated",
        workdir,
        run_id="live-host-elevated",
        label=f"{platform.node()} (Elevated)",
        run_kind="elevated",
        is_live_host=True,
        default_mssp=mssp_label,
        default_client=client_label,
    )
    baseline = _load_run_bundle(
        workdir / "evidence",
        workdir,
        run_id="live-host-baseline",
        label=f"{platform.node()} (Baseline)",
        run_kind="baseline",
        is_live_host=True,
        default_mssp=mssp_label,
        default_client=client_label,
    )

    if comparison is not None:
        all_comp = list(comparison.get("compliance_refs") or [])
        mitre_ids: list[str] = []
        pci_refs: list[str] = []
        soc2_refs: list[str] = []
        for tr in comparison.get("transitions") or []:
            for t in tr.get("mitre_techniques") or []:
                tid = str(t.get("id") or "")
                if tid and tid not in mitre_ids:
                    mitre_ids.append(tid)
            for ref in tr.get("pci_dss_refs") or []:
                if ref not in pci_refs:
                    pci_refs.append(ref)
            for ref in tr.get("soc2_refs") or []:
                if ref not in soc2_refs:
                    soc2_refs.append(ref)
            all_comp.extend(tr.get("compliance_refs") or [])
        fleet.append(
            {
                "id": "live-host-comparison",
                "label": f"{comparison['host']} (Before -> After Delta)",
                "tenant": comparison.get("client") or client_label,
                "mssp": mssp_label,
                "host": comparison["host"],
                "is_live_host": True,
                "run_kind": "comparison",
                "directory": str(workdir / "evidence-comparison"),
                "report_path": comparison["report_path"],
                "primary_receipt_path": comparison["receipt_path"],
                "public_key_path": comparison["public_key_path"],
                "receipt_sha256": comparison["receipt_sha256"],
                "pubkey_fingerprint": comparison["pubkey_fingerprint"],
                "signature_verified": comparison["signature_verified"],
                "verification_message": comparison["verification_message"],
                "created_at": comparison["created_at"],
                "counts": comparison["counts"],
                "mitre_ids": mitre_ids,
                "pci_dss_refs": pci_refs,
                "soc2_refs": soc2_refs,
                "compact_compliance": list(compact_compliance_pills(all_comp)),
                "checks": comparison["checks"],
                "metrics": comparison["metrics"],
                "drift_alignment": comparison["drift_alignment"],
                "simulated": bool(elevated["simulated"]) if elevated else (bool(baseline["simulated"]) if baseline else False),
            }
        )
        seen_dirs.add((workdir / "evidence-comparison").resolve())
        receipts_index.append(
            {
                "label": "Comparison Delta · comparison-receipt.json",
                "receipt_path": comparison["receipt_path"],
                "public_key_path": comparison["public_key_path"],
                "test_id": "WIN-ASSURANCE-COMPARE",
                "verdict": comparison["verdict"],
                "receipt_sha256": comparison["receipt_sha256"],
                "pubkey_fingerprint": comparison["pubkey_fingerprint"],
                "signature_verified": comparison["signature_verified"],
                "created_at": comparison["created_at"],
            }
        )

    for live_bundle, rel_name in ((elevated, "evidence-elevated"), (baseline, "evidence")):
        if live_bundle is not None:
            fleet.append(live_bundle)
            seen_dirs.add((workdir / rel_name).resolve())
            for chk in live_bundle["checks"]:
                receipts_index.append(
                    {
                        "label": f"{rel_name} · {chk['test_id']} ({chk['verdict']})",
                        "receipt_path": chk["receipt_path"],
                        "public_key_path": chk["public_key_path"],
                        "test_id": chk["test_id"],
                        "verdict": chk["verdict"],
                        "receipt_sha256": chk["receipt_sha256"],
                        "pubkey_fingerprint": chk["pubkey_fingerprint"],
                        "signature_verified": chk["signature_verified"],
                        "created_at": chk.get("created_at") or "",
                    }
                )

    # Discover additional saved local tenant directories (workdir/tenants/* and direct subdirs)
    candidate_dirs: list[Path] = []
    tenants_root = workdir / "tenants"
    if tenants_root.exists() and tenants_root.is_dir():
        for child in sorted(tenants_root.iterdir()):
            if child.is_dir() and not child.is_symlink():
                candidate_dirs.append(child)
    if workdir.exists() and workdir.is_dir():
        for child in sorted(workdir.iterdir()):
            if (
                child.is_dir()
                and not child.is_symlink()
                and child.name not in ("evidence", "evidence-elevated", "evidence-comparison", "tenants")
                and not child.name.startswith(".")
            ):
                candidate_dirs.append(child)

    for cdir in candidate_dirs:
        resolved = cdir.resolve()
        if resolved in seen_dirs:
            continue
        bundle = _load_run_bundle(
            cdir,
            workdir,
            run_id=f"tenant-{cdir.name}",
            label=cdir.name,
            run_kind="tenant",
            is_live_host=False,
            default_mssp=mssp_label,
            default_client=cdir.name.replace("-", " ").title(),
        )
        if bundle is None:
            continue
        seen_dirs.add(resolved)
        fleet.append(bundle)
        for chk in bundle["checks"]:
            receipts_index.append(
                {
                    "label": f"{bundle['tenant']} ({cdir.name}) · {chk['test_id']} ({chk['verdict']})",
                    "receipt_path": chk["receipt_path"],
                    "public_key_path": chk["public_key_path"],
                    "test_id": chk["test_id"],
                    "verdict": chk["verdict"],
                    "receipt_sha256": chk["receipt_sha256"],
                    "pubkey_fingerprint": chk["pubkey_fingerprint"],
                    "signature_verified": chk["signature_verified"],
                    "created_at": chk.get("created_at") or "",
                }
            )

    active_run = fleet[0] if fleet else None
    return {
        "fleet": fleet,
        "active_run": active_run,
        "comparison": comparison,
        "receipts": receipts_index,
        "can_compare": (baseline is not None and elevated is not None),
        "default_before_dir": str(workdir / "evidence"),
        "default_after_dir": str(workdir / "evidence-elevated"),
    }


def _detect_host_metadata() -> dict[str, Any]:
    priv = get_privilege_context()
    return {
        "hostname": platform.node() or "local-host",
        "os_platform": priv["platform"],
        "os_release": platform.release(),
        "os_build": platform.version(),
        "is_windows": priv["is_windows"],
        "is_admin": priv["is_admin"],
        "mode": priv["mode"],
        "badge_text": priv["badge_text"],
        "badge_kind": priv["badge_kind"],
    }


def _in_memory_tamper_verify(
    receipt_path: Path,
    public_path: Path,
    expected_nonce: str | None = None,
) -> dict[str, Any]:
    """Flip 1 bit of 1 payload byte in memory on a copy and run the real DSSE Ed25519 verifier."""
    envelope = load_json_strict(receipt_path)
    if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), str) or not envelope["payload"]:
        return {
            "ok": True,
            "valid": False,
            "status": "REJECTED",
            "tamper_simulated": True,
            "message": "Source file is not a valid DSSE envelope with a base64 payload",
        }
    raw = bytearray(base64.b64decode(envelope["payload"], validate=True))
    if not raw:
        return {
            "ok": True,
            "valid": False,
            "status": "REJECTED",
            "tamper_simulated": True,
            "message": "DSSE payload is empty",
        }

    orig_sha = hashlib.sha256(bytes(raw)).hexdigest()
    sigs = envelope.get("signatures") or []
    keyid = str(sigs[0].get("keyid") or "") if sigs and isinstance(sigs[0], dict) else ""

    flip_idx = len(raw) // 2
    orig_byte = raw[flip_idx]
    raw[flip_idx] = orig_byte ^ 0x01
    forged_byte = raw[flip_idx]
    tampered_sha = hashlib.sha256(bytes(raw)).hexdigest()

    # Construct strictly in-memory copy — never writes or modifies receipt_path on disk
    forged_env = dict(envelope)
    forged_env["payload"] = base64.b64encode(bytes(raw)).decode("ascii")

    ok, why = verify(forged_env, public_path, expected_nonce=expected_nonce)
    return {
        "ok": True,
        "valid": bool(ok),
        "status": "VALID" if ok else "REJECTED",
        "tamper_simulated": True,
        "message": why,
        "receipt_path": str(receipt_path),
        "public_key_path": str(public_path),
        "receipt_sha256": orig_sha,
        "original_sha256": orig_sha,
        "tampered_sha256": tampered_sha,
        "pubkey_fingerprint": keyid,
        "flipped_byte_offset": flip_idx,
        "original_byte_hex": f"0x{orig_byte:02x}",
        "forged_byte_hex": f"0x{forged_byte:02x}",
        "disk_modified": False,
    }


def render_control_plane_html(
    session_token: str,
    initial_mssp: str = DEFAULT_MSSP_NAME,
    initial_client: str = DEFAULT_CLIENT_NAME,
    version: str = __version__,
    script_nonce: str | None = None,
) -> str:
    """Render the self-contained 2027 Cryptographic Precision Control Plane dashboard (zero CDNs)."""
    nonce_val = script_nonce if script_nonce else secrets.token_urlsafe(16)
    safe_nonce_attr = html_lib.escape(nonce_val, quote=True)
    safe_token_js = _js_string_literal(session_token)
    safe_mssp_js = _js_string_literal(initial_mssp)
    safe_client_js = _js_string_literal(initial_client)
    safe_mssp_html = html_lib.escape(initial_mssp, quote=True)
    safe_client_html = html_lib.escape(initial_client, quote=True)
    safe_version = html_lib.escape(version, quote=True)
    safe_banner_html = html_lib.escape(READONLY_BANNER_TEXT, quote=True)
    safe_scope_html = html_lib.escape(COMPLIANCE_SCOPE_NOTE, quote=True)
    safe_issue_url_js = _js_string_literal(ISSUE_FEEDBACK_URL)

    return f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verimetry v{safe_version} — Local Cryptographic Control Plane</title>
<meta name="description" content="Verimetry local-first Windows telemetry assurance Control Plane linking MSSP Operations and Customer Trust Portal via matching signed DSSE v1 Ed25519 receipts.">
<style>
:root, [data-theme="dark"] {{
  color-scheme: dark;
  --bg: #0B0F17;
  --bg-elev: #101622;
  --bg-card: #141B29;
  --bg-hover: #192233;
  --bg-well: #080C12;
  --border: rgba(226, 232, 240, 0.085);
  --border-strong: rgba(226, 232, 240, 0.16);
  --inner-hi: inset 0 1px 0 rgba(255, 255, 255, 0.045);
  --text: #F1F5F9;
  --text-sec: #CBD5E1;
  --text-muted: #94A3B8;
  --text-dim: #64748B;
  --btn-primary-bg: #F8FAFC;
  --btn-primary-fg: #0B0F17;
  --btn-primary-hover: #E2E8F0;
  --sky: #38BDF8;
  --sky-soft: rgba(56, 189, 248, 0.11);
  --sky-border: rgba(56, 189, 248, 0.28);
  --pass: #10B981;
  --pass-soft: rgba(16, 185, 129, 0.12);
  --pass-border: rgba(16, 185, 129, 0.30);
  --inc: #F59E0B;
  --inc-soft: rgba(245, 158, 11, 0.12);
  --inc-border: rgba(245, 158, 11, 0.32);
  --fail: #F43F5E;
  --fail-soft: rgba(244, 63, 94, 0.12);
  --fail-border: rgba(244, 63, 94, 0.32);
  --shadow: 0 12px 32px rgba(0, 0, 0, 0.38);
}}
[data-theme="light"] {{
  color-scheme: light;
  --bg: #F8FAFC;
  --bg-elev: #FFFFFF;
  --bg-card: #FFFFFF;
  --bg-hover: #F1F5F9;
  --bg-well: #F1F5F9;
  --border: #E2E8F0;
  --border-strong: #CBD5E1;
  --inner-hi: inset 0 1px 0 rgba(255, 255, 255, 0.8);
  --text: #0F172A;
  --text-sec: #334155;
  --text-muted: #475569;
  --text-dim: #64748B;
  --btn-primary-bg: #0F172A;
  --btn-primary-fg: #FFFFFF;
  --btn-primary-hover: #1E293B;
  --sky: #0284C7;
  --sky-soft: rgba(2, 132, 199, 0.09);
  --sky-border: rgba(2, 132, 199, 0.26);
  --pass: #059669;
  --pass-soft: rgba(5, 150, 105, 0.09);
  --pass-border: rgba(5, 150, 105, 0.28);
  --inc: #B45309;
  --inc-soft: rgba(217, 119, 6, 0.10);
  --inc-border: rgba(217, 119, 6, 0.30);
  --fail: #E11D48;
  --fail-soft: rgba(225, 29, 72, 0.09);
  --fail-border: rgba(225, 29, 72, 0.28);
  --shadow: 0 2px 10px rgba(15, 23, 42, 0.06);
}}
*, *::before, *::after {{ box-sizing: border-box; }}
html, body {{
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--text);
  font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, system-ui, sans-serif;
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}}
.mono {{
  font-family: "JetBrains Mono", "Cascadia Code", "SFMono-Regular", Consolas, ui-monospace, monospace;
  font-variant-numeric: tabular-nums;
}}
button, input, select {{
  font: inherit;
  color: inherit;
}}
button {{
  cursor: pointer;
  border: 1px solid var(--border-strong);
  background: var(--bg-card);
  color: var(--text);
  border-radius: 7px;
  padding: 7px 13px;
  font-size: 13px;
  font-weight: 600;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  transition: background 140ms ease, border-color 140ms ease, transform 90ms ease;
}}
button:hover:not(:disabled) {{
  background: var(--bg-hover);
  border-color: var(--text-dim);
}}
button:active:not(:disabled) {{ transform: translateY(0.5px); }}
button:disabled {{ opacity: 0.48; cursor: not-allowed; }}
.btn-primary {{
  background: var(--btn-primary-bg);
  color: var(--btn-primary-fg);
  border-color: transparent;
}}
.btn-primary:hover:not(:disabled) {{
  background: var(--btn-primary-hover);
  border-color: transparent;
}}
.btn-danger {{
  background: var(--fail-soft);
  color: var(--fail);
  border-color: var(--fail-border);
}}
.btn-danger:hover:not(:disabled) {{
  background: var(--fail);
  color: #FFFFFF;
}}
.btn-pass {{
  background: var(--pass-soft);
  color: var(--pass);
  border-color: var(--pass-border);
}}
.btn-pass:hover:not(:disabled) {{
  background: var(--pass);
  color: #FFFFFF;
}}
.btn-sm {{
  padding: 4px 9px;
  font-size: 12px;
  border-radius: 6px;
}}

/* Sticky Topbar */
.topbar {{
  position: sticky;
  top: 0;
  z-index: 40;
  background: var(--bg-elev);
  border-bottom: 1px solid var(--border);
  backdrop-filter: blur(10px);
}}
.topbar-inner {{
  max-width: 1280px;
  margin: 0 auto;
  padding: 10px 20px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}}
.brand {{
  display: flex;
  align-items: center;
  gap: 10px;
}}
.brand-mark {{
  width: 26px;
  height: 26px;
  border-radius: 7px;
  background: var(--bg-well);
  border: 1px solid var(--border-strong);
  display: grid;
  place-items: center;
  flex-shrink: 0;
}}
.brand-name {{
  font-weight: 800;
  letter-spacing: 0.08em;
  font-size: 13.5px;
}}
.brand-meta {{
  font-size: 11.5px;
  color: var(--text-muted);
  padding: 2px 7px;
  border-radius: 5px;
  background: var(--bg-well);
  border: 1px solid var(--border);
}}
.priv-badge {{
  font-size: 11.5px;
  font-weight: 700;
  padding: 3px 9px;
  border-radius: 6px;
  border: 1px solid var(--border-strong);
  display: inline-flex;
  align-items: center;
  gap: 5px;
}}
.priv-badge.pass {{ background: var(--pass-soft); color: var(--pass); border-color: var(--pass-border); }}
.priv-badge.inc {{ background: var(--inc-soft); color: var(--inc); border-color: var(--inc-border); }}
.priv-badge.info {{ background: var(--sky-soft); color: var(--sky); border-color: var(--sky-border); }}

/* Perspective Switcher */
.perspective-switcher {{
  display: inline-flex;
  padding: 3px;
  border-radius: 9px;
  background: var(--bg-well);
  border: 1px solid var(--border-strong);
  gap: 3px;
}}
.persp-btn {{
  border: none;
  background: transparent;
  color: var(--text-muted);
  padding: 6px 14px;
  border-radius: 6px;
  font-size: 12.5px;
  font-weight: 700;
}}
.persp-btn:hover:not(:disabled) {{
  color: var(--text);
  background: transparent;
  border: none;
}}
.persp-btn[aria-selected="true"] {{
  background: var(--bg-card);
  color: var(--text);
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.28), var(--inner-hi);
}}
.topbar-utils {{
  display: flex;
  align-items: center;
  gap: 8px;
}}

/* Main Container */
.shell {{
  max-width: 1280px;
  margin: 0 auto;
  padding: 18px 20px 56px;
}}

/* Persistent Cryptographic Match Seal */
.match-seal {{
  background: var(--bg-card);
  border: 1px solid var(--border-strong);
  box-shadow: var(--inner-hi), var(--shadow);
  border-radius: 11px;
  padding: 13px 16px;
  margin-bottom: 18px;
}}
.seal-row {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}}
.seal-identity {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}}
.seal-kicker {{
  font-size: 11px;
  font-weight: 800;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--text-muted);
}}
.seal-status {{
  font-size: 11.5px;
  font-weight: 800;
  padding: 2px 9px;
  border-radius: 5px;
  border: 1px solid var(--border-strong);
}}
.seal-status.valid {{ background: var(--pass-soft); color: var(--pass); border-color: var(--pass-border); }}
.seal-status.rejected {{ background: var(--fail-soft); color: var(--fail); border-color: var(--fail-border); }}
.seal-status.idle {{ background: var(--bg-well); color: var(--text-muted); }}
.seal-hashes {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-top: 9px;
  padding-top: 9px;
  border-top: 1px solid var(--border);
}}
.hash-chip {{
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 4px 10px;
  border-radius: 6px;
  background: var(--bg-well);
  border: 1px solid var(--border);
  font-size: 11.5px;
  max-width: 100%;
}}
.hash-chip .hlbl {{ color: var(--text-dim); font-weight: 700; text-transform: uppercase; font-size: 10.5px; letter-spacing: 0.05em; }}
.hash-chip .hval {{ color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 240px; }}
.seal-note {{
  font-size: 12px;
  color: var(--text-muted);
}}

/* Tamper Inspection Drawer */
.tamper-drawer {{
  display: none;
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
}}
.tamper-drawer.open {{ display: block; }}
.tamper-controls {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}}
.tamper-controls select {{
  flex: 1 1 280px;
  min-width: 220px;
  background: var(--bg-well);
  border: 1px solid var(--border-strong);
  border-radius: 7px;
  padding: 7px 10px;
  font-size: 12.5px;
}}
.tamper-result {{
  margin-top: 12px;
  padding: 12px 14px;
  border-radius: 8px;
  background: var(--bg-well);
  border: 1px solid var(--border);
  font-size: 12.5px;
}}
.tamper-result.valid {{ border-color: var(--pass-border); }}
.tamper-result.rejected {{ border-color: var(--fail-border); }}
.tamper-grid {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 8px 14px;
  margin-top: 8px;
}}
.kv-lbl {{ font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-dim); font-weight: 700; }}
.kv-val {{ font-size: 12px; color: var(--text); word-break: break-all; margin-top: 2px; }}

/* Views */
.view-panel {{ display: none; }}
.view-panel.active {{ display: block; }}

/* Runner Bar */
.runner-card {{
  background: var(--bg-card);
  border: 1px solid var(--border);
  box-shadow: var(--inner-hi);
  border-radius: 11px;
  padding: 14px 16px;
  margin-bottom: 16px;
}}
.runner-grid {{
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
}}
.runner-inputs {{
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  flex: 1 1 360px;
}}
.field {{
  display: flex;
  flex-direction: column;
  gap: 4px;
  flex: 1 1 170px;
}}
.field label {{
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-muted);
}}
.field input {{
  background: var(--bg-well);
  border: 1px solid var(--border-strong);
  border-radius: 7px;
  padding: 7px 10px;
  font-size: 13px;
  outline: none;
}}
.field input:focus {{ border-color: var(--sky); }}
.runner-actions {{
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}}
.runner-foot {{
  margin-top: 10px;
  padding-top: 9px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
  color: var(--text-muted);
}}
.status-msg {{ color: var(--text-sec); font-weight: 500; }}
.status-msg.err {{ color: var(--fail); }}
.status-msg.ok {{ color: var(--pass); }}

/* Telemetry Truth Bar (Honest 3-Way Split — Never a Fake Percentage Score) */
.truth-card {{
  background: var(--bg-card);
  border: 1px solid var(--border);
  box-shadow: var(--inner-hi);
  border-radius: 11px;
  padding: 16px 18px;
  margin-bottom: 16px;
}}
.truth-head {{
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 12px;
}}
.truth-head h2 {{
  margin: 0;
  font-size: 14.5px;
  letter-spacing: -0.015em;
}}
.truth-sub {{
  font-size: 12px;
  color: var(--text-muted);
}}
.truth-bar {{
  height: 10px;
  border-radius: 999px;
  background: var(--bg-well);
  border: 1px solid var(--border);
  overflow: hidden;
  display: flex;
  margin-bottom: 14px;
}}
.truth-seg {{ height: 100%; transition: width 220ms ease; }}
.truth-seg.pass {{ background: var(--pass); }}
.truth-seg.inc {{ background: var(--inc); }}
.truth-seg.fail {{ background: var(--fail); }}
.truth-tiles {{
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}}
@media (max-width: 720px) {{
  .truth-tiles {{ grid-template-columns: 1fr; }}
}}
.truth-tile {{
  padding: 11px 13px;
  border-radius: 8px;
  background: var(--bg-well);
  border: 1px solid var(--border);
}}
.truth-tile .tlbl {{
  font-size: 11.5px;
  font-weight: 700;
  display: flex;
  align-items: center;
  gap: 6px;
}}
.truth-tile.pass .tlbl {{ color: var(--pass); }}
.truth-tile.inc .tlbl {{ color: var(--inc); }}
.truth-tile.fail .tlbl {{ color: var(--fail); }}
.truth-tile .tnum {{
  font-size: 24px;
  font-weight: 800;
  letter-spacing: -0.02em;
  margin: 3px 0 2px;
}}
.truth-tile .tdesc {{
  font-size: 11.5px;
  color: var(--text-muted);
}}
.delta-strip {{
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}}
.delta-pill {{
  padding: 5px 10px;
  border-radius: 7px;
  background: var(--bg-well);
  border: 1px solid var(--border);
  font-size: 12px;
  color: var(--text-sec);
}}

/* Section Header & Cards */
.section-hdr {{
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  margin: 20px 0 10px;
}}
.section-hdr h2, .section-hdr h3 {{
  margin: 0;
  font-size: 15px;
  letter-spacing: -0.015em;
}}
.section-hdr span {{
  font-size: 12px;
  color: var(--text-muted);
}}
.table-wrap {{
  background: var(--bg-card);
  border: 1px solid var(--border);
  box-shadow: var(--inner-hi);
  border-radius: 11px;
  overflow-x: auto;
}}
table {{
  width: 100%;
  border-collapse: collapse;
  text-align: left;
}}
th {{
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-dim);
  padding: 10px 14px;
  border-bottom: 1px solid var(--border);
  background: var(--bg-elev);
  white-space: nowrap;
}}
td {{
  padding: 11px 14px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
  font-size: 13px;
}}
tr:last-child td {{ border-bottom: none; }}
tr.clickable {{ cursor: pointer; transition: background 120ms ease; }}
tr.clickable:hover {{ background: var(--bg-hover); }}
tr.selected-row {{ background: var(--sky-soft); }}

/* Badges & Verdict Pills */
.vpill {{
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 9px;
  border-radius: 6px;
  font-size: 11.5px;
  font-weight: 800;
  letter-spacing: 0.03em;
  border: 1px solid transparent;
  white-space: nowrap;
}}
.vpill.pass {{ background: var(--pass-soft); color: var(--pass); border-color: var(--pass-border); }}
.vpill.inconclusive {{ background: var(--inc-soft); color: var(--inc); border-color: var(--inc-border); }}
.vpill.fail {{ background: var(--fail-soft); color: var(--fail); border-color: var(--fail-border); }}
.tag {{
  display: inline-flex;
  align-items: center;
  padding: 2px 7px;
  border-radius: 5px;
  font-size: 11px;
  font-weight: 700;
  border: 1px solid var(--border-strong);
  background: var(--bg-well);
  color: var(--text-sec);
  white-space: nowrap;
}}
.tag.live {{ background: var(--pass-soft); color: var(--pass); border-color: var(--pass-border); }}
.tag.mitre {{ background: var(--sky-soft); color: var(--sky); border-color: var(--sky-border); }}
.tag.pci {{ background: var(--bg-well); color: var(--text); border-color: var(--border-strong); }}
.tag.soc2 {{ background: var(--pass-soft); color: var(--pass); border-color: var(--pass-border); }}
.tags-row {{ display: flex; flex-wrap: wrap; gap: 5px; align-items: center; }}

/* Remediation & Why Inconclusive Drawers inside Check Matrix */
.drawer-row td {{
  background: var(--bg-well);
  padding: 13px 16px;
}}
.remed-box {{
  display: flex;
  flex-direction: column;
  gap: 8px;
}}
.cmd-block {{
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 11px;
  border-radius: 7px;
  background: var(--bg-card);
  border: 1px solid var(--border-strong);
  font-size: 12px;
  word-break: break-all;
}}
.inc-callout {{
  padding: 10px 12px;
  border-radius: 8px;
  background: var(--inc-soft);
  border: 1px solid var(--inc-border);
  font-size: 12.5px;
}}
.inc-callout b {{ color: var(--inc); }}

/* Customer Trust Portal */
.portal-hero {{
  background: var(--bg-card);
  border: 1px solid var(--border-strong);
  box-shadow: var(--inner-hi);
  border-radius: 12px;
  padding: 20px 22px;
  margin-bottom: 16px;
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
}}
.portal-hero h1 {{
  margin: 4px 0 6px;
  font-size: clamp(19px, 2.4vw, 24px);
  letter-spacing: -0.025em;
  line-height: 1.25;
}}
.portal-hero p {{
  margin: 0;
  color: var(--text-muted);
  max-width: 720px;
  font-size: 13.5px;
}}
.portal-kicker {{
  font-size: 11px;
  font-weight: 800;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--text-dim);
}}
.compliance-strip {{
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 16px;
  margin-bottom: 16px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}}
.exec-grid {{
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}}
@media (max-width: 820px) {{
  .exec-grid {{ grid-template-columns: 1fr; }}
}}
.exec-card {{
  background: var(--bg-card);
  border: 1px solid var(--border);
  box-shadow: var(--inner-hi);
  border-radius: 10px;
  padding: 15px 16px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}}
.exec-card-top {{
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}}
.exec-card h3 {{
  margin: 0;
  font-size: 14.5px;
  letter-spacing: -0.015em;
}}
.exec-headline {{
  font-size: 13px;
  font-weight: 700;
  color: var(--text);
}}
.exec-body {{
  margin: 0;
  font-size: 12.5px;
  color: var(--text-muted);
}}
.empty-state {{
  background: var(--bg-card);
  border: 1px dashed var(--border-strong);
  border-radius: 11px;
  padding: 28px 22px;
  text-align: center;
  color: var(--text-muted);
}}
.empty-state h3 {{ margin: 0 0 6px; color: var(--text); font-size: 15px; }}
.empty-state p {{ margin: 0 0 14px; font-size: 13px; }}
.print-crypto-footer {{
  display: none;
}}

/* 1-Page Executive PDF Print CSS */
@page {{
  size: letter portrait;
  margin: 10mm 11mm 14mm 11mm;
}}
@media print {{
  :root, [data-theme="dark"], [data-theme="light"] {{
    color-scheme: light;
    --bg: #FFFFFF;
    --bg-elev: #FFFFFF;
    --bg-card: #FFFFFF;
    --bg-hover: #F8FAFC;
    --bg-well: #F8FAFC;
    --border: #CBD5E1;
    --border-strong: #94A3B8;
    --inner-hi: none;
    --text: #0F172A;
    --text-sec: #1E293B;
    --text-muted: #334155;
    --text-dim: #475569;
    --shadow: none;
  }}
  *, *::before, *::after {{
    -webkit-print-color-adjust: exact !important;
    print-color-adjust: exact !important;
  }}
  body {{
    background: #FFFFFF !important;
    color: #0F172A !important;
    font-size: 10.5px !important;
    line-height: 1.35 !important;
  }}
  .topbar,
  #view-mssp,
  .tamper-drawer,
  .no-print,
  button {{
    display: none !important;
  }}
  #view-customer {{
    display: block !important;
  }}
  .shell {{
    max-width: 100% !important;
    padding: 0 0 26px !important;
  }}
  .match-seal {{
    padding: 8px 10px !important;
    margin-bottom: 10px !important;
    box-shadow: none !important;
  }}
  .portal-hero {{
    padding: 10px 12px !important;
    margin-bottom: 10px !important;
  }}
  .portal-hero h1 {{ font-size: 17px !important; }}
  .truth-card {{
    padding: 10px 12px !important;
    margin-bottom: 10px !important;
  }}
  .truth-tile {{ padding: 6px 9px !important; }}
  .truth-tile .tnum {{ font-size: 17px !important; }}
  .compliance-strip {{ padding: 7px 10px !important; margin-bottom: 10px !important; }}
  .exec-grid {{
    grid-template-columns: repeat(2, 1fr) !important;
    gap: 8px !important;
  }}
  .exec-card {{
    padding: 8px 10px !important;
    gap: 4px !important;
    break-inside: avoid;
    page-break-inside: avoid;
  }}
  .exec-card h3 {{ font-size: 11.5px !important; }}
  .exec-headline, .exec-body {{ font-size: 9.5px !important; }}
  .print-crypto-footer {{
    display: flex !important;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    position: fixed;
    left: 0;
    right: 0;
    bottom: 0;
    padding: 6px 11mm;
    background: #FFFFFF;
    border-top: 1px solid #CBD5E1;
    font-size: 8.5px;
    color: #334155;
  }}
}}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <div class="brand-mark" aria-hidden="true">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 2L4 5v6c0 5.5 3.4 9.7 8 11 4.6-1.3 8-5.5 8-11V5l-8-3z"/>
          <path d="M9 12l2 2 4-4"/>
        </svg>
      </div>
      <span class="brand-name">VERIMETRY</span>
      <span class="brand-meta mono">v{safe_version} · 127.0.0.1</span>
      <span id="priv-badge" class="priv-badge info">Checking host…</span>
    </div>

    <div class="perspective-switcher" role="tablist" aria-label="Control Plane Perspective">
      <button type="button" class="persp-btn" id="tab-mssp" role="tab" aria-selected="true" aria-controls="view-mssp">MSSP Multi-Tenant Command</button>
      <button type="button" class="persp-btn" id="tab-customer" role="tab" aria-selected="false" aria-controls="view-customer">Customer Trust Portal</button>
    </div>

    <div class="topbar-utils">
      <button type="button" class="btn-sm" id="btn-issue-copy" title="Copy anonymized 5-line Issue #1 report (zero hostnames, zero private keys)">Copy Issue #1 Summary</button>
      <button type="button" class="btn-sm" id="btn-theme">Executive Light</button>
    </div>
  </div>
</header>

<main class="shell">
  <!-- Persistent Cryptographic Match Seal (Identical Receipt Proof across BOTH Perspectives) -->
  <section id="match-seal" class="match-seal" aria-label="Cryptographic Match Seal">
    <div class="seal-row">
      <div class="seal-identity">
        <span class="seal-kicker">Cryptographic Match Seal</span>
        <span id="seal-status" class="seal-status idle">AWAITING RECEIPT</span>
        <span class="seal-note">MSSP Command &amp; Customer Trust Portal read the exact same DSSE v1 Ed25519 signed receipt.</span>
      </div>
      <div class="no-print" style="display:flex;gap:8px;flex-wrap:wrap">
        <button type="button" class="btn-sm" id="btn-toggle-tamper">Inspect &amp; Simulate 1-Byte Tamper</button>
        <button type="button" class="btn-sm" id="btn-copy-verify-cli">Copy Verify CLI</button>
      </div>
    </div>
    <div class="seal-hashes">
      <div class="hash-chip"><span class="hlbl">Receipt SHA-256</span><span id="seal-sha" class="hval mono">—</span></div>
      <div class="hash-chip"><span class="hlbl">Ed25519 Key Fingerprint</span><span id="seal-fp" class="hval mono">—</span></div>
      <div class="hash-chip"><span class="hlbl">Signed Artifact</span><span id="seal-artifact" class="hval mono">—</span></div>
    </div>

    <div id="tamper-drawer" class="tamper-drawer" aria-label="DSSE Signature Verifier and 1-Byte Tamper Trap">
      <div class="tamper-controls">
        <select id="tamper-receipt-select" aria-label="Select signed DSSE receipt to verify"></select>
        <button type="button" class="btn-pass btn-sm" id="btn-verify-intact">Verify Intact Receipt</button>
        <button type="button" class="btn-danger btn-sm" id="btn-verify-tamper">Simulate 1-Byte Tamper</button>
      </div>
      <div id="tamper-result" class="tamper-result" style="display:none"></div>
    </div>
  </section>

  <!-- VIEW A: MSSP MULTI-TENANT COMMAND (DEFAULT) -->
  <section id="view-mssp" class="view-panel active" role="tabpanel" aria-labelledby="tab-mssp">
    <div class="runner-card">
      <div class="runner-grid">
        <div class="runner-inputs">
          <div class="field">
            <label for="input-mssp">MSSP Name</label>
            <input id="input-mssp" type="text" maxlength="120" placeholder="SecValMSSP" value="{safe_mssp_html}">
          </div>
          <div class="field">
            <label for="input-client">Customer Tenant</label>
            <input id="input-client" type="text" maxlength="120" placeholder="Acme Corp" value="{safe_client_html}">
          </div>
        </div>
        <div class="runner-actions">
          <button type="button" class="btn-primary" id="btn-run-assess">Run Live Assessment</button>
          <button type="button" id="btn-relaunch-uac">Relaunch Elevated (UAC)</button>
          <button type="button" id="btn-compare">Compare Before &rarr; After</button>
          <button type="button" class="btn-sm" id="btn-save-tenant" title="Run and save a separate signed bundle under tenants/ for this Customer Tenant">Save as Tenant Run</button>
        </div>
      </div>
      <div class="runner-foot">
        <span>{safe_banner_html}</span>
        <span id="runner-status" class="status-msg">Ready.</span>
      </div>
    </div>

    <section class="truth-card" aria-label="MSSP Telemetry Truth Bar">
      <div class="truth-head">
        <h2>Telemetry Truth Split</h2>
        <span id="mssp-truth-sub" class="truth-sub">Honest 3-way evidence breakdown — missing visibility stays INCONCLUSIVE, never inflated into a fake score.</span>
      </div>
      <div class="truth-bar" role="img" aria-label="Three-way verdict distribution bar">
        <div id="mssp-bar-pass" class="truth-seg pass" style="width:0%"></div>
        <div id="mssp-bar-inc" class="truth-seg inc" style="width:0%"></div>
        <div id="mssp-bar-fail" class="truth-seg fail" style="width:0%"></div>
      </div>
      <div class="truth-tiles">
        <div class="truth-tile pass">
          <div class="tlbl"><span>&#10003;</span> Verified Clean (PASS)</div>
          <div id="mssp-cnt-pass" class="tnum mono">0</div>
          <div class="tdesc">Prerequisites verified and live telemetry observed</div>
        </div>
        <div class="truth-tile inc">
          <div class="tlbl"><span>&#9671;</span> Blind / INCONCLUSIVE</div>
          <div id="mssp-cnt-inc" class="tnum mono">0</div>
          <div class="tdesc">Missing privilege, ACL, or audit policy — never treated as PASS</div>
        </div>
        <div class="truth-tile fail">
          <div class="tlbl"><span>&#10005;</span> Confirmed FAIL</div>
          <div id="mssp-cnt-fail" class="tnum mono">0</div>
          <div class="tdesc">Prerequisites met, expected security telemetry absent</div>
        </div>
      </div>
      <div id="mssp-delta-strip" class="delta-strip" style="display:none"></div>
    </section>

    <div class="section-hdr">
      <h2>Multi-Tenant Fleet Queue</h2>
      <span>Live local host pinned at top alongside saved local workspace tenant receipts</span>
    </div>
    <div id="fleet-container" class="table-wrap"></div>

    <div class="section-hdr">
      <h2>Telemetry Checks &amp; MSSP Remediation Drawer</h2>
      <span>Click any check row to inspect copy-paste auditpol/GPO remediation (FAIL) or privilege/ACL gates (INCONCLUSIVE)</span>
    </div>
    <div id="checks-container" class="table-wrap"></div>

    <div class="section-hdr">
      <h3>MITRE ATT&amp;CK &rarr; PCI-DSS v4.0.1 Crosswalk</h3>
      <span>Data-driven control assurance mapping for QSA &amp; SOC audit packets</span>
    </div>
    <div id="crosswalk-container" class="table-wrap"></div>
  </section>

  <!-- VIEW B: CUSTOMER TRUST PORTAL (PROVIDED BY MSSP) -->
  <section id="view-customer" class="view-panel" role="tabpanel" aria-labelledby="tab-customer">
    <section class="portal-hero">
      <div>
        <div class="portal-kicker">Verified Endpoint Telemetry Assurance</div>
        <h1 id="portal-heading"><span id="portal-mssp">{safe_mssp_html}</span> — Verified Telemetry Portal for <span id="portal-client">{safe_client_html}</span></h1>
        <p id="portal-subtitle">Plain-English executive assurance reading from the exact same Ed25519-signed DSSE receipt audited by your MSSP. Missing visibility is reported transparently as INCONCLUSIVE rather than hidden.</p>
      </div>
      <div class="no-print">
        <button type="button" class="btn-primary" id="btn-export-pdf">Export 1-Page Executive PDF</button>
      </div>
    </section>

    <section class="truth-card" aria-label="Customer Telemetry Truth Summary">
      <div class="truth-head">
        <h2>Verified Host Telemetry Coverage</h2>
        <span id="cust-truth-sub" class="truth-sub">Backed by offline-verifiable DSSE v1 cryptographic evidence</span>
      </div>
      <div class="truth-bar" role="img" aria-label="Customer three-way verdict bar">
        <div id="cust-bar-pass" class="truth-seg pass" style="width:0%"></div>
        <div id="cust-bar-inc" class="truth-seg inc" style="width:0%"></div>
        <div id="cust-bar-fail" class="truth-seg fail" style="width:0%"></div>
      </div>
      <div class="truth-tiles">
        <div class="truth-tile pass">
          <div class="tlbl"><span>&#10003;</span> Verified Clean</div>
          <div id="cust-cnt-pass" class="tnum mono">0</div>
          <div class="tdesc">Active telemetry confirmed end-to-end</div>
        </div>
        <div class="truth-tile inc">
          <div class="tlbl"><span>&#9671;</span> Blind / INCONCLUSIVE</div>
          <div id="cust-cnt-inc" class="tnum mono">0</div>
          <div class="tdesc">Awaiting admin elevation or Windows audit policy enablement</div>
        </div>
        <div class="truth-tile fail">
          <div class="tlbl"><span>&#10005;</span> Confirmed FAIL</div>
          <div id="cust-cnt-fail" class="tnum mono">0</div>
          <div class="tdesc">Actionable visibility gap verified on host</div>
        </div>
      </div>
      <div id="cust-delta-strip" class="delta-strip" style="display:none"></div>
    </section>

    <section class="compliance-strip" aria-label="Compliance Readiness Controls">
      <div>
        <strong style="font-size:13px">Compliance Readiness Coverage</strong>
        <div style="font-size:12px;color:var(--text-muted)">{safe_scope_html}</div>
      </div>
      <div id="cust-compliance-badges" class="tags-row"></div>
    </section>

    <div id="customer-cards" class="exec-grid"></div>
  </section>

  <footer class="print-crypto-footer">
    <span>Verimetry v{safe_version} · Read-Only DSSE v1 Ed25519 Proof</span>
    <span class="mono">Receipt SHA-256: <span id="print-sha">—</span> · Ed25519 Key Fingerprint: <span id="print-fp">—</span></span>
  </footer>
</main>

<script nonce="{safe_nonce_attr}">
(function() {{
  const SESSION_TOKEN = {safe_token_js};
  const ISSUE_URL = {safe_issue_url_js};
  const state = {{
    perspective: "mssp",
    mssp: {safe_mssp_js},
    client: {safe_client_js},
    status: null,
    selectedFleetId: null,
    boundReceiptPath: null,
    boundPubPath: null,
    boundSha: "",
    boundFp: "",
    boundArtifact: "",
    expandedCheckIds: new Set(),
    busy: false,
  }};

  function esc(val) {{
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }}

  function shortHash(h, n) {{
    const s = String(h || "");
    if (!s) return "—";
    return s.length > n ? s.slice(0, n) + "…" : s;
  }}

  function verdictGlyph(v) {{
    const u = String(v || "").toUpperCase();
    if (u === "PASS") return "&#10003;";
    if (u === "FAIL") return "&#10005;";
    return "&#9671;";
  }}

  function verdictPillHtml(v) {{
    const u = String(v || "INCONCLUSIVE").toUpperCase();
    const cls = u === "PASS" ? "pass" : (u === "FAIL" ? "fail" : "inconclusive");
    return '<span class="vpill ' + cls + '">' + verdictGlyph(u) + ' ' + esc(u) + '</span>';
  }}

  function setStatus(msg, kind) {{
    const el = document.getElementById("runner-status");
    if (!el) return;
    el.textContent = msg;
    el.className = "status-msg" + (kind ? " " + kind : "");
  }}

  function setBusy(flag) {{
    state.busy = flag;
    ["btn-run-assess", "btn-relaunch-uac", "btn-compare", "btn-save-tenant", "btn-verify-intact", "btn-verify-tamper"].forEach(function(id) {{
      const btn = document.getElementById(id);
      if (btn) btn.disabled = flag;
    }});
    if (!flag) updateButtonAvailability();
  }}

  function updateButtonAvailability() {{
    const st = state.status;
    if (!st) return;
    const uacBtn = document.getElementById("btn-relaunch-uac");
    if (uacBtn) {{
      if (!st.host.is_windows) {{
        uacBtn.disabled = true;
        uacBtn.title = "UAC elevation is available on Windows hosts";
      }} else if (st.host.is_admin) {{
        uacBtn.disabled = true;
        uacBtn.title = "Already running elevated as Administrator";
      }} else {{
        uacBtn.disabled = state.busy;
        uacBtn.title = "Prompt Windows UAC to relaunch elevated and unlock hidden checks";
      }}
    }}
    const cmpBtn = document.getElementById("btn-compare");
    if (cmpBtn) {{
      cmpBtn.disabled = state.busy || !st.can_compare;
      cmpBtn.title = st.can_compare
        ? "Compare baseline vs. elevated evidence and sign a DSSE delta receipt"
        : "Run both baseline and elevated assessments to enable Before -> After delta comparison";
    }}
  }}

  async function apiGet(path) {{
    const res = await fetch(path, {{
      method: "GET",
      headers: {{ "Accept": "application/json", "X-Verimetry-Token": SESSION_TOKEN }},
      cache: "no-store",
    }});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }}

  async function apiPost(path, payload) {{
    const res = await fetch(path, {{
      method: "POST",
      headers: {{
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Verimetry-Token": SESSION_TOKEN,
      }},
      body: JSON.stringify(payload || {{}}),
    }});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }}

  function getActiveBundle() {{
    if (!state.status || !state.status.fleet || !state.status.fleet.length) return null;
    if (state.selectedFleetId) {{
      const found = state.status.fleet.find(function(b) {{ return b.id === state.selectedFleetId; }});
      if (found) return found;
    }}
    return state.status.fleet[0];
  }}

  function bindReceiptToSeal(receiptPath, pubPath, sha, fp, artifactLabel, statusText, statusClass) {{
    state.boundReceiptPath = receiptPath || null;
    state.boundPubPath = pubPath || null;
    state.boundSha = sha || "";
    state.boundFp = fp || "";
    state.boundArtifact = artifactLabel || "";

    const shaEl = document.getElementById("seal-sha");
    const fpEl = document.getElementById("seal-fp");
    const artEl = document.getElementById("seal-artifact");
    const stEl = document.getElementById("seal-status");
    const pSha = document.getElementById("print-sha");
    const pFp = document.getElementById("print-fp");

    shaEl.textContent = sha ? shortHash(sha, 32) : "—";
    shaEl.title = sha || "";
    fpEl.textContent = fp ? shortHash(fp, 28) : "—";
    fpEl.title = fp || "";
    artEl.textContent = artifactLabel || "—";
    artEl.title = receiptPath || "";
    stEl.textContent = statusText || (sha ? "VALID · MATCHED" : "AWAITING RECEIPT");
    stEl.className = "seal-status " + (statusClass || (sha ? "valid" : "idle"));

    if (pSha) pSha.textContent = sha || "—";
    if (pFp) pFp.textContent = fp || "—";

    const sel = document.getElementById("tamper-receipt-select");
    if (sel && receiptPath) {{
      for (let i = 0; i < sel.options.length; i++) {{
        if (sel.options[i].value === receiptPath) {{
          sel.selectedIndex = i;
          break;
        }}
      }}
    }}
  }}

  function renderTruthBars(bundle) {{
    const counts = bundle ? (bundle.counts || {{ PASS: 0, INCONCLUSIVE: 0, FAIL: 0 }}) : {{ PASS: 0, INCONCLUSIVE: 0, FAIL: 0 }};
    const p = Number(counts.PASS || 0);
    const i = Number(counts.INCONCLUSIVE || 0);
    const f = Number(counts.FAIL || 0);
    const total = Math.max(p + i + f, 1);

    ["mssp", "cust"].forEach(function(prefix) {{
      document.getElementById(prefix + "-cnt-pass").textContent = String(p);
      document.getElementById(prefix + "-cnt-inc").textContent = String(i);
      document.getElementById(prefix + "-cnt-fail").textContent = String(f);
      document.getElementById(prefix + "-bar-pass").style.width = ((p / total) * 100).toFixed(2) + "%";
      document.getElementById(prefix + "-bar-inc").style.width = ((i / total) * 100).toFixed(2) + "%";
      document.getElementById(prefix + "-bar-fail").style.width = ((f / total) * 100).toFixed(2) + "%";

      const deltaEl = document.getElementById(prefix + "-delta-strip");
      if (bundle && bundle.metrics) {{
        const m = bundle.metrics;
        deltaEl.style.display = "flex";
        deltaEl.innerHTML =
          '<span class="delta-pill"><b>Coverage:</b> <span class="mono">' + esc(m.before_coverage_pct_str || "0%") + ' &rarr; ' + esc(m.after_coverage_pct_str || "0%") + '</span></span>' +
          '<span class="delta-pill"><b>INCONCLUSIVE Burn-Down:</b> <span class="mono">' + esc(m.before_inconclusive_count) + ' &rarr; ' + esc(m.after_inconclusive_count) + ' (' + esc(m.inconclusive_burndown_pct_str || "0%") + ')</span></span>' +
          '<span class="delta-pill"><b>Regressions:</b> <span class="mono">' + esc(m.regression_count || 0) + '</span></span>' +
          '<span class="delta-pill"><b>Elapsed &Delta;t:</b> <span class="mono">' + esc(m.elapsed_human || "n/a") + '</span></span>';
      }} else {{
        deltaEl.style.display = "none";
        deltaEl.innerHTML = "";
      }}
    }});
  }}

  function renderFleetQueue() {{
    const container = document.getElementById("fleet-container");
    const fleet = (state.status && state.status.fleet) || [];
    const active = getActiveBundle();
    if (!fleet.length) {{
      container.innerHTML =
        '<div class="empty-state"><h3>No Signed Receipts in Workspace Yet</h3>' +
        '<p>Click <b>Run Live Assessment</b> above to run strictly read-only Windows telemetry checks and sign your first DSSE v1 Ed25519 receipt.</p></div>';
      return;
    }}

    const rows = fleet.map(function(b) {{
      const isSel = active && active.id === b.id;
      const c = b.counts || {{ PASS: 0, INCONCLUSIVE: 0, FAIL: 0 }};
      const liveTag = b.is_live_host ? '<span class="tag live">LIVE HOST</span>' : '<span class="tag">SAVED TENANT</span>';
      const kindTag = '<span class="tag">' + esc(String(b.run_kind || "").toUpperCase()) + '</span>';
      const mitreTags = (b.mitre_ids || []).slice(0, 5).map(function(id) {{
        return '<span class="tag mitre mono">' + esc(id) + '</span>';
      }}).join("");
      const pciTags = (b.pci_dss_refs || []).slice(0, 3).map(function(ref) {{
        return '<span class="tag pci">' + esc(ref) + '</span>';
      }}).join("");

      return (
        '<tr class="clickable' + (isSel ? ' selected-row' : '') + '" data-fleet-id="' + esc(b.id) + '">' +
          '<td><div style="font-weight:700">' + esc(b.tenant || b.label) + '</div>' +
              '<div class="mono" style="font-size:11.5px;color:var(--text-muted);margin:2px 0 5px">' + esc(b.host || b.label) + '</div>' +
              '<div class="tags-row">' + liveTag + kindTag + '</div></td>' +
          '<td><div class="tags-row">' +
              '<span class="vpill pass">&#10003; ' + esc(c.PASS || 0) + '</span>' +
              '<span class="vpill inconclusive">&#9671; ' + esc(c.INCONCLUSIVE || 0) + '</span>' +
              '<span class="vpill fail">&#10005; ' + esc(c.FAIL || 0) + '</span>' +
          '</div></td>' +
          '<td><div class="tags-row">' + (mitreTags || '<span class="tag">—</span>') + '</div></td>' +
          '<td><div class="tags-row">' + (pciTags || '<span class="tag">—</span>') + '</div></td>' +
          '<td class="mono" style="font-size:11.5px;color:var(--text-muted)" title="' + esc(b.receipt_sha256) + '">' + esc(shortHash(b.receipt_sha256, 16)) + '</td>' +
        '</tr>'
      );
    }}).join("");

    container.innerHTML =
      '<table><thead><tr>' +
        '<th>Tenant &amp; Host</th>' +
        '<th>3-Way Verdicts</th>' +
        '<th>MITRE ATT&amp;CK</th>' +
        '<th>PCI-DSS 4.0.1</th>' +
        '<th>Receipt SHA-256</th>' +
      '</tr></thead><tbody>' + rows + '</tbody></table>';
  }}

  function renderChecksAndCrosswalk(bundle) {{
    const checksBox = document.getElementById("checks-container");
    const cwBox = document.getElementById("crosswalk-container");
    if (!bundle || !bundle.checks || !bundle.checks.length) {{
      checksBox.innerHTML = '<div class="empty-state"><h3>Awaiting Live Host Run</h3><p>Check verdicts, copy-paste auditpol remediations, and INCONCLUSIVE privilege gates appear here immediately after an assessment.</p></div>';
      cwBox.innerHTML = '<div class="empty-state"><p style="margin:0">Run an assessment to generate the check-level MITRE ATT&amp;CK &rarr; PCI-DSS v4.0.1 crosswalk.</p></div>';
      return;
    }}

    const checkRows = [];
    const cwRows = [];

    bundle.checks.forEach(function(chk, idx) {{
      const isOpen = state.expandedCheckIds.has(chk.test_id);
      const v = String(chk.verdict || "INCONCLUSIVE").toUpperCase();
      const mitreBadges = (chk.mitre_techniques || []).map(function(t) {{
        return '<span class="tag mitre mono" title="' + esc(t.name) + '">' + esc(t.id) + '</span>';
      }}).join("");
      const compBadges = (chk.compact_compliance || chk.compliance_refs || []).map(function(r) {{
        const cls = r.toUpperCase().startsWith("PCI") ? "pci" : "soc2";
        return '<span class="tag ' + cls + '">' + esc(r) + '</span>';
      }}).join("");
      const transHtml = chk.before_verdict
        ? '<span class="mono" style="font-size:11px;color:var(--text-muted)">' + esc(chk.before_verdict) + ' &rarr; </span>'
        : '';

      checkRows.push(
        '<tr class="clickable" data-check-id="' + esc(chk.test_id) + '">' +
          '<td><div class="mono" style="font-weight:800;color:var(--sky)">' + esc(chk.test_id) + '</div>' +
              '<div style="font-weight:600;margin-top:2px">' + esc(chk.title) + '</div></td>' +
          '<td>' + transHtml + verdictPillHtml(v) + '</td>' +
          '<td><div class="tags-row">' + mitreBadges + '</div><div class="tags-row" style="margin-top:5px">' + compBadges + '</div></td>' +
          '<td style="color:var(--text-muted);font-size:12.5px">' + esc(chk.rationale) + '</td>' +
          '<td class="mono" style="font-size:11.5px;color:var(--text-dim);white-space:nowrap">' + (isOpen ? 'Hide &#9652;' : 'Inspect &#9662;') + '</td>' +
        '</tr>'
      );

      if (isOpen) {{
        const rem = chk.remediation || {{}};
        let drawerBody = "";
        if (v === "FAIL") {{
          drawerBody =
            '<div class="remed-box">' +
              '<div style="font-size:12px"><b>GPO / Registry Path:</b> <span class="mono" style="color:var(--text-sec)">' + esc(rem.gpo_path || "") + '</span></div>' +
              '<div class="cmd-block"><code class="mono">' + esc(rem.cmd || "") + '</code>' +
              '<button type="button" class="btn-sm" data-copy-idx="' + String(idx) + '">Copy Fix</button></div>' +
            '</div>';
        }} else if (v === "INCONCLUSIVE") {{
          drawerBody =
            '<div class="inc-callout"><b>Why Inconclusive (Missing Precondition — Never Treat as PASS):</b> ' + esc(rem.why_inconclusive || "") + '</div>';
        }} else {{
          drawerBody =
            '<div class="remed-box">' +
              '<div style="font-size:12.5px;color:var(--pass)"><b>Verified Clean:</b> ' + esc(rem.blocker || chk.rationale) + '</div>' +
              '<div class="cmd-block"><code class="mono">' + esc(rem.cmd || "") + '</code>' +
              '<button type="button" class="btn-sm" data-copy-idx="' + String(idx) + '">Copy Query</button></div>' +
            '</div>';
        }}

        const bindBtn = chk.receipt_path
          ? '<button type="button" class="btn-sm" data-bind-idx="' + String(idx) + '">Bind Receipt to Match Seal</button>'
          : '';

        checkRows.push(
          '<tr class="drawer-row"><td colspan="5">' +
            drawerBody +
            '<div style="margin-top:9px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;font-size:11.5px;color:var(--text-dim)">' +
              '<span class="mono">Reason Codes: ' + esc((chk.reason_codes || []).join(", ") || "none") + ' · SHA-256: ' + esc(shortHash(chk.receipt_sha256, 20)) + '</span>' +
              bindBtn +
            '</div>' +
          '</td></tr>'
        );
      }}

      const techDetails = (chk.mitre_techniques || []).map(function(t) {{
        return '<div><span class="mono" style="color:var(--sky);font-weight:700">' + esc(t.id) + '</span> — ' + esc(t.name) + '</div>';
      }}).join("");
      const allControls = (chk.pci_dss_refs || []).concat(chk.soc2_refs || []).map(function(ref) {{
        const cls = ref.toUpperCase().startsWith("PCI") ? "pci" : "soc2";
        return '<span class="tag ' + cls + '">' + esc(ref) + '</span>';
      }}).join("");

      cwRows.push(
        '<tr>' +
          '<td><div class="mono" style="font-weight:800;color:var(--sky)">' + esc(chk.test_id) + '</div><div style="font-size:12px;color:var(--text-muted)">' + esc(chk.title) + '</div></td>' +
          '<td>' + verdictPillHtml(v) + '</td>' +
          '<td><div style="font-size:11.5px;font-weight:700;color:var(--text-muted);margin-bottom:4px">' + esc(chk.mitre_tactic || "") + '</div><div style="font-size:12px">' + techDetails + '</div></td>' +
          '<td><div class="tags-row">' + allControls + '</div></td>' +
        '</tr>'
      );
    }});

    checksBox.innerHTML =
      '<table><thead><tr>' +
        '<th style="width:24%">Check</th>' +
        '<th style="width:14%">Verdict</th>' +
        '<th style="width:24%">MITRE &amp; Compliance</th>' +
        '<th style="width:30%">Deterministic Evidence Rule</th>' +
        '<th style="width:8%">Drawer</th>' +
      '</tr></thead><tbody>' + checkRows.join("") + '</tbody></table>';

    let driftFooter = "";
    if (bundle.drift_alignment) {{
      const da = bundle.drift_alignment;
      const dBadges = (da.techniques || []).map(function(t) {{
        return '<span class="tag mitre mono">' + esc(t.id) + '</span>';
      }}).concat((da.pci_dss_refs || []).concat(da.soc2_refs || []).map(function(r) {{
        const cls = r.toUpperCase().startsWith("PCI") ? "pci" : "soc2";
        return '<span class="tag ' + cls + '">' + esc(r) + '</span>';
      }})).join("");
      driftFooter =
        '<div style="padding:12px 14px;border-top:1px solid var(--border);background:var(--bg-well);font-size:12px;color:var(--text-muted)">' +
          '<div class="tags-row" style="margin-bottom:6px"><strong style="color:var(--text)">Post-Change Drift Context:</strong>' + dBadges + '</div>' +
          '<div>' + esc(da.note || "") + '</div>' +
        '</div>';
    }}

    cwBox.innerHTML =
      '<table><thead><tr>' +
        '<th style="width:23%">Verimetry Check</th>' +
        '<th style="width:13%">Verdict</th>' +
        '<th style="width:34%">MITRE ATT&amp;CK Tactic &amp; Techniques</th>' +
        '<th style="width:30%">PCI-DSS v4.0.1 &amp; SOC 2</th>' +
      '</tr></thead><tbody>' + cwRows.join("") + '</tbody></table>' + driftFooter;
  }}

  function renderCustomerPortal(bundle) {{
    document.getElementById("portal-mssp").textContent = state.mssp || "SecValMSSP";
    document.getElementById("portal-client").textContent = (bundle && bundle.tenant) || state.client || "Customer";

    const compEl = document.getElementById("cust-compliance-badges");
    const cardsEl = document.getElementById("customer-cards");

    if (!bundle || !bundle.checks || !bundle.checks.length) {{
      compEl.innerHTML = '<span class="tag">PCI-DSS 4.0.1</span><span class="tag soc2">SOC 2 CC7.2</span>';
      cardsEl.innerHTML =
        '<div class="empty-state" style="grid-column:1 / -1"><h3>No Verified Telemetry Receipt Loaded</h3>' +
        '<p>Switch to <b>MSSP Multi-Tenant Command</b> and run a live host assessment to populate this white-labeled portal from the exact same signed receipt.</p></div>';
      return;
    }}

    const compPills = (bundle.compact_compliance || []).map(function(r) {{
      const cls = r.toUpperCase().startsWith("PCI") ? "pci" : "soc2";
      return '<span class="tag ' + cls + '">' + esc(r) + '</span>';
    }}).join("");
    compEl.innerHTML = compPills || '<span class="tag">PCI-DSS 4.0.1</span><span class="tag soc2">SOC 2: CC7.2</span>';

    cardsEl.innerHTML = bundle.checks.map(function(chk) {{
      const cs = chk.customer_summary || {{}};
      const v = String(chk.verdict || "INCONCLUSIVE").toUpperCase();
      const pills = (chk.compact_compliance || []).map(function(r) {{
        const cls = r.toUpperCase().startsWith("PCI") ? "pci" : "soc2";
        return '<span class="tag ' + cls + '">' + esc(r) + '</span>';
      }}).join("");
      const beforeNote = chk.before_verdict
        ? '<span class="mono" style="font-size:11px;color:var(--text-dim)">' + esc(chk.before_verdict) + ' &rarr; </span>'
        : '';

      return (
        '<article class="exec-card">' +
          '<div class="exec-card-top">' +
            '<h3>' + esc(chk.title) + '</h3>' +
            '<div>' + beforeNote + verdictPillHtml(v) + '</div>' +
          '</div>' +
          '<div class="exec-headline">' + esc(cs.headline || chk.test_id) + '</div>' +
          '<p class="exec-body">' + esc(cs.body || chk.rationale) + '</p>' +
          '<div class="tags-row" style="margin-top:auto">' + pills + '</div>' +
        '</article>'
      );
    }}).join("");
  }}

  function populateTamperSelect() {{
    const sel = document.getElementById("tamper-receipt-select");
    const receipts = (state.status && state.status.receipts) || [];
    if (!receipts.length) {{
      sel.innerHTML = '<option value="">No signed receipts in workspace yet</option>';
      return;
    }}
    const prev = state.boundReceiptPath || sel.value;
    sel.innerHTML = receipts.map(function(r) {{
      return '<option value="' + esc(r.receipt_path) + '" data-pub="' + esc(r.public_key_path || "") + '">' +
        esc(r.label) + ' [' + esc(shortHash(r.receipt_sha256, 12)) + ']</option>';
    }}).join("");
    if (prev) {{
      for (let i = 0; i < sel.options.length; i++) {{
        if (sel.options[i].value === prev) {{
          sel.selectedIndex = i;
          break;
        }}
      }}
    }}
  }}

  function sealPresentation(sigVerified, hasPubKey) {{
    if (sigVerified === true) {{
      return ["VALID · MATCHED", "valid"];
    }}
    if (hasPubKey) {{
      return ["SIGNATURE INVALID", "rejected"];
    }}
    return ["UNVERIFIED (NO KEY)", "idle"];
  }}

  function renderAll() {{
    const st = state.status;
    if (!st) return;

    const priv = document.getElementById("priv-badge");
    priv.textContent = st.host.badge_text;
    priv.className = "priv-badge " + (st.host.badge_kind || "info");

    const msspIn = document.getElementById("input-mssp");
    const clientIn = document.getElementById("input-client");
    if (document.activeElement !== msspIn) msspIn.value = state.mssp;
    if (document.activeElement !== clientIn) clientIn.value = state.client;

    const active = getActiveBundle();
    if (active) {{
      state.selectedFleetId = active.id;
      const artName = active.primary_receipt_path ? active.primary_receipt_path.split(/[\\\\/]/).pop() : active.label;
      const sealState = sealPresentation(active.signature_verified, Boolean(active.public_key_path));
      bindReceiptToSeal(
        active.primary_receipt_path,
        active.public_key_path,
        active.receipt_sha256,
        active.pubkey_fingerprint,
        artName,
        sealState[0],
        sealState[1]
      );
    }} else {{
      bindReceiptToSeal("", "", "", "", "", "AWAITING RECEIPT", "idle");
    }}

    populateTamperSelect();
    renderTruthBars(active);
    renderFleetQueue();
    renderChecksAndCrosswalk(active);
    renderCustomerPortal(active);
    updateButtonAvailability();
  }}

  async function refreshStatus() {{
    try {{
      const data = await apiGet("/api/status");
      state.status = data;
      if (data.labels) {{
        if (data.labels.mssp) state.mssp = data.labels.mssp;
        if (data.labels.client) state.client = data.labels.client;
      }}
      renderAll();
    }} catch (err) {{
      setStatus("Failed to load local Control Plane status: " + err.message, "err");
    }}
  }}

  function setPerspective(view) {{
    state.perspective = view === "customer" ? "customer" : "mssp";
    document.getElementById("view-mssp").classList.toggle("active", state.perspective === "mssp");
    document.getElementById("view-customer").classList.toggle("active", state.perspective === "customer");
    document.getElementById("tab-mssp").setAttribute("aria-selected", String(state.perspective === "mssp"));
    document.getElementById("tab-customer").setAttribute("aria-selected", String(state.perspective === "customer"));
  }}

  function toggleTheme() {{
    const root = document.documentElement;
    const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    document.getElementById("btn-theme").textContent = next === "light" ? "Obsidian Dark" : "Executive Light";
    try {{ localStorage.setItem("verimetry_cp_theme", next); }} catch (e) {{}}
  }}

  function onLabelsInput() {{
    state.mssp = document.getElementById("input-mssp").value.trim() || "SecValMSSP";
    state.client = document.getElementById("input-client").value.trim() || "Acme Corp";
    document.getElementById("portal-mssp").textContent = state.mssp;
    document.getElementById("portal-client").textContent = state.client;
  }}

  async function syncLabels() {{
    try {{
      await apiPost("/api/labels", {{ mssp: state.mssp, client: state.client }});
    }} catch (e) {{}}
  }}

  function selectFleetBundle(id) {{
    state.selectedFleetId = id;
    state.expandedCheckIds.clear();
    renderAll();
  }}

  function toggleCheckDrawer(testId) {{
    if (state.expandedCheckIds.has(testId)) state.expandedCheckIds.delete(testId);
    else state.expandedCheckIds.add(testId);
    renderChecksAndCrosswalk(getActiveBundle());
  }}

  function bindCheckReceipt(ev, chk) {{
    if (ev && ev.stopPropagation) ev.stopPropagation();
    const recPath = chk.receipt_path || "";
    const pubPath = chk.public_key_path || "";
    const artName = recPath ? recPath.split(/[\\\\/]/).pop() : chk.test_id;
    const sealState = sealPresentation(chk.signature_verified, Boolean(pubPath));
    bindReceiptToSeal(recPath, pubPath, chk.receipt_sha256 || "", chk.pubkey_fingerprint || "", artName, sealState[0], sealState[1]);
    document.getElementById("tamper-drawer").classList.add("open");
    setStatus(
      chk.signature_verified
        ? ("Bound verified " + chk.test_id + " receipt to Cryptographic Match Seal.")
        : ("Bound " + chk.test_id + " receipt — WARNING: signature unverified/invalid."),
      chk.signature_verified ? "ok" : "err"
    );
  }}

  function toggleTamperDrawer() {{
    document.getElementById("tamper-drawer").classList.toggle("open");
  }}

  async function runAssess(slot) {{
    if (state.busy) return;
    setBusy(true);
    setStatus("Running strictly read-only telemetry assessment and signing DSSE v1 Ed25519 receipts…");
    try {{
      const res = await apiPost("/api/assess", {{
        mssp: state.mssp,
        client: state.client,
        target_slot: slot || "auto",
      }});
      state.selectedFleetId = res.fleet_id || null;
      await refreshStatus();
      setStatus(
        "Signed " + (res.checks || []).length + " DSSE v1 receipt(s) (" + res.mode + " · " + res.run_kind + ") — SHA-256 " + shortHash(res.receipt_sha256, 16),
        "ok"
      );
    }} catch (err) {{
      setStatus("Assessment error: " + err.message, "err");
    }} finally {{
      setBusy(false);
    }}
  }}

  async function runCompare() {{
    if (state.busy) return;
    setBusy(true);
    setStatus("Verifying baseline & elevated receipts and signing DSSE comparison delta…");
    try {{
      const res = await apiPost("/api/compare", {{
        mssp: state.mssp,
        client: state.client,
      }});
      state.selectedFleetId = "live-host-comparison";
      await refreshStatus();
      setStatus("Signed comparison delta (" + res.verdict + ") — SHA-256 " + shortHash(res.receipt_sha256, 16), "ok");
    }} catch (err) {{
      setStatus("Compare error: " + err.message, "err");
    }} finally {{
      setBusy(false);
    }}
  }}

  async function relaunchElevated() {{
    if (state.busy) return;
    setBusy(true);
    setStatus("Requesting Windows UAC elevation…");
    try {{
      const res = await apiPost("/api/relaunch-elevated", {{
        mssp: state.mssp,
        client: state.client,
      }});
      setStatus(res.message, res.launched ? "ok" : "err");
    }} catch (err) {{
      setStatus("UAC relaunch failed: " + err.message, "err");
    }} finally {{
      setBusy(false);
    }}
  }}

  async function runVerifyApi(tamperOneByte) {{
    const sel = document.getElementById("tamper-receipt-select");
    const recPath = (sel && sel.value) || state.boundReceiptPath;
    if (!recPath) {{
      setStatus("Run an assessment first so there is a signed receipt to verify.", "err");
      return;
    }}
    const opt = sel && sel.selectedOptions && sel.selectedOptions[0];
    const pubPath = (opt && opt.getAttribute("data-pub")) || state.boundPubPath || "";
    const out = document.getElementById("tamper-result");
    out.style.display = "block";
    out.className = "tamper-result";
    out.textContent = tamperOneByte ? "Flipping 1 bit in memory and running Ed25519 PAE verifier…" : "Running offline DSSE Ed25519 verification…";

    try {{
      const res = await apiPost("/api/verify", {{
        receipt_path: recPath,
        public_key_path: pubPath || undefined,
        tamper_one_byte: Boolean(tamperOneByte),
      }});
      const isOk = res.status === "VALID";
      out.className = "tamper-result " + (isOk ? "valid" : "rejected");

      if (res.tamper_simulated) {{
        out.innerHTML =
          '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">' +
            '<span class="vpill fail">&#10005; ' + esc(res.status) + '</span>' +
            '<strong>1-Byte Tamper Trap Triggered — Signature Failed Closed</strong>' +
          '</div>' +
          '<div style="margin-top:6px;color:var(--text-sec)">' + esc(res.message) + '</div>' +
          '<div class="tamper-grid">' +
            '<div><div class="kv-lbl">Mutated Byte Offset</div><div class="kv-val mono">Byte #' + esc(res.flipped_byte_offset) + ' (' + esc(res.original_byte_hex) + ' &rarr; ' + esc(res.forged_byte_hex) + ')</div></div>' +
            '<div><div class="kv-lbl">Original Receipt SHA-256</div><div class="kv-val mono">' + esc(res.original_sha256) + '</div></div>' +
            '<div><div class="kv-lbl">Tampered In-Memory SHA-256</div><div class="kv-val mono" style="color:var(--fail)">' + esc(res.tampered_sha256) + '</div></div>' +
            '<div><div class="kv-lbl">Disk Safety</div><div class="kv-val">Original signed receipt on disk untouched (in-memory copy only)</div></div>' +
          '</div>';
      }} else {{
        out.innerHTML =
          '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">' +
            '<span class="vpill ' + (isOk ? 'pass' : 'fail') + '">' + (isOk ? '&#10003; ' : '&#10005; ') + esc(res.status) + '</span>' +
            '<strong>' + (isOk ? 'DSSE v1 Ed25519 Signature &amp; Deterministic Rules Verified' : 'Receipt Verification Rejected') + '</strong>' +
          '</div>' +
          '<div style="margin-top:6px;color:var(--text-sec)">' + esc(res.message) + '</div>' +
          '<div class="tamper-grid">' +
            '<div><div class="kv-lbl">Receipt SHA-256</div><div class="kv-val mono">' + esc(res.receipt_sha256 || "—") + '</div></div>' +
            '<div><div class="kv-lbl">Ed25519 Key Fingerprint</div><div class="kv-val mono">' + esc(res.pubkey_fingerprint || "—") + '</div></div>' +
            '<div><div class="kv-lbl">DSSE Payload Type</div><div class="kv-val mono">' + esc(res.payload_type || "—") + '</div></div>' +
          '</div>';
      }}

      const artName = recPath.split(/[\\\\/]/).pop();
      bindReceiptToSeal(
        recPath,
        res.public_key_path || pubPath,
        res.receipt_sha256 || state.boundSha,
        res.pubkey_fingerprint || state.boundFp,
        artName,
        res.tamper_simulated ? "TAMPER TRAP: REJECTED" : (isOk ? "VALID · MATCHED" : "REJECTED"),
        isOk ? "valid" : "rejected"
      );
    }} catch (err) {{
      out.className = "tamper-result rejected";
      out.textContent = "Verification error: " + err.message;
    }}
  }}

  function copyText(ev, text, btn) {{
    if (ev && ev.stopPropagation) ev.stopPropagation();
    const done = function() {{
      if (!btn) return;
      const prev = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(function() {{ btn.textContent = prev; }}, 1400);
    }};
    if (navigator.clipboard && navigator.clipboard.writeText) {{
      navigator.clipboard.writeText(text).then(done).catch(done);
    }} else {{
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      try {{ document.execCommand("copy"); }} catch (e) {{}}
      document.body.removeChild(ta);
      done();
    }}
  }}

  function copyVerifyCli() {{
    const rec = state.boundReceiptPath || ".\\\\evidence\\\\receipt-etw-integrity.json";
    const pub = state.boundPubPath || ".\\\\verimetry-key.pub.pem";
    const cmd = 'python -m verimetry verify --receipt "' + rec + '" --public "' + pub + '" # SHA-256: ' + (state.boundSha || "");
    copyText(null, cmd, document.getElementById("btn-copy-verify-cli"));
    setStatus("Copied offline verification CLI command.", "ok");
  }}

  async function copyIssueSummary() {{
    try {{
      const res = await apiPost("/api/issue-summary", {{}});
      copyText(null, res.summary || "", document.getElementById("btn-issue-copy"));
      setStatus("Copied anonymized 5-line summary (zero hostnames, zero private keys). Paste at " + ISSUE_URL, "ok");
    }} catch (err) {{
      setStatus("Unable to generate Issue #1 summary: " + err.message, "err");
    }}
  }}

  function exportExecutivePdf() {{
    window.print();
  }}

  document.getElementById("tab-mssp").addEventListener("click", function() {{ setPerspective("mssp"); }});
  document.getElementById("tab-customer").addEventListener("click", function() {{ setPerspective("customer"); }});
  document.getElementById("btn-issue-copy").addEventListener("click", copyIssueSummary);
  document.getElementById("btn-theme").addEventListener("click", toggleTheme);
  document.getElementById("btn-toggle-tamper").addEventListener("click", toggleTamperDrawer);
  document.getElementById("btn-copy-verify-cli").addEventListener("click", copyVerifyCli);
  document.getElementById("btn-verify-intact").addEventListener("click", function() {{ runVerifyApi(false); }});
  document.getElementById("btn-verify-tamper").addEventListener("click", function() {{ runVerifyApi(true); }});
  document.getElementById("input-mssp").addEventListener("input", onLabelsInput);
  document.getElementById("input-mssp").addEventListener("change", syncLabels);
  document.getElementById("input-client").addEventListener("input", onLabelsInput);
  document.getElementById("input-client").addEventListener("change", syncLabels);
  document.getElementById("btn-run-assess").addEventListener("click", function() {{ runAssess("auto"); }});
  document.getElementById("btn-relaunch-uac").addEventListener("click", relaunchElevated);
  document.getElementById("btn-compare").addEventListener("click", runCompare);
  document.getElementById("btn-save-tenant").addEventListener("click", function() {{ runAssess("tenant"); }});
  document.getElementById("btn-export-pdf").addEventListener("click", exportExecutivePdf);

  document.getElementById("fleet-container").addEventListener("click", function(ev) {{
    const row = ev.target && ev.target.closest ? ev.target.closest("tr[data-fleet-id]") : null;
    if (row) selectFleetBundle(row.getAttribute("data-fleet-id"));
  }});

  document.getElementById("checks-container").addEventListener("click", function(ev) {{
    const target = ev.target;
    if (!target || !target.closest) return;
    const bundle = getActiveBundle();
    const checks = (bundle && bundle.checks) || [];
    const copyBtn = target.closest("button[data-copy-idx]");
    if (copyBtn) {{
      const chk = checks[Number(copyBtn.getAttribute("data-copy-idx"))];
      if (chk) copyText(ev, (chk.remediation && chk.remediation.cmd) || "", copyBtn);
      return;
    }}
    const bindBtn = target.closest("button[data-bind-idx]");
    if (bindBtn) {{
      const chk = checks[Number(bindBtn.getAttribute("data-bind-idx"))];
      if (chk) bindCheckReceipt(ev, chk);
      return;
    }}
    const row = target.closest("tr[data-check-id]");
    if (row) toggleCheckDrawer(row.getAttribute("data-check-id"));
  }});

  try {{
    const saved = localStorage.getItem("verimetry_cp_theme");
    if (saved === "light") {{
      document.documentElement.setAttribute("data-theme", "light");
      document.getElementById("btn-theme").textContent = "Obsidian Dark";
    }}
  }} catch (e) {{}}

  refreshStatus();
}})();
</script>
</body>
</html>
"""


class ControlPlaneServer(ThreadingHTTPServer):
    """Security-hardened localhost ThreadingHTTPServer for Verimetry's Control Plane UI."""

    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        workdir: str | Path | None = None,
        client: str | None = None,
        mssp: str | None = None,
        quiet: bool = True,
    ):
        self.workdir = Path(workdir).resolve() if workdir is not None else Path.cwd().resolve()
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.token = secrets.token_urlsafe(32)
        self.mssp_label = sanitize_client_label(mssp) or DEFAULT_MSSP_NAME
        self.client_label = sanitize_client_label(client) or DEFAULT_CLIENT_NAME
        self.quiet = quiet
        self._op_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        super().__init__(("127.0.0.1", 0), _ControlPlaneHandler)

    @property
    def host(self) -> str:
        return str(self.server_address[0])

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/"

    def start_background(self) -> threading.Thread:
        """Start serving in a daemon thread (useful for tests and embedded launches)."""
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()
        return self._thread

    def stop(self) -> None:
        """Shut down the HTTP server and release its bound localhost socket cleanly."""
        try:
            self.shutdown()
        finally:
            self.server_close()
            if self._thread is not None and self._thread.is_alive():
                self._thread.join(timeout=3.0)


class _ControlPlaneHandler(BaseHTTPRequestHandler):
    server: ControlPlaneServer  # type: ignore[assignment]
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if not self.server.quiet:
            super().log_message(format, *args)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _check_localhost_host(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or not _is_valid_localhost_host(hosts[0], self.server.port):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Forbidden: non-localhost or invalid Host header rejected"},
            )
            return False
        return True

    def _check_origin_headers(self, *, require_same_origin_fetch: bool = False) -> bool:
        origins = self.headers.get_all("Origin") or []
        if len(origins) > 1 or (len(origins) == 1 and not _is_valid_localhost_origin(origins[0], self.server.port)):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Forbidden: cross-origin or invalid Origin header rejected"},
            )
            return False
        if require_same_origin_fetch:
            fetch_sites = self.headers.get_all("Sec-Fetch-Site") or []
            if len(fetch_sites) > 1 or (len(fetch_sites) == 1 and not _is_valid_fetch_site(fetch_sites[0])):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "Forbidden: cross-site Sec-Fetch-Site header rejected"},
                )
                return False
        return True

    def _check_post_auth(self) -> bool:
        if not self._check_localhost_host():
            return False
        if not self._check_origin_headers(require_same_origin_fetch=True):
            return False
        referers = self.headers.get_all("Referer") or []
        if len(referers) > 1 or (len(referers) == 1 and not _is_valid_localhost_referer(referers[0], self.server.port)):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Forbidden: cross-origin Referer header rejected"},
            )
            return False
        tokens = self.headers.get_all("X-Verimetry-Token") or []
        provided = tokens[0] if len(tokens) == 1 else ""
        if len(tokens) != 1 or not hmac.compare_digest(
            provided.encode("utf-8"),
            self.server.token.encode("utf-8"),
        ):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Forbidden: missing or invalid X-Verimetry-Token"},
            )
            return False
        return True

    def _read_json_body(self) -> tuple[bool, dict[str, Any]]:
        if self.headers.get_all("Transfer-Encoding"):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "Transfer-Encoding is not supported"},
            )
            return False, {}
        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) > 1:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Duplicate Content-Length header"})
            return False, {}
        if not cl_headers:
            return True, {}
        cl_raw = cl_headers[0].strip()
        if not cl_raw.isascii() or not cl_raw.isdigit():
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid Content-Length header"})
            return False, {}
        length = int(cl_raw)
        if length < 0 or length > _MAX_BODY_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "Request body too large"})
            return False, {}
        if length == 0:
            return True, {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Invalid JSON body: {exc}"})
            return False, {}
        if not isinstance(parsed, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "JSON body must be an object"})
            return False, {}
        return True, parsed

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_localhost_host():
            return
        path = urlsplit(self.path).path
        if not self._check_origin_headers(require_same_origin_fetch=path.startswith("/api/")):
            return
        if path in ("/", "/index.html"):
            script_nonce = secrets.token_urlsafe(16)
            html = render_control_plane_html(
                session_token=self.server.token,
                initial_mssp=self.server.mssp_label,
                initial_client=self.server.client_label,
                version=__version__,
                script_nonce=script_nonce,
            )
            csp = (
                "default-src 'none'; "
                "style-src 'unsafe-inline'; "
                f"script-src 'nonce-{script_nonce}'; "
                "img-src data:; "
                "connect-src 'self'; "
                "base-uri 'none'; "
                "form-action 'none'; "
                "object-src 'none'; "
                "frame-ancestors 'none'"
            )
            self._send_bytes(
                HTTPStatus.OK,
                html.encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers={"Content-Security-Policy": csp},
            )
            return

        if path == "/api/status":
            self._handle_status()
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Not found: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_post_auth():
            return
        path = urlsplit(self.path).path
        ok_body, body = self._read_json_body()
        if not ok_body:
            return

        if path == "/api/assess":
            self._handle_assess(body)
        elif path == "/api/compare":
            self._handle_compare(body)
        elif path == "/api/verify":
            self._handle_verify(body)
        elif path == "/api/relaunch-elevated":
            self._handle_relaunch(body)
        elif path == "/api/labels":
            self._handle_labels(body)
        elif path == "/api/issue-summary":
            self._handle_issue_summary()
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Not found: {path}"})

    def _handle_status(self) -> None:
        ws = _discover_workspace_state(
            self.server.workdir,
            mssp_label=self.server.mssp_label,
            client_label=self.server.client_label,
        )
        self._send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "version": __version__,
                "host": _detect_host_metadata(),
                "labels": {
                    "mssp": self.server.mssp_label,
                    "client": self.server.client_label,
                },
                "workdir": str(self.server.workdir),
                **ws,
            },
        )

    def _handle_labels(self, body: dict[str, Any]) -> None:
        mssp = sanitize_client_label(body.get("mssp"))
        client = sanitize_client_label(body.get("client"))
        if mssp:
            self.server.mssp_label = mssp
        if client:
            self.server.client_label = client
        self._send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "labels": {
                    "mssp": self.server.mssp_label,
                    "client": self.server.client_label,
                },
            },
        )

    def _handle_assess(self, body: dict[str, Any]) -> None:
        with self.server._op_lock:
            mssp = sanitize_client_label(body.get("mssp")) or self.server.mssp_label
            client = sanitize_client_label(body.get("client")) or self.server.client_label
            self.server.mssp_label = mssp
            self.server.client_label = client

            mode_req = str(body.get("mode") or "auto").strip().lower()
            if mode_req not in ("auto", "live", "demo"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "mode must be 'auto', 'live', or 'demo'"})
                return
            use_live = (platform.system() == "Windows") if mode_req == "auto" else (mode_req == "live")

            suite_req = str(body.get("suite") or "internals").strip().lower()
            if suite_req not in ("internals", "t1685", "classic"):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "suite must be 'internals', 't1685', or 'classic'"},
                )
                return

            raw_checks = body.get("checks")
            selected_checks: str | list[str] | None = None
            if raw_checks is not None:
                if isinstance(raw_checks, str):
                    selected_checks = raw_checks.strip() or None
                elif isinstance(raw_checks, list) and all(isinstance(x, str) for x in raw_checks):
                    cleaned = [x.strip() for x in raw_checks if x.strip()]
                    selected_checks = cleaned or None
                else:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": "checks must be a string or list of strings"},
                    )
                    return

            try:
                window = int(body.get("window", 4))
            except (TypeError, ValueError):
                window = 4
            window = max(1, min(15, window))

            priv = get_privilege_context()
            slot = str(body.get("target_slot") or "auto").strip().lower()
            baseline_exists = (self.server.workdir / "evidence").exists() and any(
                p.name != "comparison-receipt.json"
                for p in (self.server.workdir / "evidence").glob("receipt-*.json")
            )

            if slot == "tenant":
                slug = _slugify_tenant(client)
                out_dir = self.server.workdir / "tenants" / slug
                run_kind = "tenant"
                fleet_id = f"tenant-{slug}"
            elif slot == "elevated" or (slot == "auto" and priv["is_admin"] and baseline_exists):
                out_dir = self.server.workdir / "evidence-elevated"
                run_kind = "elevated"
                fleet_id = "live-host-elevated"
            elif slot in ("auto", "baseline"):
                out_dir = self.server.workdir / "evidence"
                run_kind = "baseline"
                fleet_id = "live-host-baseline"
            else:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "target_slot must be 'auto', 'baseline', 'elevated', or 'tenant'"},
                )
                return

            shared_key = self.server.workdir / "verimetry-key.pem"
            shared_pub = shared_key.with_suffix(".pub.pem")
            used_key_fallback = False
            fallback_note = ""
            key_to_use: Path | None = None

            if shared_key.exists():
                if _is_key_readable(shared_key) and shared_pub.exists():
                    key_to_use = shared_key
                else:
                    used_key_fallback = True
                    fallback_note = (
                        "Shared verimetry-key.pem is ACL-locked to another Windows SID; "
                        "fell back cleanly to per-folder signer.pem."
                    )
            else:
                try:
                    init_keys(shared_key)
                    key_to_use = shared_key
                except PermissionError:
                    used_key_fallback = True
                    fallback_note = "Unable to create shared key; fell back cleanly to per-folder signer.pem."

            try:
                cli.generate(
                    out=out_dir,
                    key=key_to_use,
                    live=use_live,
                    window=window,
                    checks=selected_checks,
                    suite=suite_req,
                    persona="both",
                    client=client,
                )
            except PermissionError:
                used_key_fallback = True
                fallback_note = "PermissionError on shared signing key; fell back cleanly to per-folder signer.pem."
                key_to_use = None
                cli.generate(
                    out=out_dir,
                    key=None,
                    live=use_live,
                    window=window,
                    checks=selected_checks,
                    suite=suite_req,
                    persona="both",
                    client=client,
                )
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"Assessment failed: {exc}"})
                return

            pub_path = (
                key_to_use.with_suffix(".pub.pem")
                if key_to_use is not None
                else (out_dir / "signer.pub.pem")
            )
            checks = [_enrich_check_item(c, public_key_path=str(pub_path)) for c in load_directory_verdicts(out_dir)]
            counts = count_verdicts(checks)
            primary = checks[0] if checks else {}

            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "mode": "live" if use_live else "demo",
                    "run_kind": run_kind,
                    "fleet_id": fleet_id,
                    "out_dir": str(out_dir),
                    "report_path": str(out_dir / "report.html"),
                    "public_key_path": str(pub_path),
                    "receipt_path": primary.get("receipt_path", ""),
                    "receipt_sha256": primary.get("receipt_sha256", ""),
                    "pubkey_fingerprint": primary.get("pubkey_fingerprint", ""),
                    "counts": counts,
                    "checks": checks,
                    "used_key_fallback": used_key_fallback,
                    "fallback_note": fallback_note,
                    "labels": {"mssp": mssp, "client": client},
                },
            )

    def _handle_compare(self, body: dict[str, Any]) -> None:
        with self.server._op_lock:
            mssp = sanitize_client_label(body.get("mssp")) or self.server.mssp_label
            client = sanitize_client_label(body.get("client")) or self.server.client_label
            self.server.mssp_label = mssp
            self.server.client_label = client

            raw_before = body.get("before_dir") or body.get("before")
            raw_after = body.get("after_dir") or body.get("after")
            if raw_before:
                before_path = _resolve_within_workdir(raw_before, self.server.workdir)
                if before_path is None:
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Forbidden: before_dir must remain inside workspace"},
                    )
                    return
            else:
                before_path = self.server.workdir / "evidence"
            if raw_after:
                after_path = _resolve_within_workdir(raw_after, self.server.workdir)
                if after_path is None:
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Forbidden: after_dir must remain inside workspace"},
                    )
                    return
            else:
                after_path = self.server.workdir / "evidence-elevated"

            if before_path.is_file():
                before_path = before_path.parent
            if after_path.is_file():
                after_path = after_path.parent

            if not before_path.exists() or not any(
                p.name != "comparison-receipt.json" for p in before_path.glob("receipt-*.json")
            ):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": f"No baseline receipts found in {before_path}. Run a baseline assessment first."},
                )
                return
            if not after_path.exists() or not any(
                p.name != "comparison-receipt.json" for p in after_path.glob("receipt-*.json")
            ):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": f"No follow-up receipts found in {after_path}. Run an elevated or follow-up assessment first."},
                )
                return

            shared_key = self.server.workdir / "verimetry-key.pem"
            shared_pub = shared_key.with_suffix(".pub.pem")
            before_pub = _resolve_dir_public_key(before_path, shared_pub)
            after_pub = _resolve_dir_public_key(after_path, shared_pub)
            if before_pub is None or after_pub is None:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "Could not locate trusted Ed25519 public key(s) for baseline/follow-up runs."},
                )
                return

            compare_dir = self.server.workdir / "evidence-comparison"
            compare_key: Path | None = shared_key if (_is_key_readable(shared_key) and shared_pub.exists()) else None

            try:
                if compare_key is not None and before_pub.resolve() == after_pub.resolve():
                    cli.run_compare(
                        before=before_path,
                        after=after_path,
                        out=compare_dir,
                        key=compare_key,
                        public=after_pub,
                        persona="both",
                        client=client,
                    )
                else:
                    cli.run_compare(
                        before=before_path,
                        after=after_path,
                        out=compare_dir,
                        key=compare_key,
                        public=None,
                        before_public=before_pub,
                        after_public=after_pub,
                        persona="both",
                        client=client,
                    )
            except SystemExit as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": f"Comparison rejected (exit {exc.code})"},
                )
                return
            except Exception as exc:
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"ok": False, "error": f"Comparison failed: {exc}"},
                )
                return

            bundle = _load_comparison_bundle(compare_dir, self.server.workdir)
            if bundle is None:
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"ok": False, "error": "Comparison completed but comparison-receipt.json could not be loaded"},
                )
                return
            self._send_json(HTTPStatus.OK, {"ok": True, **bundle})

    def _handle_verify(self, body: dict[str, Any]) -> None:
        raw_receipt = body.get("receipt_path") or body.get("receipt")
        if not raw_receipt:
            ws = _discover_workspace_state(
                self.server.workdir,
                self.server.mssp_label,
                self.server.client_label,
            )
            active = ws.get("active_run")
            if active and active.get("primary_receipt_path"):
                raw_receipt = active["primary_receipt_path"]
        if not raw_receipt:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "receipt_path is required"})
            return

        rec_path = _resolve_within_workdir(raw_receipt, self.server.workdir)
        if rec_path is None:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Forbidden: receipt_path must remain inside workspace"},
            )
            return
        if not rec_path.exists() or not rec_path.is_file() or rec_path.suffix.lower() != ".json":
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Receipt JSON file not found: {rec_path}"})
            return
        if rec_path.stat().st_size > _MAX_RECEIPT_FILE_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "Receipt file too large"})
            return

        explicit_pub = body.get("public_key_path") or body.get("public_path") or body.get("public")
        if explicit_pub and _resolve_within_workdir(explicit_pub, self.server.workdir) is None:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Forbidden: public_key_path must remain inside workspace"},
            )
            return
        pub_path = _resolve_receipt_public_key(rec_path, self.server.workdir, explicit_pub=explicit_pub)
        if pub_path is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Matching Ed25519 .pub.pem public key not found"})
            return

        nonce_raw = body.get("expected_nonce") or body.get("nonce")
        nonce = str(nonce_raw).strip() if isinstance(nonce_raw, str) and nonce_raw.strip() else None
        tamper_one_byte = bool(body.get("tamper_one_byte", False))

        if tamper_one_byte:
            result = _in_memory_tamper_verify(rec_path, pub_path, expected_nonce=nonce)
            self._send_json(HTTPStatus.OK, result)
            return

        try:
            package = load_json_strict(rec_path)
        except Exception as exc:
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "valid": False,
                    "status": "REJECTED",
                    "tamper_simulated": False,
                    "message": f"Invalid JSON ({exc})",
                    "receipt_path": str(rec_path),
                    "public_key_path": str(pub_path),
                },
            )
            return

        ok, why = verify(package, pub_path, expected_nonce=nonce)
        if not ok:
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "valid": False,
                    "status": "REJECTED",
                    "tamper_simulated": False,
                    "message": why,
                    "receipt_path": str(rec_path),
                    "public_key_path": str(pub_path),
                    "payload_type": package.get("payloadType") if isinstance(package, dict) else None,
                },
            )
            return

        rec, payload_sha, keyid, payload_type = extract_unverified_receipt(package)
        self._send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "valid": True,
                "status": "VALID",
                "tamper_simulated": False,
                "message": why,
                "receipt_path": str(rec_path),
                "public_key_path": str(pub_path),
                "receipt_sha256": payload_sha,
                "pubkey_fingerprint": keyid,
                "payload_type": payload_type,
                "receipt": rec,
            },
        )

    def _handle_relaunch(self, body: dict[str, Any]) -> None:
        mssp = sanitize_client_label(body.get("mssp")) or self.server.mssp_label
        client = sanitize_client_label(body.get("client")) or self.server.client_label
        self.server.mssp_label = mssp
        self.server.client_label = client
        ok, msg = relaunch_as_admin(workdir=self.server.workdir, client=client, mssp=mssp)
        self._send_json(
            HTTPStatus.OK,
            {
                "ok": ok,
                "launched": ok,
                "message": msg,
            },
        )

    def _handle_issue_summary(self) -> None:
        summary = format_issue_summary(workdir=self.server.workdir)
        self._send_json(HTTPStatus.OK, {"ok": True, "summary": summary, "issue_url": ISSUE_FEEDBACK_URL})


def create_control_plane_server(
    workdir: str | Path | None = None,
    client: str | None = None,
    mssp: str | None = None,
    quiet: bool = True,
) -> ControlPlaneServer:
    """Create a localhost-only ephemeral-port ControlPlaneServer instance."""
    return ControlPlaneServer(workdir=workdir, client=client, mssp=mssp, quiet=quiet)


def launch_web_gui(
    workdir: str | Path | None = None,
    client: str | None = None,
    mssp: str | None = None,
    open_browser: bool = True,
) -> int:
    """Start the local Verimetry Control Plane HTTP server and optionally open the browser."""
    server = create_control_plane_server(workdir=workdir, client=client, mssp=mssp, quiet=True)
    priv = get_privilege_context()
    print(f"Verimetry v{__version__} Local Control Plane ({priv['badge_text']})")
    print(f"  URL       : {server.url}")
    print(f"  Workspace : {server.workdir}")
    print(f"  Guarantee : {READONLY_BANNER_TEXT}")
    print("  Security  : Bound strictly to 127.0.0.1 · Ephemeral port · Per-session auth token")
    print("Press Ctrl+C to stop the local Control Plane server.")
    sys.stdout.flush()

    if open_browser:
        threading.Timer(0.15, lambda: webbrowser.open(server.url)).start()

    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\nShutting down Verimetry Control Plane…")
    finally:
        server.server_close()
    return 0
