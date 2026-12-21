"""Local-first GUI workflow helpers and browser Control Plane launcher for Verimetry.

Uses only Python standard library and existing Verimetry modules (single runtime dependency:
`cryptography`). Contains zero `tkinter` dependencies and is safe to import on headless
Linux/CI environments.
"""
from __future__ import annotations

import base64
import ctypes
import json
import locale
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

from . import __version__, cli
from .core import ALL_VERIMETRY_CHECK_IDS, TEST_SPECS, sanitize_client_label
from .receipts import (
    extract_unverified_receipt,
    init_keys,
    load_json_strict,
    verify,
)

ISSUE_FEEDBACK_URL = "https://github.com/thamas97/verimetry/issues/1"
READONLY_BANNER_TEXT = "Strictly read-only · 0 drivers · 0 host mutations · Local Ed25519 signing"

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)


# ---------------------------------------------------------------------------
# Headless-safe pure helper functions (zero desktop/Tk dependency)
# ---------------------------------------------------------------------------


def get_privilege_context() -> dict[str, Any]:
    """Inspect OS and Windows elevation state without spawning subprocesses."""
    sys_name = platform.system()
    if sys_name != "Windows":
        return {
            "platform": sys_name,
            "is_windows": False,
            "is_admin": False,
            "mode": "demo",
            "badge_text": f"Demo Mode ({sys_name})",
            "badge_kind": "info",
        }
    is_admin = False
    try:
        shell32 = getattr(getattr(ctypes, "windll", None), "shell32", None)
        if shell32 is not None:
            is_admin = bool(shell32.IsUserAnAdmin())
    except Exception:
        is_admin = False
    if is_admin:
        return {
            "platform": sys_name,
            "is_windows": True,
            "is_admin": True,
            "mode": "elevated",
            "badge_text": "Administrator (Elevated)",
            "badge_kind": "pass",
        }
    return {
        "platform": sys_name,
        "is_windows": True,
        "is_admin": False,
        "mode": "standard",
        "badge_text": "Standard User (Non-Elevated)",
        "badge_kind": "inc",
    }


def relaunch_as_admin(
    workdir: str | Path | None = None,
    client: str | None = None,
    mssp: str | None = None,
) -> tuple[bool, str]:
    """Prompt Windows UAC via ShellExecuteW('runas') to relaunch `python -m verimetry gui`."""
    if platform.system() != "Windows":
        return False, "UAC elevation is only available on Windows."
    try:
        shell32 = getattr(getattr(ctypes, "windll", None), "shell32", None)
        if shell32 is None:
            return False, "Windows shell32 API unavailable."
        clean_client = sanitize_client_label(client)
        clean_mssp = sanitize_client_label(mssp)
        if workdir is None and clean_client is None and clean_mssp is None:
            params = "-m verimetry gui"
            lp_dir: str | None = None
        else:
            argv_parts = ["-m", "verimetry", "gui"]
            if workdir is not None:
                resolved = str(Path(workdir).resolve())
                argv_parts.append(f"--workdir={resolved}")
                lp_dir = resolved
            else:
                lp_dir = None
            if clean_client is not None:
                argv_parts.append(f"--client={clean_client}")
            if clean_mssp is not None:
                argv_parts.append(f"--mssp={clean_mssp}")
            params = subprocess.list2cmdline(argv_parts)
        rc = shell32.ShellExecuteW(
            None,
            "runas",
            sys.executable,
            params,
            lp_dir,
            1,
        )
        if int(rc) > 32:
            return True, "Launched elevated Verimetry Control Plane via Windows UAC."
        return False, f"UAC elevation cancelled or declined (ShellExecuteW code {rc})."
    except Exception as exc:
        return False, f"Unable to trigger Windows UAC relaunch: {exc}"


def load_directory_verdicts(evidence_dir: str | Path) -> list[dict[str, Any]]:
    """Read signed receipt-*.json envelopes in a directory for UI display (ordered by check ID)."""
    d = Path(evidence_dir)
    if not d.exists() or not d.is_dir():
        return []
    by_id: dict[str, dict[str, Any]] = {}
    extra: list[dict[str, Any]] = []
    for fpath in sorted(d.glob("receipt-*.json")):
        if fpath.name == "comparison-receipt.json":
            continue
        try:
            pack = load_json_strict(fpath)
            rec, payload_sha, keyid, _pt = extract_unverified_receipt(pack)
        except Exception:
            continue
        test_meta = rec.get("test") or {}
        tid = str(test_meta.get("id") or fpath.stem)
        spec = TEST_SPECS.get(tid, {})
        target_meta = rec.get("target") or {}
        item = {
            "test_id": tid,
            "slug": spec.get("slug") or fpath.stem.removeprefix("receipt-"),
            "title": test_meta.get("title") or spec.get("title") or tid,
            "rule_version": str(test_meta.get("rule_version") or ""),
            "mitre_attack": test_meta.get("mitre_attack") or spec.get("mitre_attack") or "",
            "compliance_refs": list(
                rec.get("compliance_refs")
                or test_meta.get("compliance_refs")
                or spec.get("compliance_refs")
                or []
            ),
            "verdict": str(rec.get("verdict") or "INCONCLUSIVE"),
            "reason_codes": list(rec.get("reason_codes") or []),
            "rationale": str(rec.get("rationale") or ""),
            "observation": rec.get("observation") if isinstance(rec.get("observation"), dict) else {},
            "receipt_path": str(fpath),
            "payload_sha256": payload_sha,
            "signer_keyid": keyid,
            "created_at": str(rec.get("created_at") or ""),
            "target_host": str(target_meta.get("host") or ""),
            "host_fingerprint_sha256": str(target_meta.get("host_fingerprint_sha256") or ""),
            "client": str(target_meta.get("client") or ""),
            "simulated": bool(rec.get("simulated", False) or (rec.get("observation") or {}).get("mode") == "simulation"),
        }
        if tid in ALL_VERIMETRY_CHECK_IDS:
            by_id[tid] = item
        else:
            extra.append(item)
    ordered = [by_id[tid] for tid in ALL_VERIMETRY_CHECK_IDS if tid in by_id]
    ordered.extend(extra)
    return ordered


def count_verdicts(checks: Iterable[dict[str, Any]]) -> dict[str, int]:
    """Count PASS / FAIL / INCONCLUSIVE verdicts from loaded check entries."""
    counts = {"PASS": 0, "FAIL": 0, "INCONCLUSIVE": 0}
    for chk in checks:
        v = str(chk.get("verdict") or "").upper()
        if v in counts:
            counts[v] += 1
    return counts


def _is_key_readable(key_path: Path) -> bool:
    """Return True if key_path exists and can be read by the current process token."""
    if not key_path.exists():
        return False
    try:
        key_path.read_bytes()
        return True
    except PermissionError:
        return False


def _resolve_dir_public_key(evidence_dir: Path, shared_pub: Path) -> Path | None:
    """Find which existing public key verifies the receipts in evidence_dir."""
    candidates: list[Path] = []
    if shared_pub.exists():
        candidates.append(shared_pub)
    dir_pub = evidence_dir / "signer.pub.pem"
    if dir_pub.exists() and dir_pub not in candidates:
        candidates.append(dir_pub)
    for extra_pub in sorted(evidence_dir.glob("*.pub.pem")):
        if extra_pub not in candidates:
            candidates.append(extra_pub)
    receipt_files = sorted(
        p for p in evidence_dir.glob("receipt-*.json") if p.name != "comparison-receipt.json"
    )
    if not receipt_files:
        cmp_rec = evidence_dir / "comparison-receipt.json"
        if cmp_rec.exists():
            receipt_files = [cmp_rec]
    if not receipt_files:
        return candidates[0] if candidates else None
    sample_path = receipt_files[0]
    try:
        sample_pack = load_json_strict(sample_path)
    except Exception:
        return candidates[0] if candidates else None
    for pub in candidates:
        ok, _why = verify(sample_pack, pub)
        if ok:
            return pub
    return candidates[0] if candidates else None


def run_step1_baseline(
    workdir: str | Path,
    live: bool | None = None,
    window: int = 4,
    client: str | None = None,
    out_subdir: str = "evidence",
) -> dict[str, Any]:
    """Step 1 backend: ensure local keypair via init_keys() and run baseline assess into ./evidence."""
    base = Path(workdir).resolve()
    base.mkdir(parents=True, exist_ok=True)
    out_dir = base / out_subdir
    key_path = base / "verimetry-key.pem"
    pub_path = key_path.with_suffix(".pub.pem")
    key_created = False

    if not key_path.exists():
        try:
            pub_path = init_keys(key_path)
            key_created = True
        except PermissionError:
            key_path = None  # type: ignore[assignment]
            pub_path = out_dir / "signer.pub.pem"
    elif not _is_key_readable(key_path):
        # Fall back cleanly to per-folder signer.pem if an existing shared key is ACL-locked
        key_path = None  # type: ignore[assignment]
        pub_path = out_dir / "signer.pub.pem"
    elif not pub_path.exists():
        raise FileNotFoundError(f"Expected matching public key alongside {key_path}: {pub_path}")

    use_live = (platform.system() == "Windows") if live is None else bool(live)
    cli.generate(
        out=out_dir,
        key=key_path,
        live=use_live,
        window=window,
        suite="internals",
        persona="both",
        client=client,
    )
    if key_path is None:
        key_path = out_dir / "signer.pem"
        pub_path = out_dir / "signer.pub.pem"

    checks = load_directory_verdicts(out_dir)
    return {
        "mode": "live" if use_live else "demo",
        "out_dir": str(out_dir),
        "key_path": str(key_path),
        "pub_path": str(pub_path),
        "key_created": key_created,
        "checks": checks,
        "counts": count_verdicts(checks),
        "report_path": str(out_dir / "report.html"),
    }


def run_step2_elevated_and_compare(
    workdir: str | Path,
    live: bool | None = None,
    window: int = 4,
    client: str | None = None,
) -> dict[str, Any]:
    """Step 2 backend: run elevated assess into ./evidence-elevated and compare against ./evidence.

    Gracefully handles the Windows different-Admin-SID NTFS ACL gotcha: if ./verimetry-key.pem
    raises PermissionError under a different elevated account, falls back to per-folder signer.pem
    and passes --before-public / --after-public to compare instead of crashing.
    """
    base = Path(workdir).resolve()
    base.mkdir(parents=True, exist_ok=True)
    before_dir = base / "evidence"
    after_dir = base / "evidence-elevated"
    compare_dir = base / "evidence-comparison"
    shared_key = base / "verimetry-key.pem"
    shared_pub = shared_key.with_suffix(".pub.pem")

    use_live = (platform.system() == "Windows") if live is None else bool(live)
    used_key_fallback = False
    fallback_note = ""

    # Determine whether the shared private key is usable under the current elevated token
    elevated_key: Path | None = None
    if shared_key.exists():
        try:
            shared_key.read_bytes()
            if shared_pub.exists():
                elevated_key = shared_key
            else:
                used_key_fallback = True
                fallback_note = (
                    "Shared public key verimetry-key.pub.pem was missing; "
                    "using per-folder signer.pem for elevated evidence."
                )
        except PermissionError:
            used_key_fallback = True
            fallback_note = (
                "Different Windows Admin SID detected: verimetry-key.pem is ACL-locked to the "
                "standard user account. Fell back cleanly to per-folder signer.pem with "
                "--before-public / --after-public on compare."
            )
    else:
        try:
            init_keys(shared_key)
            elevated_key = shared_key
        except PermissionError:
            used_key_fallback = True
            fallback_note = (
                "Unable to create shared key at workspace root; using per-folder signer.pem."
            )

    try:
        cli.generate(
            out=after_dir,
            key=elevated_key,
            live=use_live,
            window=window,
            suite="internals",
            persona="both",
            client=client,
        )
    except PermissionError:
        # Defense-in-depth fallback if key ACL permission error happens during signing
        used_key_fallback = True
        fallback_note = (
            "PermissionError reading shared verimetry-key.pem under elevated account; "
            "fell back cleanly to per-folder signer.pem for elevated evidence and comparison."
        )
        elevated_key = None
        cli.generate(
            out=after_dir,
            key=None,
            live=use_live,
            window=window,
            suite="internals",
            persona="both",
            client=client,
        )

    after_pub = (
        elevated_key.with_suffix(".pub.pem")
        if elevated_key is not None
        else (after_dir / "signer.pub.pem")
    )
    after_checks = load_directory_verdicts(after_dir)
    after_counts = count_verdicts(after_checks)

    comparison_receipt_path: str | None = None
    comparison_report_path: str | None = None
    comparison_pub_path: str | None = None
    comparison_metrics: dict[str, Any] | None = None
    comparison_transitions: list[dict[str, Any]] = []
    comparison_verdict: str | None = None
    comparison_rationale: str | None = None
    has_before = before_dir.exists() and any(
        p.name != "comparison-receipt.json" for p in before_dir.glob("receipt-*.json")
    )

    if has_before:
        before_pub = _resolve_dir_public_key(before_dir, shared_pub)
        if before_pub is None:
            raise ValueError(
                f"Could not locate trusted public key for Step 1 receipts in {before_dir}"
            )
        compare_key = elevated_key if (elevated_key is not None and not used_key_fallback) else None
        if compare_key is not None and before_pub.resolve() == after_pub.resolve():
            cli.run_compare(
                before=before_dir,
                after=after_dir,
                out=compare_dir,
                key=compare_key,
                public=after_pub,
                persona="both",
                client=client,
            )
            comparison_pub_path = str(after_pub)
        else:
            cli.run_compare(
                before=before_dir,
                after=after_dir,
                out=compare_dir,
                key=compare_key,
                public=None,
                before_public=before_pub,
                after_public=after_pub,
                persona="both",
                client=client,
            )
            comparison_pub_path = (
                str(compare_key.with_suffix(".pub.pem"))
                if compare_key is not None
                else str(compare_dir / "signer.pub.pem")
            )

        rec_file = compare_dir / "comparison-receipt.json"
        html_file = compare_dir / "comparison-report.html"
        comparison_receipt_path = str(rec_file)
        comparison_report_path = str(html_file)
        pack = load_json_strict(rec_file)
        rec, _sha, _kid, _pt = extract_unverified_receipt(pack)
        obs = rec.get("observation") or {}
        comparison_metrics = obs.get("metrics") or {}
        comparison_transitions = obs.get("transitions") or []
        comparison_verdict = str(rec.get("verdict") or "")
        comparison_rationale = str(rec.get("rationale") or "")

    return {
        "mode": "live" if use_live else "demo",
        "after_dir": str(after_dir),
        "after_report_path": str(after_dir / "report.html"),
        "after_pub_path": str(after_pub),
        "after_checks": after_checks,
        "after_counts": after_counts,
        "has_before": has_before,
        "used_key_fallback": used_key_fallback,
        "fallback_note": fallback_note,
        "comparison_receipt_path": comparison_receipt_path,
        "comparison_report_path": comparison_report_path,
        "comparison_pub_path": comparison_pub_path,
        "comparison_verdict": comparison_verdict,
        "comparison_rationale": comparison_rationale,
        "comparison_metrics": comparison_metrics,
        "comparison_transitions": comparison_transitions,
    }


def run_verify_receipt(
    receipt_path: str | Path,
    public_path: str | Path,
    expected_nonce: str | None = None,
) -> dict[str, Any]:
    """Verify a DSSE v1 receipt offline against a trusted Ed25519 public key."""
    rpath = Path(receipt_path)
    ppath = Path(public_path)
    nonce = expected_nonce.strip() if isinstance(expected_nonce, str) and expected_nonce.strip() else None
    try:
        package = load_json_strict(rpath)
    except Exception as exc:
        return {
            "ok": False,
            "status": "REJECTED",
            "message": f"Invalid JSON ({exc})",
            "receipt": None,
            "payload_sha256": None,
            "keyid": None,
            "payload_type": None,
        }
    ok, why = verify(package, ppath, expected_nonce=nonce)
    if not ok:
        return {
            "ok": False,
            "status": "REJECTED",
            "message": why,
            "receipt": None,
            "payload_sha256": None,
            "keyid": None,
            "payload_type": package.get("payloadType") if isinstance(package, dict) else None,
        }
    rec, payload_sha, keyid, payload_type = extract_unverified_receipt(package)
    return {
        "ok": True,
        "status": "VERIFIED",
        "message": why,
        "receipt": rec,
        "payload_sha256": payload_sha,
        "keyid": keyid,
        "payload_type": payload_type,
    }


def run_tamper_trap(
    receipt_path: str | Path,
    public_path: str | Path,
    forged_path: str | Path | None = None,
) -> dict[str, Any]:
    """Copy a DSSE receipt to forged.json, flip 1 byte in 'payload', and run offline verify().

    Always operates on a separate copy (`forged_path`, defaulting to `./forged.json` in the
    receipt's parent or provided workdir) so original receipts remain untouched.
    """
    src = Path(receipt_path)
    pub = Path(public_path)
    dst = Path(forged_path) if forged_path is not None else (src.parent / "forged.json")

    envelope = load_json_strict(src)
    if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), str) or not envelope["payload"]:
        raise ValueError("Source file is not a valid DSSE envelope with a base64 payload")

    raw = bytearray(base64.b64decode(envelope["payload"], validate=True))
    if not raw:
        raise ValueError("DSSE payload is empty")

    # Flip 1 bit of 1 decoded payload byte and re-encode valid Base64 so Ed25519 PAE fails closed
    flip_idx = len(raw) // 2
    orig_byte = raw[flip_idx]
    raw[flip_idx] = orig_byte ^ 0x01
    forged_byte = raw[flip_idx]

    forged_env = dict(envelope)
    forged_env["payload"] = base64.b64encode(bytes(raw)).decode("ascii")
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(json.dumps(forged_env, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    ok, why = verify(load_json_strict(dst), pub)
    return {
        "forged_path": str(dst),
        "verified": ok,
        "status": "VERIFIED" if ok else "REJECTED",
        "message": why,
        "flipped_byte_offset": flip_idx,
        "original_byte": orig_byte,
        "forged_byte": forged_byte,
    }


def sanitize_public_text(text: str, forbidden_tokens: Iterable[str] = ()) -> str:
    """Strip PEM private keys and host/user identifiers from public issue-reporting text."""
    cleaned = _PEM_PRIVATE_KEY_RE.sub("[REDACTED-PRIVATE-KEY]", text)
    tokens: list[str] = []
    for candidate in (
        platform.node(),
        os.environ.get("COMPUTERNAME", ""),
        os.environ.get("HOSTNAME", ""),
        *forbidden_tokens,
    ):
        tok = (candidate or "").strip()
        if len(tok) >= 3 and tok not in tokens:
            tokens.append(tok)
    # Replace longer tokens first so hostnames containing shorter substrings redact completely
    for tok in sorted(tokens, key=len, reverse=True):
        cleaned = re.sub(re.escape(tok), "[REDACTED-HOST]", cleaned, flags=re.IGNORECASE)
    return cleaned


def _detect_os_and_locale(workdir: Path | None = None) -> tuple[str, str]:
    """Detect anonymized OS/Build + locale string and optional EDR/AV hint from local inventory."""
    os_label = f"{platform.system()} {platform.release()} ({platform.version()})"
    edr_hint = "<Defender / CrowdStrike / SentinelOne>"

    if workdir is not None:
        for inv_path in (
            workdir / "evidence-elevated" / "windows-inventory.json",
            workdir / "evidence" / "windows-inventory.json",
        ):
            if inv_path.exists():
                try:
                    inv = load_json_strict(inv_path)
                    sections = inv.get("sections") or {}
                    os_sec = (sections.get("os") or {}).get("data") or {}
                    caption = str(os_sec.get("Caption") or "").strip()
                    build = str(os_sec.get("BuildNumber") or "").strip()
                    if caption and build:
                        os_label = f"{caption} (Build {build})"
                    elif caption:
                        os_label = caption
                    def_sec = sections.get("defender") or {}
                    if def_sec.get("status") == "observed":
                        edr_hint = "Microsoft Defender (add any third-party EDR if installed)"
                    break
                except Exception:
                    continue

    loc_name = ""
    try:
        loc_tuple = locale.getlocale()
        if loc_tuple and loc_tuple[0]:
            loc_name = loc_tuple[0].replace("_", "-")
    except Exception:
        loc_name = ""
    if not loc_name:
        loc_name = os.environ.get("LANG", "unknown").split(".")[0].replace("_", "-") or "unknown"

    return f"{os_label}, `{loc_name}`", edr_hint


def format_issue_summary(
    workdir: str | Path | None = None,
    baseline_checks: list[dict[str, Any]] | None = None,
    elevated_checks: list[dict[str, Any]] | None = None,
    environment: str = "<Bare metal / VMware / Hyper-V / Cloud VM>",
    edr: str | None = None,
    os_build_locale: str | None = None,
    extra_forbidden_tokens: Iterable[str] = (),
) -> str:
    """Build the anonymized 5-line Issue #1 reporting template (zero hostnames, zero private keys)."""
    base = Path(workdir).resolve() if workdir is not None else None
    if baseline_checks is None and base is not None:
        baseline_checks = load_directory_verdicts(base / "evidence")
    if elevated_checks is None and base is not None:
        elevated_checks = load_directory_verdicts(base / "evidence-elevated")

    baseline_checks = list(baseline_checks or [])
    elevated_checks = list(elevated_checks or [])

    detected_os, detected_edr = _detect_os_and_locale(base)
    os_line = os_build_locale if os_build_locale is not None else detected_os
    edr_line = edr if edr is not None else detected_edr

    def _fmt_counts(checks: list[dict[str, Any]]) -> str:
        if not checks:
            return "not run"
        c = count_verdicts(checks)
        return f"`{c['PASS']}` PASS / `{c['FAIL']}` FAIL / `{c['INCONCLUSIVE']}` INCONCLUSIVE"

    counts_line = f"Non-elevated: {_fmt_counts(baseline_checks)} | Elevated: {_fmt_counts(elevated_checks)}"

    # Summarize non-PASS items by deterministic check ID + reason codes only (never raw paths/hostnames)
    findings_src = elevated_checks if elevated_checks else baseline_checks
    non_pass_notes: list[str] = []
    observed_hosts: list[str] = []
    for chk in baseline_checks + elevated_checks:
        th = str(chk.get("target_host") or "").strip()
        if th:
            observed_hosts.append(th)

    for chk in findings_src:
        verdict = str(chk.get("verdict") or "").upper()
        if verdict in ("FAIL", "INCONCLUSIVE"):
            tid = str(chk.get("test_id") or "UNKNOWN")
            codes = chk.get("reason_codes") or []
            code_str = ", ".join(str(c) for c in codes) if codes else "no reason codes"
            non_pass_notes.append(f"`{tid}`={verdict} ({code_str})")

    unexpected_line = "; ".join(non_pass_notes) if non_pass_notes else "None (all checks PASS)"

    raw_summary = "\n".join(
        [
            f"- **OS / Build & Locale:** {os_line}",
            f"- **Environment:** {environment}",
            f"- **Active EDR / AV:** {edr_line}",
            f"- **Non-elevated vs. Elevated verdict counts:** {counts_line}",
            f"- **Any unexpected `FAIL` or `INCONCLUSIVE`?** {unexpected_line}",
        ]
    )
    return sanitize_public_text(
        raw_summary,
        forbidden_tokens=[*observed_hosts, *extra_forbidden_tokens],
    )


def list_cleanup_targets(workdir: str | Path) -> list[Path]:
    """Return local Verimetry test artifacts inside workdir (evidence*, verimetry-key*.pem, forged.json)."""
    base = Path(workdir).resolve()
    if not base.exists() or not base.is_dir():
        return []
    targets: list[Path] = []
    seen: set[Path] = set()
    for pattern in ("evidence", "evidence-*", "verimetry-key*.pem", "forged.json"):
        for path in sorted(base.glob(pattern)):
            # Guard: only direct children inside workdir; never follow symlinks outside workdir
            if path.parent != base or path.is_symlink():
                continue
            if path not in seen:
                seen.add(path)
                targets.append(path)
    return targets


def cleanup_local_evidence(workdir: str | Path) -> dict[str, list[str]]:
    """Safely delete local Verimetry evidence folders, test keys, and forged.json in workdir."""
    deleted: list[str] = []
    errors: list[str] = []
    for target in list_cleanup_targets(workdir):
        try:
            if target.is_dir():
                shutil.rmtree(target)
            else:
                try:
                    target.unlink()
                except PermissionError:
                    # Try relaxing read-only bit before retrying unlink
                    os.chmod(target, 0o600)
                    target.unlink()
            deleted.append(target.name)
        except Exception as exc:
            errors.append(f"{target.name}: {exc}")
    return {"deleted": deleted, "errors": errors}


def launch_gui(
    workdir: str | Path | None = None,
    client: str | None = None,
    mssp: str | None = None,
    no_browser: bool = False,
) -> int:
    """Launch Verimetry's local browser-based Control Plane UI on 127.0.0.1."""
    from .gui_server import launch_web_gui

    return launch_web_gui(
        workdir=workdir,
        client=client,
        mssp=mssp,
        open_browser=not no_browser,
    )


def main(argv: list[str] | None = None) -> None:
    """Entry point for the `verimetry-gui` console script."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="verimetry-gui",
        description="Launch Verimetry's local zero-dependency browser Control Plane UI (127.0.0.1)",
    )
    parser.add_argument(
        "--workdir",
        help="Working directory for evidence folders and signing keys (default: current directory)",
    )
    parser.add_argument(
        "--client",
        help="Optional initial customer / assessment target label",
    )
    parser.add_argument(
        "--mssp",
        help="Optional initial MSSP provider label (default: SecValMSSP)",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Start the localhost Control Plane server without automatically opening a browser tab",
    )
    args = parser.parse_args(argv)
    raise SystemExit(
        launch_gui(
            workdir=args.workdir,
            client=args.client,
            mssp=args.mssp,
            no_browser=args.no_browser,
        )
    )


if __name__ == "__main__":
    main()
