# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""L1-L3 equivalence verification with live workspace binding, disk re-hashing, and formal gating."""

from __future__ import annotations

import json
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .adt import collect_adt_summary
from .build_cmds import target_lock
from .discovery import ensure_within_workspace, rel_posix, sha256_file
from .errors import EquivalenceError, UniError
from .macho import compare_macho_64
from .patches import compute_source_tree_digest
from .provenance import build_provenance_payload, write_json_clean
from .resolver import ResolvedTarget, resolve_target

VALID_LEVELS = ("l1", "l2", "l3", "l4")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_json(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise EquivalenceError(f"Required JSON file not found: '{label}'")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise EquivalenceError(f"Invalid JSON in '{label}': {exc}") from exc
    if not isinstance(data, dict):
        raise EquivalenceError(f"Expected JSON object in '{label}'")
    return data


def _find_first_list_diff(old: list[Any], new: list[Any]) -> dict[str, Any] | None:
    if old == new:
        return None
    for idx in range(min(len(old), len(new))):
        if old[idx] != new[idx]:
            return {"index": idx, "old_value": old[idx], "new_value": new[idx]}
    return {
        "index": min(len(old), len(new)),
        "old_len": len(old),
        "new_len": len(new),
        "old_value": old[min(len(old), len(new))] if len(old) > len(new) else None,
        "new_value": new[min(len(old), len(new))] if len(new) > len(old) else None,
    }


def _compare_required(
    field: str, old_val: Any, new_val: Any, *, allow_empty_list: bool = False
) -> dict[str, Any]:
    """Compare old vs new value; both-sides-missing MUST NOT pass as equal."""
    old_missing = old_val is None or (not allow_empty_list and old_val == [])
    new_missing = new_val is None or (not allow_empty_list and new_val == [])
    if old_missing or new_missing:
        reason = (
            "both sides missing"
            if (old_missing and new_missing)
            else ("baseline missing" if old_missing else "current output missing")
        )
        return {
            "field": field,
            "equal": False,
            "old_value": old_val,
            "new_value": new_val,
            "diff": {"reason": reason},
        }
    if old_val == new_val:
        return {
            "field": field,
            "equal": True,
            "old_value": old_val,
            "new_value": new_val,
            "diff": None,
        }
    diff_info: Any = {"old_value": old_val, "new_value": new_val}
    if isinstance(old_val, list) and isinstance(new_val, list):
        diff_info = _find_first_list_diff(old_val, new_val)
    return {
        "field": field,
        "equal": False,
        "old_value": old_val,
        "new_value": new_val,
        "diff": diff_info,
    }


def _resolve_baseline_path(
    resolved: ResolvedTarget, explicit_baseline: str | None
) -> Path | None:
    top = resolved.top
    if explicit_baseline:
        p = Path(explicit_baseline)
        if not p.is_absolute():
            for cand in (top / p, top / ".repo" / "manifests" / p, top / ".repo" / "manifests" / "baselines" / p):
                if cand.is_file():
                    return cand
            return top / p
        return p

    hint = resolved.effective_config.get("verification", {}).get("baseline")
    if hint:
        for cand in (top / hint, top / ".repo" / "manifests" / hint):
            if cand.is_file():
                return cand

    baselines_dir = top / ".repo" / "manifests" / "baselines"
    if baselines_dir.is_dir():
        codename = resolved.device.codename
        release = resolved.release_id
        exact_name = f"{codename}-{release}-ref.json"
        exact_cand = baselines_dir / exact_name
        if exact_cand.is_file():
            return exact_cand

        matches: list[Path] = []
        for cand in sorted(baselines_dir.glob("*-ref.json")):
            try:
                data = json.loads(cand.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            dev_name = (data.get("device") or {}).get("name") or (data.get("device") or {}).get("codename")
            if dev_name == codename and f"-{release}-" in cand.name:
                matches.append(cand)
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            names = ", ".join(m.name for m in matches)
            raise EquivalenceError(
                f"Ambiguous baseline match for '{resolved.canonical_target}': {names}. Pass --baseline explicitly."
            )
    return None


def _resolve_l2_baseline_path(
    resolved: ResolvedTarget,
    explicit_l2: str | None,
    main_baseline_path: Path | None,
) -> Path | None:
    top = resolved.top
    if explicit_l2:
        p = Path(explicit_l2)
        if not p.is_absolute():
            for cand in (top / p, top / ".repo" / "manifests" / p, top / ".repo" / "manifests" / "baselines" / p):
                if cand.is_file():
                    return cand
            return top / p
        return p

    if main_baseline_path is not None and main_baseline_path.name.endswith("-ref.json"):
        stem = main_baseline_path.name[: -len("-ref.json")]
        sibling = main_baseline_path.parent / f"{stem}-xnu-work-l2.json"
        if sibling.is_file():
            return sibling

    baselines_dir = top / ".repo" / "manifests" / "baselines"
    if baselines_dir.is_dir():
        exact_cand = baselines_dir / f"{resolved.device.codename}-{resolved.release_id}-xnu-work-l2.json"
        if exact_cand.is_file():
            return exact_cand
        matches: list[Path] = []
        for cand in sorted(baselines_dir.glob("*-l2.json")):
            try:
                data = json.loads(cand.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            target_val = data.get("target")
            if target_val in (resolved.canonical_target, f"{resolved.product_name}-{resolved.release_id}-{resolved.variant_name}"):
                matches.append(cand)
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            names = ", ".join(m.name for m in matches)
            raise EquivalenceError(
                f"Ambiguous L2 baseline match for '{resolved.canonical_target}': {names}. Pass --l2-baseline explicitly."
            )
    return None


def _strip_requested_alias(eff: dict[str, Any]) -> dict[str, Any]:
    """Copy effective-config ignoring only target.requested so aliases compare equal to canonical targets."""
    copy = json.loads(json.dumps(eff, allow_nan=False))
    if isinstance(copy.get("target"), dict):
        copy["target"].pop("requested", None)
    return copy


def _extract_expected_make_args(b_mp: dict[str, Any], b_kc: dict[str, Any]) -> list[str] | None:
    if isinstance(b_kc.get("make_args"), list):
        return list(b_kc["make_args"])
    if not isinstance(b_mp, dict) or not b_mp:
        return None
    mapping = [
        ("sdkroot", "SDKROOT"),
        ("arch_configs", "ARCH_CONFIGS"),
        ("machine_configs", "MACHINE_CONFIGS"),
        ("kernel_configs", "KERNEL_CONFIGS"),
        ("arch_string_for_current_machine_config", "ARCH_STRING_FOR_CURRENT_MACHINE_CONFIG"),
        ("rc_darwin_kernel_version", "RC_DARWIN_KERNEL_VERSION"),
        ("rc_project_source_version", "RC_PROJECT_SOURCE_VERSION"),
        ("build_lto", "BUILD_LTO"),
        ("bound_checks", "BOUND_CHECKS"),
        ("ubsan_minimal_runtime", "UBSAN_MINIMAL_RUNTIME"),
        ("build_werror", "BUILD_WERROR"),
        ("zero_ar_date", "ZERO_AR_DATE"),
        ("deployment_target_flags", "DEPLOYMENT_TARGET_FLAGS"),
        ("deployment_linker_flags", "DEPLOYMENT_LINKER_FLAGS"),
    ]
    expected: list[str] = []
    for json_k, make_k in mapping:
        if b_mp.get(json_k) is not None:
            expected.append(f"{make_k}={b_mp[json_k]}")
    return expected if expected else None


def _load_expected_downstream_patch_shas(
    baseline: dict[str, Any], main_baseline_path: Path | None
) -> list[str] | None:
    b_patches = (baseline.get("patches") or {}).get("ordered_patches")
    if not isinstance(b_patches, list):
        return None

    # Prefer uck-migration-map.json alongside baseline when present (gives exact expected downstream sequence)
    if main_baseline_path is not None:
        umap_path = main_baseline_path.parent / "uck-migration-map.json"
        if umap_path.is_file():
            try:
                umap = json.loads(umap_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise EquivalenceError(
                    f"Malformed uck-migration-map.json alongside baseline: {exc}"
                ) from exc
            if not isinstance(umap, dict):
                raise EquivalenceError("uck-migration-map.json root must be a JSON object")
            entries = umap.get("entries") or umap.get("patches")
            if not isinstance(entries, list) or not entries:
                raise EquivalenceError("uck-migration-map.json must contain a non-empty 'entries' or 'patches' list")
            downstream: list[str] = []
            for idx, e in enumerate(entries):
                if not isinstance(e, dict) or not isinstance(e.get("target_scope"), str):
                    raise EquivalenceError(f"uck-migration-map.json entry #{idx} is malformed")
                if e.get("target_scope") != "uck":
                    sha = e.get("sha256") or e.get("patch_sha256")
                    if not isinstance(sha, str) or not sha:
                        raise EquivalenceError(f"uck-migration-map.json entry #{idx} missing sha256")
                    downstream.append(sha)
            return downstream

    return [p["sha256"] for p in b_patches if isinstance(p, dict) and isinstance(p.get("sha256"), str)]


def _verify_l1(
    eff: dict[str, Any],
    baseline: dict[str, Any],
    main_baseline_path: Path | None,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    b_dev = baseline.get("device") or {}
    b_os = baseline.get("os_profile") or baseline.get("os") or {}
    b_kc = baseline.get("kernel_config") or baseline.get("kernel") or {}
    b_mp = baseline.get("make_parameters") or {}
    b_bp = baseline.get("boot_and_payload") or {}
    b_comp = baseline.get("components") or {}
    b_arch = baseline.get("kernel_archives") or {}
    b_pre = baseline.get("prelink") or {}

    checks.append(
        _compare_required(
            "device.codename",
            b_dev.get("name") or b_dev.get("codename"),
            eff["device"].get("codename"),
        )
    )
    if b_dev.get("vendor") is not None:
        checks.append(_compare_required("device.vendor", b_dev.get("vendor"), eff["device"].get("vendor")))
    if b_dev.get("soc") is not None:
        checks.append(
            _compare_required(
                "device.soc",
                str(b_dev.get("soc")).lower(),
                str(eff["device"].get("soc", "")).lower(),
            )
        )
    checks.append(
        _compare_required(
            "device.arch",
            b_os.get("arch") or b_dev.get("arch"),
            eff["device"].get("arch"),
        )
    )
    if b_os.get("page_size_bytes") is not None or b_dev.get("page_size") is not None:
        checks.append(
            _compare_required(
                "device.page_size",
                b_os.get("page_size_bytes") if b_os.get("page_size_bytes") is not None else b_dev.get("page_size"),
                eff["device"].get("page_size"),
            )
        )
    if b_os.get("os_build") is not None or b_os.get("build") is not None:
        checks.append(
            _compare_required(
                "os.build",
                b_os.get("os_build") or b_os.get("build"),
                eff["os"].get("build"),
            )
        )
    if b_os.get("id") is not None:
        checks.append(_compare_required("os.id", b_os.get("id"), eff["os"].get("id")))
    if b_os.get("xnu_generation") is not None:
        checks.append(
            _compare_required("os.xnu_generation", b_os.get("xnu_generation"), eff["os"].get("xnu_generation"))
        )

    checks.append(
        _compare_required(
            "kernel.configuration",
            b_mp.get("kernel_configs") or b_kc.get("configuration"),
            eff["kernel"].get("configuration"),
        )
    )
    checks.append(
        _compare_required(
            "kernel.target_arch",
            b_mp.get("arch_string_for_current_machine_config") or b_kc.get("target_arch") or b_os.get("arch") or b_dev.get("arch"),
            eff["kernel"].get("target_arch"),
        )
    )
    if b_kc.get("source_path") is not None:
        checks.append(
            _compare_required("kernel.source_path", b_kc.get("source_path"), eff["kernel"].get("source_path"))
        )

    checks.append(
        _compare_required(
            "kernel.defconfig",
            b_kc.get("defconfig"),
            eff["kernel"].get("defconfig"),
        )
    )

    # Verify defconfig content SHA-256 and config_fragments SHA-256 against baseline config_inputs when present
    b_config_inputs = b_kc.get("config_inputs")
    if isinstance(b_config_inputs, list):
        dev_inputs = [
            ci for ci in b_config_inputs
            if isinstance(ci, dict) and str(ci.get("ref", "")).startswith("device:")
        ]
        if dev_inputs:
            checks.append(
                _compare_required(
                    "kernel.defconfig_sha256",
                    dev_inputs[-1].get("sha256"),
                    eff["kernel"].get("defconfig_sha256"),
                )
            )
        frag_inputs = [
            ci for ci in b_config_inputs
            if isinstance(ci, dict) and not str(ci.get("ref", "")).startswith("device:")
        ]
        if frag_inputs:
            b_frag_shas = [ci.get("sha256") for ci in frag_inputs]
            eff_frag_shas = eff["kernel"].get("config_fragments_sha256") or []
            if all(isinstance(x, str) and x for x in eff_frag_shas):
                checks.append(
                    _compare_required(
                        "kernel.config_fragments_sha256",
                        b_frag_shas,
                        eff_frag_shas,
                    )
                )
            elif "config_fragments" in b_kc:
                checks.append(
                    _compare_required(
                        "kernel.config_fragments",
                        b_kc.get("config_fragments"),
                        eff["kernel"].get("config_fragments"),
                        allow_empty_list=True,
                    )
                )
    elif "config_fragments" in b_kc:
        checks.append(
            _compare_required(
                "kernel.config_fragments",
                b_kc.get("config_fragments"),
                eff["kernel"].get("config_fragments"),
                allow_empty_list=True,
            )
        )

    # Verify kernel.make_args (exact match against baseline make_args or full 14-key make_parameters)
    expected_make_args = _extract_expected_make_args(b_mp, b_kc)
    if expected_make_args is not None:
        if isinstance(b_kc.get("make_args"), list):
            checks.append(
                _compare_required(
                    "kernel.make_args",
                    expected_make_args,
                    eff["kernel"].get("make_args"),
                    allow_empty_list=True,
                )
            )
        else:
            eff_make_args = eff["kernel"].get("make_args") or []
            eff_make_set = set(eff_make_args)
            missing_args = [a for a in expected_make_args if a not in eff_make_set]
            expected_keys = {a.split("=", 1)[0]: a.split("=", 1)[1] for a in expected_make_args if "=" in a}
            conflicting = [
                a for a in eff_make_args
                if "=" in a and a.split("=", 1)[0] in expected_keys and a.split("=", 1)[1] != expected_keys[a.split("=", 1)[0]]
            ]
            unexpected_extra = [
                a for a in eff_make_args
                if ("=" not in a) or (a.split("=", 1)[0] not in expected_keys)
            ]
            has_diff = bool(missing_args or conflicting or unexpected_extra)
            checks.append(
                {
                    "field": "kernel.make_args",
                    "equal": not has_diff,
                    "old_value": expected_make_args,
                    "new_value": eff_make_args,
                    "diff": {
                        "missing": missing_args,
                        "conflicting": conflicting,
                        "unexpected_extra": unexpected_extra,
                    }
                    if has_diff
                    else None,
                }
            )

    # Extended kernel metadata: gated strictly on BASELINE presence (dropping them from config MUST fail L1!)
    if b_mp.get("extra_cflags") is not None:
        b_cf = b_mp["extra_cflags"]
        b_cf_list = shlex.split(b_cf) if isinstance(b_cf, str) else list(b_cf)
        checks.append(_compare_required("kernel.extra_cflags", b_cf_list, eff["kernel"].get("extra_cflags")))
    for s3_k in ("arm64_link_addr", "arm64_plkseg_addr", "large_memory_define"):
        if b_mp.get(s3_k) is not None:
            checks.append(_compare_required(f"kernel.{s3_k}", b_mp[s3_k], eff["kernel"].get(s3_k)))

    b_xnu_src = (baseline.get("upstream_sources") or {}).get("xnu") or {}
    for tag_k in ("driverkit_tag", "trustcache_tag"):
        if b_xnu_src.get(tag_k) is not None:
            checks.append(_compare_required(f"kernel.{tag_k}", b_xnu_src[tag_k], eff["kernel"].get(tag_k)))

    b_boot_args = b_bp.get("kernel_args") if "kernel_args" in b_bp else b_kc.get("boot_args")
    if b_boot_args is not None:
        checks.append(
            _compare_required(
                "kernel.boot_args",
                b_boot_args,
                eff["kernel"].get("boot_args"),
                allow_empty_list=True,
            )
        )

    if "text_fixups" in b_bp or "text_fixups" in b_kc:
        b_tf = b_bp.get("text_fixups") if "text_fixups" in b_bp else b_kc.get("text_fixups")
        checks.append(
            _compare_required(
                "kernel.text_fixups",
                b_tf,
                eff["kernel"].get("text_fixups"),
                allow_empty_list=True,
            )
        )

    b_components = b_comp.get("include") if "include" in b_comp else b_comp.get("items")
    if b_components is not None:
        checks.append(
            _compare_required(
                "components.items",
                b_components,
                eff["components"].get("items"),
                allow_empty_list=True,
            )
        )

    if isinstance(b_comp.get("embedded_components"), dict) and b_comp["embedded_components"]:
        checks.append(
            _compare_required(
                "components.embedded_components",
                b_comp["embedded_components"],
                eff["components"].get("embedded_components") or None,
            )
        )

    b_archives = (
        b_arch.get("ordered_list")
        if "ordered_list" in b_arch
        else b_comp.get("archive_order")
    )
    if b_archives is not None:
        checks.append(
            _compare_required(
                "components.archive_order",
                b_archives,
                eff["components"].get("archive_order"),
                allow_empty_list=True,
            )
        )

    if isinstance(b_pre, dict) and b_pre:
        eff_pre = eff.get("prelink") or {}
        for pk in ("tool", "kernel", "slide", "early_security_init", "roots"):
            if pk in b_pre:
                checks.append(_compare_required(f"prelink.{pk}", b_pre[pk], eff_pre.get(pk)))

    if isinstance(baseline.get("board"), dict):
        for bk, bv in baseline["board"].items():
            checks.append(_compare_required(f"board.{bk}", bv, eff["board"].get(bk), allow_empty_list=True))
    if isinstance(baseline.get("tuning"), dict) and isinstance(baseline["tuning"].get("params"), dict):
        checks.append(_compare_required("tuning.params", baseline["tuning"]["params"], eff["tuning"].get("params")))
    if isinstance(baseline.get("vars"), dict):
        checks.append(_compare_required("vars", baseline["vars"], eff.get("vars")))

    # Ordered patch SHA-256 verification (NEVER skipped when eff["patches"] is empty!)
    expected_patch_shas = _load_expected_downstream_patch_shas(baseline, main_baseline_path)
    if expected_patch_shas is not None:
        actual_patch_shas = [p.get("sha256") for p in (eff.get("patches") or [])]
        checks.append(
            _compare_required(
                "patches.ordered_sha256",
                expected_patch_shas,
                actual_patch_shas,
                allow_empty_list=True,
            )
        )

    first_diff = next((c for c in checks if not c["equal"]), None)
    return {
        "status": "passed" if first_diff is None else "failed",
        "checks": checks,
        "first_diff": first_diff,
    }


def _verify_l2(
    resolved: ResolvedTarget,
    art_manifest: dict[str, Any],
    l2_baseline: dict[str, Any] | None,
    stage: str = "post_patches",
) -> dict[str, Any]:
    tasks = art_manifest.get("tasks") or {}
    kp_task = tasks.get("kernel-prep") or tasks.get("kernel") or {}
    prep = (kp_task.get("details") or {}).get("source_prep") if kp_task.get("status") == "ok" else None

    b_stage_data: dict[str, Any] | None = None
    stage_missing_reason: str | None = None
    if isinstance(l2_baseline, dict):
        stages = l2_baseline.get("stages")
        if isinstance(stages, dict):
            if stage in stages and isinstance(stages[stage], dict):
                b_stage_data = stages[stage]
            else:
                stage_missing_reason = f"stage '{stage}' not found in l2 baseline stages {sorted(stages.keys())}"
        else:
            if stage != "post_patches":
                stage_missing_reason = f"stage '{stage}' requested but l2 baseline has no 'stages' map"
            else:
                b_stage_data = l2_baseline

    if stage_missing_reason is not None:
        fd = {
            "field": "l2.stage",
            "equal": False,
            "old_value": None,
            "new_value": stage,
            "diff": {"reason": stage_missing_reason},
        }
        return {"status": "failed", "stage": stage, "checks": [fd], "first_diff": fd}

    # Live disk re-hash of out/.../kernel/src/ so tampered trees can NEVER pass
    kernel_src_dir = resolved.out_dir_abs / "kernel" / "src"
    live_sha: str | None = None
    live_cnt: int | None = None
    disk_binding_check: dict[str, Any]
    if prep is None:
        disk_binding_check = {
            "field": "l2.disk_integrity",
            "equal": False,
            "old_value": None,
            "new_value": None,
            "diff": {"reason": "kernel-prep task has not succeeded in artifact-manifest.json"},
        }
    elif not kernel_src_dir.is_dir() or kernel_src_dir.is_symlink():
        disk_binding_check = {
            "field": "l2.disk_integrity",
            "equal": False,
            "old_value": prep.get("source_tree_sha256"),
            "new_value": None,
            "diff": {"reason": "isolated kernel/src directory missing on disk"},
        }
    else:
        live_digest = compute_source_tree_digest(kernel_src_dir)
        live_sha = live_digest["sha256"]
        live_cnt = live_digest["entry_count"]
        matches_manifest = (
            live_sha == prep.get("source_tree_sha256")
            and live_cnt == prep.get("entry_count")
        )
        disk_binding_check = {
            "field": "l2.disk_integrity",
            "equal": matches_manifest,
            "old_value": {"sha256": prep.get("source_tree_sha256"), "entry_count": prep.get("entry_count")},
            "new_value": {"sha256": live_sha, "entry_count": live_cnt},
            "diff": None if matches_manifest else {"reason": "kernel/src on disk drifted from artifact-manifest.json"},
        }

    b_alg = l2_baseline.get("algorithm") if isinstance(l2_baseline, dict) else None
    b_sha = b_stage_data.get("source_tree_sha256") if isinstance(b_stage_data, dict) else None
    b_cnt = b_stage_data.get("entry_count") if isinstance(b_stage_data, dict) else None

    n_alg = prep.get("algorithm") if isinstance(prep, dict) else None

    checks = [
        disk_binding_check,
        _compare_required("l2.algorithm", b_alg, n_alg),
        _compare_required("l2.source_tree_sha256", b_sha, live_sha),
        _compare_required("l2.entry_count", b_cnt, live_cnt),
    ]
    if isinstance(b_stage_data, dict) and "includes_restored_headers" in b_stage_data:
        checks.append(
            _compare_required(
                "l2.includes_restored_headers",
                b_stage_data.get("includes_restored_headers"),
                prep.get("includes_restored_headers") if isinstance(prep, dict) else None,
            )
        )

    first_diff = next((c for c in checks if not c["equal"]), None)
    return {
        "status": "passed" if first_diff is None else "failed",
        "stage": stage,
        "checks": checks,
        "first_diff": first_diff,
    }


def _verify_l3(
    resolved: ResolvedTarget,
    art_manifest: dict[str, Any],
    baseline: dict[str, Any] | None,
) -> dict[str, Any]:
    tasks = art_manifest.get("tasks") or {}
    dtb_task = tasks.get("dtb") or {}
    new_d = dtb_task.get("details") if dtb_task.get("status") == "ok" else {}

    old_d: dict[str, Any] = {}
    if isinstance(baseline, dict):
        dta = baseline.get("device_tree_and_adt") or {}
        if isinstance(dta.get("double_run_verification"), dict):
            old_d = dta["double_run_verification"]
        elif isinstance(baseline.get("l3"), dict):
            old_d = baseline["l3"]

    # Re-hash DTB and ADT artifacts on disk to prevent stale/tampered passes
    disk_checks: list[dict[str, Any]] = []
    live_dtb_sha: str | None = None
    live_norm_sha: str | None = None
    live_summary: dict[str, Any] = {}

    if dtb_task.get("status") != "ok":
        disk_checks.append(
            {
                "field": "l3.disk_integrity",
                "equal": False,
                "old_value": "ok",
                "new_value": dtb_task.get("status"),
                "diff": {"reason": "dtb task has not succeeded in artifact-manifest.json"},
            }
        )
    else:
        art_by_kind = {
            a.get("kind"): a for a in (dtb_task.get("artifacts") or []) if isinstance(a, dict)
        }
        for kind in ("hardware_dtb", "adt_raw", "adt_normalized"):
            entry = art_by_kind.get(kind)
            if not entry or not entry.get("path"):
                disk_checks.append(
                    {
                        "field": f"l3.disk_{kind}",
                        "equal": False,
                        "old_value": "present",
                        "new_value": None,
                        "diff": {"reason": f"artifact '{kind}' missing from artifact-manifest.json"},
                    }
                )
                continue
            try:
                art_abs = ensure_within_workspace(
                    resolved.top / entry["path"], resolved.top, f"l3.disk_{kind}"
                )
            except UniError as exc:
                disk_checks.append(
                    {
                        "field": f"l3.disk_{kind}",
                        "equal": False,
                        "old_value": entry.get("sha256"),
                        "new_value": None,
                        "diff": {"reason": str(exc)},
                    }
                )
                continue
            if not art_abs.is_file() or (resolved.top / entry["path"]).is_symlink():
                disk_checks.append(
                    {
                        "field": f"l3.disk_{kind}",
                        "equal": False,
                        "old_value": entry.get("sha256"),
                        "new_value": None,
                        "diff": {"reason": f"artifact file '{entry['path']}' missing on disk"},
                    }
                )
                continue
            actual_sha = sha256_file(art_abs)
            ok = actual_sha == entry.get("sha256")
            if kind == "hardware_dtb":
                live_dtb_sha = actual_sha
                ok = ok and (actual_sha == new_d.get("hardware_dtb_sha256"))
            elif kind == "adt_raw":
                ok = ok and (actual_sha == new_d.get("adt_raw_sha256"))
            elif kind == "adt_normalized":
                live_norm_sha = actual_sha
                ok = ok and (actual_sha == new_d.get("adt_normalized_sha256"))
                try:
                    live_summary = collect_adt_summary(art_abs.read_bytes())
                except UniError as exc:
                    ok = False
                    disk_checks.append(
                        {
                            "field": "l3.disk_adt_normalized_parse",
                            "equal": False,
                            "old_value": "valid ADT",
                            "new_value": str(exc),
                            "diff": {"reason": str(exc)},
                        }
                    )
                    continue
            disk_checks.append(
                {
                    "field": f"l3.disk_{kind}",
                    "equal": ok,
                    "old_value": entry.get("sha256"),
                    "new_value": actual_sha,
                    "diff": None if ok else {"reason": f"{kind} on disk drifted from artifact-manifest.json"},
                }
            )

    checks: list[dict[str, Any]] = [
        *disk_checks,
        _compare_required(
            "l3.hardware_dtb_sha256",
            old_d.get("hardware_dtb_sha256"),
            live_dtb_sha,
        ),
        _compare_required(
            "l3.adt_normalized_sha256",
            old_d.get("adt_normalized_sha256"),
            live_norm_sha,
        ),
        _compare_required(
            "l3.adt_node_count",
            old_d.get("adt_node_count"),
            live_summary.get("adt_node_count"),
        ),
    ]
    if old_d.get("adt_total_properties") is not None:
        checks.append(
            _compare_required(
                "l3.adt_total_properties",
                old_d.get("adt_total_properties"),
                live_summary.get("adt_total_properties"),
            )
        )
    if old_d.get("adt_node_paths") is not None or live_summary.get("adt_node_paths") is not None:
        checks.append(
            _compare_required(
                "l3.adt_node_paths",
                old_d.get("adt_node_paths"),
                live_summary.get("adt_node_paths"),
            )
        )
    if old_d.get("adt_chosen_properties") is not None or live_summary.get("adt_chosen_properties") is not None:
        checks.append(
            _compare_required(
                "l3.adt_chosen_properties",
                old_d.get("adt_chosen_properties"),
                live_summary.get("adt_chosen_properties"),
            )
        )

    # Verify exact normalizations applied match baseline's declared nondeterministic properties (blocks sneaky extra zeroing!)
    expected_norms = old_d.get("adt_nondeterministic_properties")
    if expected_norms is None and "normalizations" in old_d:
        expected_norms = old_d.get("normalizations")
    if expected_norms is not None:
        applied_paths = [
            n.get("path") for n in (new_d.get("normalizations_applied") or []) if isinstance(n, dict)
        ]
        checks.append(
            _compare_required(
                "l3.normalizations_applied",
                sorted(expected_norms),
                sorted(applied_paths),
                allow_empty_list=True,
            )
        )

    first_diff = next((c for c in checks if not c["equal"]), None)
    return {
        "status": "passed" if first_diff is None else "failed",
        "checks": checks,
        "first_diff": first_diff,
    }


def _resolve_l4_input_path(resolved: ResolvedTarget, raw_arg: str | None) -> Path | None:
    if not raw_arg:
        return None
    p = Path(raw_arg)
    if not p.is_absolute():
        if p.is_file():
            return p.resolve()
        return (resolved.top / p).resolve()
    return p


def _find_kernel_artifact(
    resolved: ResolvedTarget,
    art_manifest: dict[str, Any],
    *,
    preferred_name: str | None = None,
    raw_fallback: bool = False,
) -> tuple[Path | None, dict[str, Any] | None, str | None]:
    tasks = art_manifest.get("tasks") or {}
    ktask = tasks.get("kernel") or {}
    if ktask.get("status") != "ok":
        return None, None, "kernel task has not succeeded in artifact-manifest.json"
    entries = [a for a in (ktask.get("artifacts") or []) if isinstance(a, dict) and a.get("path")]
    matched: dict[str, Any] | None = None
    if preferred_name:
        for e in entries:
            if Path(e["path"]).name == preferred_name:
                matched = e
                break
    elif raw_fallback:
        for e in entries:
            name = Path(e["path"]).name
            if name.startswith("mach.") and not name.endswith(".json"):
                matched = e
                break
    if matched is None:
        return None, None, f"expected kernel artifact ({preferred_name or 'raw kernel'}) not found in artifact-manifest.json"
    raw_path = resolved.top / matched["path"]
    if raw_path.is_symlink():
        return None, matched, f"kernel artifact '{matched['path']}' is a symlink"
    try:
        abs_path = ensure_within_workspace(raw_path, resolved.top, "l4.kernel_artifact")
    except UniError as exc:
        return None, matched, str(exc)
    if not abs_path.is_file():
        return None, matched, f"kernel artifact '{matched['path']}' missing on disk"
    actual_sha = sha256_file(abs_path)
    if actual_sha != matched.get("sha256"):
        return None, matched, f"kernel artifact '{matched['path']}' on disk drifted from artifact-manifest.json"
    return abs_path, matched, None


def _verify_l4(
    resolved: ResolvedTarget,
    art_manifest: dict[str, Any],
    l4_baseline_path: Path | None,
    l4_raw_baseline_path: Path | None,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    if l4_baseline_path is None or not l4_baseline_path.is_file():
        fd = {
            "field": "l4.baseline",
            "equal": False,
            "old_value": None,
            "new_value": None,
            "diff": {"reason": "L4 Mach-O baseline not provided or not found (pass --l4-baseline <kernel.macho>)"},
        }
        return {
            "status": "failed",
            "classification": "diff",
            "byte_identical": False,
            "structural_equivalent": False,
            "checks": [fd],
            "first_diff": fd,
        }

    cand_path, cand_entry, err = _find_kernel_artifact(
        resolved, art_manifest, preferred_name="kernel.macho"
    )
    if err is not None or cand_path is None:
        fd = {
            "field": "l4.disk_integrity",
            "equal": False,
            "old_value": "ok",
            "new_value": None,
            "diff": {"reason": err or "kernel.macho not found"},
        }
        return {
            "status": "failed",
            "classification": "diff",
            "byte_identical": False,
            "structural_equivalent": False,
            "checks": [fd],
            "first_diff": fd,
        }

    checks.append(
        {
            "field": "l4.disk_kernel_macho",
            "equal": True,
            "old_value": cand_entry.get("sha256") if cand_entry else None,
            "new_value": sha256_file(cand_path),
            "diff": None,
        }
    )

    try:
        main_cmp = compare_macho_64(
            l4_baseline_path,
            cand_path,
            baseline_label=l4_baseline_path.name,
            candidate_label=cand_entry["path"] if cand_entry else cand_path.name,
            field_prefix="l4.kernel_macho",
            require_prelink_info=True,
            require_symtab=True,
        )
    except EquivalenceError as exc:
        fd = {
            "field": "l4.kernel_macho.parse",
            "equal": False,
            "old_value": "valid 64-bit Mach-O",
            "new_value": str(exc),
            "diff": {"reason": str(exc)},
        }
        return {
            "status": "failed",
            "classification": "diff",
            "byte_identical": False,
            "structural_equivalent": False,
            "checks": [*checks, fd],
            "first_diff": fd,
        }

    checks.extend(main_cmp["checks"])
    raw_cmp: dict[str, Any] | None = None
    if l4_raw_baseline_path is not None:
        if not l4_raw_baseline_path.is_file():
            checks.append(
                {
                    "field": "l4.raw_baseline",
                    "equal": False,
                    "old_value": None,
                    "new_value": None,
                    "diff": {"reason": f"L4 raw baseline not found: '{l4_raw_baseline_path.name}'"},
                }
            )
        else:
            raw_expected_name = Path(
                (resolved.effective_config.get("kernel", {}).get("legacy_adapter") or {}).get(
                    "raw_kernel_output", ""
                )
            ).name or None
            raw_cand_path, raw_entry, raw_err = _find_kernel_artifact(
                resolved,
                art_manifest,
                preferred_name=raw_expected_name,
                raw_fallback=(raw_expected_name is None),
            )
            if raw_err is not None or raw_cand_path is None:
                checks.append(
                    {
                        "field": "l4.disk_raw_kernel",
                        "equal": False,
                        "old_value": "ok",
                        "new_value": None,
                        "diff": {"reason": raw_err or "raw kernel artifact missing"},
                    }
                )
            else:
                try:
                    raw_cmp = compare_macho_64(
                        l4_raw_baseline_path,
                        raw_cand_path,
                        baseline_label=l4_raw_baseline_path.name,
                        candidate_label=raw_entry["path"] if raw_entry else raw_cand_path.name,
                        field_prefix="l4.raw_kernel",
                        require_prelink_info=False,
                        require_symtab=True,
                    )
                    checks.extend(raw_cmp["checks"])
                except EquivalenceError as exc:
                    checks.append(
                        {
                            "field": "l4.raw_kernel.parse",
                            "equal": False,
                            "old_value": "valid 64-bit Mach-O",
                            "new_value": str(exc),
                            "diff": {"reason": str(exc)},
                        }
                    )

    first_diff = next((c for c in checks if not c["equal"]), None)
    all_byte_identical = main_cmp["byte_identical"] and (raw_cmp is None or raw_cmp["byte_identical"])
    all_struct_equiv = first_diff is None
    if all_byte_identical and all_struct_equiv:
        classification = "byte_identical"
    elif all_struct_equiv:
        classification = "structural_equivalent"
    else:
        classification = "diff"

    result: dict[str, Any] = {
        "status": "passed" if all_struct_equiv else "failed",
        "classification": classification,
        "byte_identical": all_byte_identical,
        "structural_equivalent": all_struct_equiv,
        "kernel_macho": {
            "classification": main_cmp["classification"],
            "byte_identical": main_cmp["byte_identical"],
            "structural_equivalent": main_cmp["structural_equivalent"],
            "baseline": main_cmp["baseline"],
            "candidate": main_cmp["candidate"],
        },
        "checks": checks,
        "first_diff": first_diff,
    }
    if raw_cmp is not None:
        result["raw_kernel"] = {
            "classification": raw_cmp["classification"],
            "byte_identical": raw_cmp["byte_identical"],
            "structural_equivalent": raw_cmp["structural_equivalent"],
            "baseline": raw_cmp["baseline"],
            "candidate": raw_cmp["candidate"],
        }
    return result


def run_verify_equivalence(
    resolved: ResolvedTarget,
    *,
    levels: list[str],
    baseline_arg: str | None = None,
    l2_baseline_arg: str | None = None,
    l2_stage: str = "post_patches",
    l4_baseline_arg: str | None = None,
    l4_raw_baseline_arg: str | None = None,
    allow_dev: bool = False,
    report_arg: str | None = None,
    allow_external_report: bool = False,
) -> dict[str, Any]:
    """Run L1-L4 equivalence checks with live workspace binding and write a hygiene-checked report."""
    if not levels:
        raise EquivalenceError("At least one equivalence level must be specified (l1, l2, l3, l4)")
    seen_lvls: set[str] = set()
    for lvl in levels:
        if lvl not in VALID_LEVELS:
            raise EquivalenceError(
                f"Invalid equivalence level '{lvl}' (valid: {', '.join(VALID_LEVELS)})"
            )
        if lvl in seen_lvls:
            raise EquivalenceError(f"Duplicate equivalence level '{lvl}'")
        seen_lvls.add(lvl)

    with target_lock(resolved):
        manifests_dir = resolved.out_dir_abs / "manifests"
        prov_path = manifests_dir / "provenance.json"
        eff_path = manifests_dir / "effective-config.json"
        art_path = manifests_dir / "artifact-manifest.json"

        # Guard --report path before writing anything
        if report_arg:
            rp_cand = Path(report_arg)
            if not rp_cand.is_absolute():
                rp_cand = resolved.top / rp_cand
            if not allow_external_report:
                ensure_within_workspace(rp_cand, resolved.top, "--report")
            report_path = rp_cand
        else:
            report_path = manifests_dir / "equivalence-report.json"

        # Live workspace re-resolution & git inspection (NEVER trust saved manifests blindly!)
        live_resolved = resolve_target(resolved.top, resolved.canonical_target)
        live_prov = build_provenance_payload(live_resolved)

        prov = _load_json(prov_path, rel_posix(prov_path, resolved.top))
        eff = _load_json(eff_path, rel_posix(eff_path, resolved.top))
        art = _load_json(art_path, rel_posix(art_path, resolved.top))

        # Cross-verify manifest bindings against disk files AND live resolved config
        binding_errors: list[str] = []
        if art.get("target") != live_resolved.canonical_target:
            binding_errors.append(
                f"artifact-manifest target mismatch: saved={art.get('target')!r}, live={live_resolved.canonical_target!r}"
            )
        prov_disk_sha = sha256_file(prov_path)
        eff_disk_sha = sha256_file(eff_path)
        if (art.get("provenance") or {}).get("sha256") != prov_disk_sha:
            binding_errors.append("artifact-manifest provenance.sha256 does not match provenance.json on disk")
        if (art.get("effective_config") or {}).get("sha256") != eff_disk_sha:
            binding_errors.append("artifact-manifest effective_config.sha256 does not match effective-config.json on disk")
        if _strip_requested_alias(eff) != _strip_requested_alias(live_resolved.effective_config):
            binding_errors.append(
                "effective-config.json is stale: live workspace configuration or inputs changed since last build"
            )

        # Formal acceptance gate uses LIVE workspace state + saved override flags
        live_acc = live_prov.get("acceptance_checks") or {}
        saved_acc = prov.get("acceptance_checks") or {}
        gate_violations: list[str] = []
        if not live_acc.get("all_manifest_repos_present", False):
            gate_violations.append("one or more manifest repositories are missing from workspace")
        if not live_acc.get("workspace_clean", False):
            gate_violations.append("workspace is dirty (staged, unstaged, untracked, ignored, or empty-dir changes present)")
        if not live_acc.get("pins_matched", False):
            gate_violations.append("one or more participating repositories do not match manifest SHA pins")
        if live_acc.get("has_manifest_overrides", False):
            gate_violations.append("local_manifests overrides or removes project(s) declared in default.xml")
        if live_acc.get("has_local_overrides", False) or saved_acc.get("has_local_overrides", False):
            gate_violations.append("local overrides, unmanifested profiles, or local: variant are active")

        formal_gate_passed = len(gate_violations) == 0

        main_baseline_path = _resolve_baseline_path(live_resolved, baseline_arg)
        main_baseline: dict[str, Any] | None = None
        if main_baseline_path is not None and main_baseline_path.is_file():
            main_baseline = _load_json(main_baseline_path, rel_posix(main_baseline_path, resolved.top))

        l2_baseline_path = _resolve_l2_baseline_path(live_resolved, l2_baseline_arg, main_baseline_path)
        l2_baseline: dict[str, Any] | None = None
        if l2_baseline_path is not None and l2_baseline_path.is_file():
            l2_baseline = _load_json(l2_baseline_path, rel_posix(l2_baseline_path, resolved.top))
        elif isinstance(main_baseline, dict) and isinstance(main_baseline.get("l2"), dict):
            l2_baseline = main_baseline["l2"]

        level_results: dict[str, Any] = {}
        if "l1" in levels:
            if main_baseline is None:
                level_results["l1"] = {
                    "status": "failed",
                    "checks": [],
                    "first_diff": {"field": "baseline", "diff": {"reason": "baseline JSON not found"}},
                }
            else:
                level_results["l1"] = _verify_l1(live_resolved.effective_config, main_baseline, main_baseline_path)

        if "l2" in levels:
            level_results["l2"] = _verify_l2(live_resolved, art, l2_baseline, stage=l2_stage)

        l4_baseline_path = _resolve_l4_input_path(live_resolved, l4_baseline_arg)
        l4_raw_baseline_path = _resolve_l4_input_path(live_resolved, l4_raw_baseline_arg)

        if "l3" in levels:
            level_results["l3"] = _verify_l3(live_resolved, art, main_baseline)

        if "l4" in levels:
            level_results["l4"] = _verify_l4(
                live_resolved, art, l4_baseline_path, l4_raw_baseline_path
            )

        levels_passed = (not binding_errors) and all(r["status"] == "passed" for r in level_results.values())
        gate_ok_or_dev = formal_gate_passed or allow_dev
        overall_passed = levels_passed and gate_ok_or_dev

        repro_parts = [
            "uni",
            "verify",
            "equivalence",
            "--target",
            live_resolved.canonical_target,
            "--levels",
            ",".join(levels),
        ]
        if "l2" in levels and l2_stage != "post_patches":
            repro_parts.extend(["--l2-stage", l2_stage])
        if main_baseline_path is not None and main_baseline_path.resolve().is_relative_to(resolved.top.resolve()):
            repro_parts.extend(["--baseline", rel_posix(main_baseline_path, resolved.top)])
        if l2_baseline_path is not None and l2_baseline_path.resolve().is_relative_to(resolved.top.resolve()):
            repro_parts.extend(["--l2-baseline", rel_posix(l2_baseline_path, resolved.top)])
        if l4_baseline_path is not None and l4_baseline_path.resolve().is_relative_to(resolved.top.resolve()):
            repro_parts.extend(["--l4-baseline", rel_posix(l4_baseline_path, resolved.top)])
        if l4_raw_baseline_path is not None and l4_raw_baseline_path.resolve().is_relative_to(resolved.top.resolve()):
            repro_parts.extend(["--l4-raw-baseline", rel_posix(l4_raw_baseline_path, resolved.top)])
        if allow_dev:
            repro_parts.append("--allow-dev")

        def _safe_rel(p: Path | None) -> str | None:
            if p is None:
                return None
            try:
                return p.resolve().relative_to(resolved.top.resolve()).as_posix()
            except ValueError:
                return p.name

        def _safe_baseline_ref(p: Path | None) -> str | None:
            if p is None:
                return None
            try:
                return p.resolve().relative_to(resolved.top.resolve()).as_posix()
            except ValueError:
                return f"<external>/{p.name}"

        report: dict[str, Any] = {
            "schema_version": 1,
            "generated_at_utc": _utc_now_iso(),
            "target": live_resolved.canonical_target,
            "out_dir": live_resolved.out_dir_rel,
            "baseline_path": _safe_rel(main_baseline_path),
            "l2_baseline_path": _safe_rel(l2_baseline_path),
            "l4_baseline_path": _safe_baseline_ref(l4_baseline_path),
            "l4_baseline_sha256": sha256_file(l4_baseline_path) if (l4_baseline_path and l4_baseline_path.is_file()) else None,
            "l4_raw_baseline_path": _safe_baseline_ref(l4_raw_baseline_path),
            "l4_raw_baseline_sha256": sha256_file(l4_raw_baseline_path) if (l4_raw_baseline_path and l4_raw_baseline_path.is_file()) else None,
            "formal_acceptance": formal_gate_passed and overall_passed,
            "dev_mode_override": bool(allow_dev and not formal_gate_passed),
            "manifest_binding": {
                "passed": not binding_errors,
                "errors": binding_errors,
            },
            "formal_gate": {
                "passed": formal_gate_passed,
                "violations": gate_violations,
            },
            "requested_levels": levels,
            "levels": level_results,
            "repro_command": shlex.join(repro_parts),
            "overall_status": "passed" if overall_passed else "failed",
        }

        report_sha = write_json_clean(report_path, report, resolved.top)
        report_rel = _safe_rel(report_path)

        if binding_errors:
            raise EquivalenceError(
                "Manifest binding check failed (re-run build commands before verifying):\n  - "
                + "\n  - ".join(binding_errors)
                + f"\n  report: {report_rel}"
            )

        if not gate_ok_or_dev:
            raise EquivalenceError(
                "Formal acceptance gate failed (pass --allow-dev for non-formal local check):\n  - "
                + "\n  - ".join(gate_violations)
                + f"\n  report: {report_rel}"
            )

        if not levels_passed:
            failed_lvls = [k for k, v in level_results.items() if v["status"] != "passed"]
            details = []
            for k in failed_lvls:
                fd = level_results[k].get("first_diff")
                details.append(f"{k}: {fd}")
            raise EquivalenceError(
                f"Equivalence check failed for {', '.join(failed_lvls)}:\n  - "
                + "\n  - ".join(details)
                + f"\n  report: {report_rel}"
            )

        return {
            "report_path": report_rel,
            "report_sha256": report_sha,
            "report": report,
        }
