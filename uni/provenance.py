# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Atomic writers and live provenance builders for manifests and reports."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .discovery import atomic_write_text, rel_posix, sha256_file
from .errors import UniError
from .git_info import collect_tool_versions, find_enclosing_git_repo, inspect_workspace_repos
from .resolver import ResolvedTarget


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def assert_hygiene(serialized: str, top: Path) -> None:
    """Guarantee ZERO host absolute paths or local username home path segments leak into manifests."""
    forbidden_tokens: list[str] = [str(top.resolve())]
    try:
        home_str = str(Path.home().resolve())
        if len(home_str) > 1:
            forbidden_tokens.append(home_str)
    except RuntimeError:
        pass

    user = os.environ.get("USER") or os.environ.get("LOGNAME") or ""
    if len(user) >= 3:
        try:
            home_parent = Path.home().resolve().parent.as_posix()
            if home_parent and home_parent != "/":
                forbidden_tokens.append(f"{home_parent}/{user}/")
        except RuntimeError:
            pass

    for token in forbidden_tokens:
        if token and token in serialized:
            raise UniError(
                "Manifest hygiene check failed: detected host-specific path or username in output"
            )


def write_json_clean(path: Path, payload: dict[str, Any], top: Path) -> str:
    text = json.dumps(payload, indent=2, sort_keys=False, allow_nan=False) + "\n"
    assert_hygiene(text, top)
    atomic_write_text(path, text)
    return sha256_file(path)


def _is_unmanifested_profile_file(rel_path: str, top: Path, manifest_repo_paths: set[str]) -> bool:
    """Return True if a profile/variant lives under root `profiles/` outside any manifested repo."""
    if not rel_path.startswith("profiles/"):
        return False
    enclosing = find_enclosing_git_repo(top / rel_path, top)
    if enclosing is None:
        return True
    return enclosing not in manifest_repo_paths


def build_provenance_payload(
    resolved: ResolvedTarget,
    *,
    unique_chip_id_override: str | None = None,
) -> dict[str, Any]:
    """Inspect live workspace state and build the provenance.json payload."""
    manifest_info, repos = inspect_workspace_repos(
        resolved.top, extra_participating_paths=list(resolved.participating_paths)
    )
    tools = collect_tool_versions(resolved.top)
    manifest_repo_paths = {r["path"] for r in repos if r.get("from_manifest")}

    local_overrides: list[dict[str, str]] = []
    if resolved.variant_namespace == "local":
        local_overrides.append(
            {
                "kind": "local_variant",
                "id": resolved.canonical_variant,
                "path": resolved.variant_chain[-1].rel_path,
            }
        )
    if resolved.release_policy_info.is_override:
        local_overrides.append(
            {
                "kind": "env_release_policy",
                "id": "UNI_RELEASE_POLICY",
                "path": resolved.release_policy_info.source,
            }
        )
    if resolved.os_profiles_env_override:
        local_overrides.append(
            {
                "kind": "env_os_profile_dirs",
                "id": "UNI_OS_PROFILE_DIRS",
                "path": resolved.os_profile.rel_path,
            }
        )
    if resolved.global_variants_env_override:
        local_overrides.append(
            {
                "kind": "env_global_variant_dirs",
                "id": "UNI_GLOBAL_VARIANT_DIRS",
                "path": resolved.variant_chain[0].rel_path,
            }
        )
    if unique_chip_id_override or os.environ.get("UNI_ADT_UNIQUE_CHIP_ID"):
        local_overrides.append(
            {
                "kind": "adt_unique_chip_id_override",
                "id": "UNI_ADT_UNIQUE_CHIP_ID" if not unique_chip_id_override else "--unique-chip-id",
                "path": "dtb.unique_chip_id",
            }
        )
    for env_key, kind, field_ref in (
        ("UNI_KERNELCACHE", "env_kernelcache_override", "kernel.prelink.kernelcache"),
        ("UNIXNU_KERNELCACHE", "env_kernelcache_override", "kernel.prelink.kernelcache"),
        ("UNI_IPSW", "env_ipsw_override", "kernel.legacy_adapter.ipsw.url"),
        ("UNIXNU_IPSW", "env_ipsw_override", "kernel.legacy_adapter.ipsw.url"),
        ("UNI_LEGACY_ADAPTER_DRY_RUN", "env_legacy_adapter_dry_run", "kernel.legacy_adapter.dry_run"),
    ):
        val = os.environ.get(env_key)
        if val and (env_key != "UNI_LEGACY_ADAPTER_DRY_RUN" or val.strip() == "1"):
            local_overrides.append(
                {
                    "kind": kind,
                    "id": env_key,
                    "path": field_ref,
                }
            )

    # Flag unmanifested/untracked workspace-root `profiles/` OS profiles or variants
    if _is_unmanifested_profile_file(resolved.os_profile.rel_path, resolved.top, manifest_repo_paths):
        local_overrides.append(
            {
                "kind": "unmanifested_os_profile",
                "id": resolved.os_profile.os_id,
                "path": resolved.os_profile.rel_path,
            }
        )
    for dv in resolved.variant_chain:
        if dv.namespace != "local" and _is_unmanifested_profile_file(dv.rel_path, resolved.top, manifest_repo_paths):
            local_overrides.append(
                {
                    "kind": "unmanifested_variant",
                    "id": dv.canonical_id,
                    "path": dv.rel_path,
                }
            )

    manifest_overrides = manifest_info.get("manifest_overrides") or []
    has_manifest_overrides = bool(manifest_overrides)

    all_manifest_repos_present = all(
        r["present"] for r in repos if r.get("from_manifest")
    )
    workspace_clean = (
        (not manifest_info["dirty"])
        and all_manifest_repos_present
        and all((not r["dirty"]) for r in repos if r["present"])
    )
    pins_matched = (
        bool(repos)
        and all_manifest_repos_present
        and all(r["present"] and r["commit_matches_expected"] is True for r in repos)
    )
    has_local_overrides = bool(local_overrides)

    return {
        "schema_version": 1,
        "generated_at_utc": _utc_now_iso(),
        "target": {
            "requested": resolved.requested_target,
            "canonical": resolved.canonical_target,
            "product": resolved.product_name,
            "release": resolved.release_id,
            "variant": resolved.canonical_variant,
            "out_dir": resolved.out_dir_rel,
        },
        "manifest": manifest_info,
        "repositories": repos,
        "variant": {
            "requested": resolved.requested_target.split("-", 2)[2],
            "canonical": resolved.canonical_variant,
            "namespace": resolved.variant_namespace,
            "name": resolved.variant_name,
            "inheritance_chain": [
                {
                    "id": v.canonical_id,
                    "path": v.rel_path,
                    "sha256": v.sha256,
                }
                for v in resolved.variant_chain
            ],
            "release_eligible": resolved.release_eligible,
            "release_policy_source": resolved.release_policy_info.source,
            "release_policy_reason": resolved.release_policy_reason,
        },
        "local_overrides": local_overrides,
        "acceptance_checks": {
            "workspace_clean": workspace_clean,
            "pins_matched": pins_matched,
            "all_manifest_repos_present": all_manifest_repos_present,
            "has_local_overrides": has_local_overrides,
            "has_manifest_overrides": has_manifest_overrides,
            "formal_acceptance_eligible": (
                workspace_clean
                and pins_matched
                and all_manifest_repos_present
                and (not has_local_overrides)
                and (not has_manifest_overrides)
            ),
        },
        "tools": tools,
    }


def write_resolution_manifests(
    resolved: ResolvedTarget,
    *,
    unique_chip_id_override: str | None = None,
) -> dict[str, dict[str, str]]:
    """Write provenance.json and effective-config.json atomically under <out_dir>/manifests/."""
    manifests_dir = resolved.out_dir_abs / "manifests"
    manifests_dir.mkdir(parents=True, exist_ok=True)

    provenance = build_provenance_payload(
        resolved, unique_chip_id_override=unique_chip_id_override
    )

    prov_path = manifests_dir / "provenance.json"
    eff_path = manifests_dir / "effective-config.json"

    prov_sha = write_json_clean(prov_path, provenance, resolved.top)
    eff_sha = write_json_clean(eff_path, resolved.effective_config, resolved.top)

    return {
        "provenance": {"path": rel_posix(prov_path, resolved.top), "sha256": prov_sha},
        "effective_config": {"path": rel_posix(eff_path, resolved.top), "sha256": eff_sha},
    }


def write_artifact_manifest(
    resolved: ResolvedTarget,
    *,
    manifest_refs: dict[str, dict[str, str]],
    task: str,
    status: str,
    artifacts: list[dict[str, Any]],
    missing_prerequisites: list[str] | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Atomically write or update <out_dir>/manifests/artifact-manifest.json for the current target."""
    art_path = resolved.out_dir_abs / "manifests" / "artifact-manifest.json"
    tasks_record: dict[str, Any] = {}
    if art_path.is_file():
        try:
            existing = json.loads(art_path.read_text(encoding="utf-8"))
            if (
                existing.get("target") == resolved.canonical_target
                and existing.get("effective_config", {}).get("sha256")
                == manifest_refs["effective_config"]["sha256"]
                and isinstance(existing.get("tasks"), dict)
            ):
                tasks_record = existing["tasks"]
        except (OSError, json.JSONDecodeError):
            tasks_record = {}

    tasks_record[task] = {
        "status": status,
        "updated_at_utc": _utc_now_iso(),
        "artifacts": artifacts,
        "missing_prerequisites": missing_prerequisites or [],
        "details": details or {},
    }

    payload: dict[str, Any] = {
        "schema_version": 1,
        "target": resolved.canonical_target,
        "out_dir": resolved.out_dir_rel,
        "provenance": manifest_refs["provenance"],
        "effective_config": manifest_refs["effective_config"],
        "tasks": tasks_record,
    }
    sha = write_json_clean(art_path, payload, resolved.top)
    return {"path": rel_posix(art_path, resolved.top), "sha256": sha}
