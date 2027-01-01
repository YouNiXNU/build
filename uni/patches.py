# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Patch series validation, isolated kernel source preparation, cache invalidation, and L2 digest."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .discovery import atomic_write_text, ensure_within_workspace, rel_posix, sha256_file
from .errors import PatchError
from .git_info import (
    build_isolated_git_env,
    collect_tool_versions,
    compute_worktree_content_fingerprint,
    get_subprocess_timeout,
)
from .schema import load_toml_file, validate_patch_series

L2_ALGORITHM = "uni-l2-v1"


@dataclass(frozen=True)
class ResolvedPatch:
    scope: str
    series_rel_path: str
    file: str
    rel_path: str
    abs_path: Path
    sha256: str
    reason: str
    owner: str
    review_when: str
    origin: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "series_path": self.series_rel_path,
            "file": self.file,
            "path": self.rel_path,
            "sha256": self.sha256,
            "reason": self.reason,
            "owner": self.owner,
            "review_when": self.review_when,
            "origin": self.origin,
        }


def _resolve_legacy_text_series(
    *,
    top: Path,
    series_path: Path,
    scope: str,
) -> list[ResolvedPatch]:
    """Read a legacy plain-text line-by-line patch series (strictly soc/os read-only repos only)."""
    if scope not in ("soc", "os"):
        raise PatchError(
            f"Plain-text patch series is forbidden for '{scope}' scope; use declarative 'series.toml'"
        )
    series_rel = rel_posix(series_path, top)
    series_dir = ensure_within_workspace(series_path.parent, top, series_rel)
    top_res = top.resolve()
    seen_files: set[str] = set()
    resolved: list[ResolvedPatch] = []

    for lineno, raw_line in enumerate(series_path.read_text(encoding="utf-8").splitlines(), 1):
        entry = raw_line.strip()
        if not entry or entry.startswith("#"):
            continue
        if entry.startswith("/") or entry.startswith("~") or "\\" in entry or any(p in (".", "..") for p in entry.split("/")):
            raise PatchError(
                f"{series_rel}:{lineno}: patch path must be a clean relative path: '{entry}'"
            )
        if entry in seen_files:
            raise PatchError(f"{series_rel}:{lineno}: duplicate patch entry '{entry}'")
        seen_files.add(entry)

        patch_abs = (series_dir / entry).resolve()
        try:
            patch_abs.relative_to(top_res)
        except ValueError as exc:
            raise PatchError(
                f"{series_rel}:{lineno}: patch '{entry}' escapes workspace"
            ) from exc
        if not patch_abs.is_file():
            raise PatchError(
                f"{series_rel}:{lineno}: declared patch file missing: '{entry}'"
            )
        digest = sha256_file(patch_abs)
        resolved.append(
            ResolvedPatch(
                scope=scope,
                series_rel_path=series_rel,
                file=entry,
                rel_path=rel_posix(patch_abs, top),
                abs_path=patch_abs,
                sha256=digest,
                reason=f"Declared in legacy {scope} series",
                owner=f"{scope}-maintainers",
                review_when="Re-evaluate during upstream common-kernel migration",
                origin=series_rel,
            )
        )
    return resolved


def resolve_patch_series(
    *,
    top: Path,
    series_path: Path,
    scope: str,
    expected_target_id: str,
    expected_xnu: str,
) -> list[ResolvedPatch]:
    """Load, header-validate, and verify all patches declared in a series.toml (or soc/os legacy series)."""
    series_rel = rel_posix(series_path, top)
    if not series_path.is_file():
        raise PatchError(f"Declared {scope} patch series not found: '{series_rel}'")

    # Enforce workspace containment on series_path itself (blocks symlink escapes!)
    try:
        series_resolved = ensure_within_workspace(series_path, top, series_rel)
    except Exception as exc:
        raise PatchError(f"{series_rel}: patch series path escapes workspace") from exc

    if series_path.suffix != ".toml":
        return _resolve_legacy_text_series(top=top, series_path=series_resolved, scope=scope)

    raw = load_toml_file(series_resolved, series_rel)
    parsed = validate_patch_series(raw, series_rel, scope=scope)

    actual_target = parsed[scope]
    if actual_target != expected_target_id:
        raise PatchError(
            f"{series_rel}: header '{scope}' mismatch: expected '{expected_target_id}', got '{actual_target}'"
        )
    if parsed["xnu"] != expected_xnu:
        raise PatchError(
            f"{series_rel}: header 'xnu' mismatch: expected '{expected_xnu}', got '{parsed['xnu']}'"
        )

    top_res = top.resolve()
    default_root = (
        (top / parsed["patch_root"]).resolve()
        if parsed["patch_root"]
        else series_resolved.parent.resolve()
    )
    try:
        default_root.relative_to(top_res)
    except ValueError as exc:
        raise PatchError(f"{series_rel}: patch_root escapes workspace") from exc

    seen_abs: set[Path] = set()
    resolved: list[ResolvedPatch] = []

    for entry in parsed["patches"]:
        rel_file = entry["file"]
        entry_root = (
            (top / entry["root"]).resolve() if entry.get("root") else default_root
        )
        try:
            entry_root.relative_to(top_res)
        except ValueError as exc:
            raise PatchError(f"{series_rel}: patch root escapes workspace") from exc

        patch_abs = (entry_root / rel_file).resolve()
        try:
            patch_abs.relative_to(entry_root)
            patch_abs.relative_to(top_res)
        except ValueError as exc:
            raise PatchError(
                f"{series_rel}: patch '{rel_file}' escapes patch root or workspace"
            ) from exc

        if patch_abs in seen_abs:
            raise PatchError(f"{series_rel}: duplicate patch entry '{rel_file}'")
        seen_abs.add(patch_abs)

        if not patch_abs.is_file():
            raise PatchError(
                f"{series_rel}: declared patch file missing: '{rel_file}'"
            )

        digest = sha256_file(patch_abs)
        if entry["declared_sha256"] and entry["declared_sha256"] != digest:
            raise PatchError(
                f"{series_rel}: sha256 mismatch for '{rel_file}': "
                f"expected {entry['declared_sha256']}, got {digest}"
            )

        resolved.append(
            ResolvedPatch(
                scope=scope,
                series_rel_path=series_rel,
                file=rel_file,
                rel_path=rel_posix(patch_abs, top),
                abs_path=patch_abs,
                sha256=digest,
                reason=entry["reason"],
                owner=entry["owner"],
                review_when=entry["review_when"],
                origin=entry["origin"],
            )
        )

    return resolved


def _strip_nested_git_entries(root: Path) -> None:
    """Remove any nested .git files or directories recursively inside an isolated copy."""
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur = Path(dirpath)
        if ".git" in dirnames:
            target = cur / ".git"
            if target.is_symlink() or target.is_file():
                target.unlink()
            else:
                shutil.rmtree(target)
            dirnames.remove(".git")
        if ".git" in filenames:
            (cur / ".git").unlink()


def copy_isolated_tree(source_dir: Path, dest_dir: Path) -> str:
    """Create a real isolated writable copy excluding all .git entries.

    Uses APFS clonefile (cp -cR) on Darwin and cp -a --reflink=auto on Linux,
    falling back cleanly to shutil.copytree when unavailable.
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    cp_bin = shutil.which("cp")
    if cp_bin:
        entries = sorted(p for p in source_dir.iterdir() if p.name != ".git")
        if not entries:
            return "cp_clonefile_empty" if sys.platform == "darwin" else "cp_reflink_empty"
        if sys.platform == "darwin":
            cmd = [cp_bin, "-cRp", *[str(e) for e in entries], str(dest_dir)]
            method = "cp_clonefile"
        else:
            cmd = [cp_bin, "-a", "--reflink=auto", *[str(e) for e in entries], str(dest_dir)]
            method = "cp_reflink_auto"
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=get_subprocess_timeout(),
            check=False,
        )
        if proc.returncode == 0:
            _strip_nested_git_entries(dest_dir)
            return method
        shutil.rmtree(dest_dir, ignore_errors=True)

    def _ignore_git(_directory: str, names: list[str]) -> set[str]:
        return {".git"} if ".git" in names else set()

    shutil.copytree(source_dir, dest_dir, symlinks=True, ignore=_ignore_git)
    return "python_copytree"


def _copy_isolated_tree(source_dir: Path, dest_dir: Path) -> str:
    return copy_isolated_tree(source_dir, dest_dir)


def validate_tree_symlinks_within_workspace(root_dir: Path, top: Path, label: str) -> None:
    """Reject any non-.git nested symlink inside root_dir whose target escapes workspace root."""
    top_res = top.resolve()
    for dirpath, dirnames, filenames in os.walk(root_dir, topdown=True, followlinks=False):
        if ".git" in dirnames:
            dirnames.remove(".git")
        cur = Path(dirpath)
        for name in (*dirnames, *filenames):
            if name == ".git":
                continue
            entry = cur / name
            if entry.is_symlink():
                resolved = entry.resolve()
                try:
                    resolved.relative_to(top_res)
                except ValueError as exc:
                    rel_entry = entry.relative_to(root_dir).as_posix()
                    raise PatchError(
                        f"Nested symlink '{rel_entry}' in {label} escapes workspace root"
                    ) from exc


def copy_cow_tree(
    source_dir: Path,
    dest_dir: Path,
    *,
    workspace_top: Path | None = None,
    label: str = "cow_dir",
) -> str:
    """Create a writable CoW copy of source_dir excluding all .git entries.

    Validates non-.git nested symlinks against workspace_top (when provided) before
    and after copying, and removes any .git entries so disposable copies cannot
    carry dangling git-repo symlinks or mutate .repo/projects metadata.
    """
    if workspace_top is not None:
        validate_tree_symlinks_within_workspace(source_dir, workspace_top, label)
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    if dest_dir.exists() or dest_dir.is_symlink():
        if dest_dir.is_symlink() or dest_dir.is_file():
            dest_dir.unlink()
        else:
            shutil.rmtree(dest_dir)
    method = copy_isolated_tree(source_dir, dest_dir)
    if workspace_top is not None:
        try:
            validate_tree_symlinks_within_workspace(dest_dir, workspace_top, label)
        except PatchError:
            shutil.rmtree(dest_dir, ignore_errors=True)
            raise
    return method


def _apply_patch_file(
    dest_dir: Path,
    patch_abs: Path,
    empty_home: Path,
    *,
    check: bool = False,
    reverse: bool = False,
) -> tuple[int, str]:
    """Apply a single patch file strictly inside dest_dir with full Git config/env isolation."""
    git_bin = shutil.which("git")
    patch_bin = shutil.which("patch")
    timeout = get_subprocess_timeout()

    if git_bin:
        env = build_isolated_git_env(empty_home, ceiling_dir=dest_dir.parent)
        try:
            proc = subprocess.run(
                [
                    git_bin,
                    "-c",
                    "core.autocrlf=false",
                    "-c",
                    "core.eol=lf",
                    "-c",
                    "core.fileMode=true",
                    "-c",
                    "core.symlinks=true",
                    "-c",
                    "apply.ignorewhitespace=no",
                    "apply",
                    *(["--reverse"] if reverse else []),
                    *(["--check"] if check else []),
                    "--whitespace=nowarn",
                    str(patch_abs),
                ],
                cwd=str(dest_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return 124, f"git apply timed out after {timeout}s"
        if proc.returncode == 0:
            return 0, ""
        return proc.returncode, (proc.stderr or proc.stdout or "").strip()

    if patch_bin:
        patch_env = os.environ.copy()
        patch_env["LC_ALL"] = "C"
        patch_env["HOME"] = str(empty_home)
        try:
            proc = subprocess.run(
                [
                    patch_bin,
                    "-p1",
                    "--batch",
                    "--reverse" if reverse else "--forward",
                    *(["--dry-run", "--silent"] if check else []),
                    "--input",
                    str(patch_abs),
                ],
                cwd=str(dest_dir),
                env=patch_env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return 124, f"patch timed out after {timeout}s"
        return proc.returncode, (proc.stderr or proc.stdout or "").strip()

    return 127, "Neither 'git' nor 'patch' is available in PATH to apply patches"


def compute_kernel_prep_fingerprint(
    *,
    top: Path,
    source_dir: Path,
    patches: list[ResolvedPatch],
    canonical_target: str,
    effective_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute canonical input fingerprint for cache invalidation without touching mtimes."""
    source_fp = compute_worktree_content_fingerprint(source_dir)
    tools = collect_tool_versions(top)
    cap_path = top / "build" / "capabilities.toml"
    cap_sha = sha256_file(cap_path) if cap_path.is_file() else None

    k_cfg = (effective_config or {}).get("kernel") or {}
    payload = {
        "schema_version": 1,
        "algorithm": L2_ALGORITHM,
        "canonical_target": canonical_target,
        "source_path": rel_posix(source_dir, top),
        "source_fingerprint": source_fp,
        "git_version": tools.get("git"),
        "capabilities_sha256": cap_sha,
        "kernel_configuration": k_cfg.get("configuration"),
        "defconfig_sha256": k_cfg.get("defconfig_sha256"),
        "config_fragments_sha256": k_cfg.get("config_fragments_sha256", []),
        "text_fixups": k_cfg.get("text_fixups", []),
        "patches": [
            {"scope": p.scope, "path": p.rel_path, "sha256": p.sha256}
            for p in patches
        ],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return {
        "fingerprint_sha256": hashlib.sha256(raw).hexdigest(),
        "inputs": payload,
    }


def prepare_isolated_kernel_source(
    *,
    top: Path,
    source_dir: Path,
    dest_dir: Path,
    patches: list[ResolvedPatch],
    target_name: str,
    effective_config: dict[str, Any] | None = None,
    obj_dir: Path | None = None,
) -> dict[str, Any]:
    """Create/reuse an isolated writable copy of kernel source and apply patches in exact order."""
    if not source_dir.is_dir():
        raise PatchError(
            f"Kernel source directory does not exist: '{rel_posix(source_dir, top)}'"
        )
    ensure_within_workspace(source_dir, top, "kernel.source_path")

    fp_info = compute_kernel_prep_fingerprint(
        top=top,
        source_dir=source_dir,
        patches=patches,
        canonical_target=target_name,
        effective_config=effective_config,
    )
    stamp_path = dest_dir.parent / ".prep-fingerprint.json"

    # Cache hit check WITH live digest verification (tampered kernel/src invalidates cache!)
    if dest_dir.is_dir() and not dest_dir.is_symlink() and stamp_path.is_file():
        try:
            cached = json.loads(stamp_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            cached = None
        if (
            isinstance(cached, dict)
            and cached.get("fingerprint_sha256") == fp_info["fingerprint_sha256"]
            and isinstance(cached.get("source_tree_sha256"), str)
        ):
            live_digest = compute_source_tree_digest(dest_dir)
            if (
                live_digest["sha256"] == cached["source_tree_sha256"]
                and live_digest["entry_count"] == cached.get("entry_count")
            ):
                return {
                    "algorithm": L2_ALGORITHM,
                    "dest_rel_path": rel_posix(dest_dir, top),
                    "copy_method": cached.get("copy_method", "cached"),
                    "cache_hit": True,
                    "fingerprint_sha256": fp_info["fingerprint_sha256"],
                    "applied_patches": cached.get("applied_patches", []),
                    "source_tree_sha256": cached["source_tree_sha256"],
                    "entry_count": cached["entry_count"],
                    "file_count": cached.get("file_count", live_digest["file_count"]),
                    "dir_count": cached.get("dir_count", live_digest["dir_count"]),
                    "symlink_count": cached.get("symlink_count", live_digest["symlink_count"]),
                    "includes_restored_headers": False,
                }

    # Cache miss or tampered tree: invalidate affected target source & build cache cleanly
    if stamp_path.is_symlink() or stamp_path.exists():
        stamp_path.unlink()
    if dest_dir.is_symlink():
        dest_dir.unlink()
    elif dest_dir.exists():
        shutil.rmtree(dest_dir)
    if obj_dir is not None and (obj_dir.is_symlink() or obj_dir.exists()):
        if obj_dir.is_symlink() or obj_dir.is_file():
            obj_dir.unlink()
        else:
            shutil.rmtree(obj_dir)
    dest_dir.parent.mkdir(parents=True, exist_ok=True)

    copy_method = _copy_isolated_tree(source_dir, dest_dir)

    applied: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="uni-git-home-") as empty_home_str:
        empty_home = Path(empty_home_str)
        for idx, p in enumerate(patches, 1):
            rc, detail = _apply_patch_file(dest_dir, p.abs_path, empty_home)
            if rc != 0:
                shutil.rmtree(dest_dir, ignore_errors=True)
                if stamp_path.exists():
                    stamp_path.unlink()
                raise PatchError(
                    f"Patch conflict for target '{target_name}' at patch #{idx} "
                    f"({p.scope}: '{p.rel_path}'): {detail}"
                )
            applied.append(
                {
                    "order": idx,
                    "scope": p.scope,
                    "path": p.rel_path,
                    "sha256": p.sha256,
                }
            )

    tree_digest = compute_source_tree_digest(dest_dir)
    result = {
        "algorithm": L2_ALGORITHM,
        "dest_rel_path": rel_posix(dest_dir, top),
        "copy_method": copy_method,
        "cache_hit": False,
        "fingerprint_sha256": fp_info["fingerprint_sha256"],
        "applied_patches": applied,
        "source_tree_sha256": tree_digest["sha256"],
        "entry_count": tree_digest["entry_count"],
        "file_count": tree_digest["file_count"],
        "dir_count": tree_digest["dir_count"],
        "symlink_count": tree_digest["symlink_count"],
        "includes_restored_headers": False,
    }
    atomic_write_text(stamp_path, json.dumps(result, indent=2, allow_nan=False) + "\n")
    return result


def compute_source_tree_digest(root: Path) -> dict[str, Any]:
    """L2 canonical digest (uni-l2-v1): relative path, type, exec bit (0o111), sha256 or symlink target, excluding .git."""
    hasher = hashlib.sha256()
    count = 0
    file_count = 0
    dir_count = 0
    symlink_count = 0

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        filenames = sorted(f for f in filenames if f != ".git")
        cur_dir = Path(dirpath)

        for name in dirnames:
            full = cur_dir / name
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                target = os.readlink(full)
                hasher.update(f"L\t{rel}\t{target}\n".encode("utf-8"))
                symlink_count += 1
            else:
                hasher.update(f"D\t{rel}\n".encode("utf-8"))
                dir_count += 1
            count += 1

        for name in filenames:
            full = cur_dir / name
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                target = os.readlink(full)
                hasher.update(f"L\t{rel}\t{target}\n".encode("utf-8"))
                symlink_count += 1
            else:
                mode = full.stat().st_mode
                is_exec = "1" if (mode & 0o111) else "0"
                fsha = sha256_file(full)
                hasher.update(f"F\t{rel}\t{is_exec}\t{fsha}\n".encode("utf-8"))
                file_count += 1
            count += 1

    return {
        "algorithm": L2_ALGORITHM,
        "sha256": hasher.hexdigest(),
        "entry_count": count,
        "file_count": file_count,
        "dir_count": dir_count,
        "symlink_count": symlink_count,
    }
