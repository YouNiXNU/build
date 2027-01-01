# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Apply YouNiXNU-owned patches onto disposable legacy-tree copies of external/unixnu."""

from __future__ import annotations

import re
import shutil
import tempfile
from pathlib import Path

from .errors import BuildExecutionError
from .patches import _apply_patch_file

_PATCH_ROOT = Path(__file__).resolve().parents[1] / "patches" / "unixnu"
_DIFF_TARGET_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$", re.MULTILINE)


def _patch_targets(patch_abs: Path) -> list[str]:
    text = patch_abs.read_text(encoding="utf-8")
    return [m.group(2) for m in _DIFF_TARGET_RE.finditer(text)]


def _apply_patch_dir(target_dir: Path, subdir: str) -> list[str]:
    """Apply ordered built-in patches strictly inside a disposable, non-git directory."""
    if not target_dir.is_dir() or target_dir.is_symlink():
        raise BuildExecutionError(
            f"Built-in unixnu patch target '{target_dir}' must be a real directory (not a symlink)"
        )
    if (target_dir / ".git").exists() or (target_dir / ".git").is_symlink():
        raise BuildExecutionError(
            f"Refusing to apply built-in unixnu patches inside a git worktree: '{target_dir}'"
        )
    patch_dir = _PATCH_ROOT / subdir
    if not patch_dir.is_dir():
        return []
    patch_files = sorted(patch_dir.glob("*.patch"))
    if not patch_files:
        return []

    applied: list[str] = []
    with tempfile.TemporaryDirectory(prefix="uni-builtin-patch-") as empty_home:
        empty_home_p = Path(empty_home)
        for patch_abs in patch_files:
            targets = _patch_targets(patch_abs)
            if not targets or any(not (target_dir / rel).is_file() for rel in targets):
                continue
            rev_rc, _ = _apply_patch_file(
                target_dir, patch_abs, empty_home_p, check=True, reverse=True
            )
            if rev_rc == 0:
                continue
            chk_rc, chk_err = _apply_patch_file(
                target_dir, patch_abs, empty_home_p, check=True
            )
            if chk_rc != 0:
                raise BuildExecutionError(
                    f"Built-in patch '{subdir}/{patch_abs.name}' failed to apply to "
                    f"'{target_dir}' (exit {chk_rc}): {chk_err}"
                )
            rc, err = _apply_patch_file(target_dir, patch_abs, empty_home_p)
            if rc != 0:
                raise BuildExecutionError(
                    f"Built-in patch '{subdir}/{patch_abs.name}' failed during apply "
                    f"(exit {rc}): {err}"
                )
            applied.append(patch_abs.name)
    return applied


def apply_builtin_unixnu_scripts_patches(scripts_dir: Path) -> list[str]:
    """Apply YouNiXNU built-in patches to a copied legacy-tree/scripts directory."""
    return _apply_patch_dir(scripts_dir, "scripts")


def apply_builtin_unixnu_package_patches(package_dir: Path) -> list[str]:
    """Apply YouNiXNU built-in patches to a CoW-copied legacy-tree/package directory."""
    return _apply_patch_dir(package_dir, "package")


def prepare_patched_adt_pipeline(pipeline_dir: Path, tmp_root: Path) -> Path:
    """Copy pipeline_dir/unixnu into tmp_root and apply built-in scripts patches."""
    src_pkg = pipeline_dir / "unixnu"
    if not src_pkg.is_dir():
        return pipeline_dir
    dst_pkg = tmp_root / "unixnu"
    shutil.copytree(src_pkg, dst_pkg, symlinks=True)
    apply_builtin_unixnu_scripts_patches(tmp_root)
    return tmp_root
