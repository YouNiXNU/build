# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Unit tests for built-in YouNiXNU unixnu overlay patches."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from uni.errors import BuildExecutionError
from uni.legacy_builtin_patches import (
    apply_builtin_unixnu_package_patches,
    apply_builtin_unixnu_scripts_patches,
    prepare_patched_adt_pipeline,
)


class LegacyBuiltinPatchesTests(unittest.TestCase):
    def test_missing_targets_are_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "scripts"
            d.mkdir()
            (d / "dummy.py").write_text("pass\n", encoding="utf-8")
            self.assertEqual(apply_builtin_unixnu_scripts_patches(d), [])

    def test_refuses_symlink_and_git_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real"
            real.mkdir()
            link = root / "link"
            link.symlink_to(real)
            with self.assertRaises(BuildExecutionError):
                apply_builtin_unixnu_scripts_patches(link)

            git_dir = root / "repo"
            (git_dir / ".git").mkdir(parents=True)
            with self.assertRaises(BuildExecutionError):
                apply_builtin_unixnu_package_patches(git_dir)

    def test_conflict_raises_clear_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "scripts" / "unixnu"
            d.mkdir(parents=True)
            (d / "cli.py").write_text("diverged\n", encoding="utf-8")
            (d / "config.py").write_text("diverged\n", encoding="utf-8")
            with self.assertRaisesRegex(BuildExecutionError, "0001-grub-boot-menu-theme.patch"):
                apply_builtin_unixnu_scripts_patches(d.parent)

    def test_prepare_adt_pipeline_without_devicetree_returns_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pipe = Path(tmp) / "pipe"
            pipe.mkdir()
            out = Path(tmp) / "out"
            out.mkdir()
            self.assertEqual(prepare_patched_adt_pipeline(pipe, out), pipe)


if __name__ == "__main__":
    unittest.main()
