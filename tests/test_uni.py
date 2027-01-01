# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Self-contained unit and regression tests for the YouNiXNU build system (Python 3.11+ stdlib only)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import plistlib
import pty
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

BUILD_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(BUILD_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(BUILD_REPO_ROOT))

from uni.adt import parse_adt  # noqa: E402
from uni.build_cmds import (  # noqa: E402
    _check_tool_in_path,
    get_build_var,
    run_clean,
    run_dtb,
    run_kernel,
    run_kernel_prep,
    run_nothing,
    run_package,
    run_userdata,
)
from uni.cli import main as cli_main  # noqa: E402
from uni.discovery import load_capabilities  # noqa: E402
from uni.equivalence import run_verify_equivalence  # noqa: E402
from uni.errors import (  # noqa: E402
    BuildExecutionError,
    CapabilityError,
    DiscoveryError,
    EquivalenceError,
    PatchError,
    PolicyError,
    SchemaError,
    TargetSyntaxError,
    UniError,
    VariantError,
)
from uni.git_info import compute_worktree_content_fingerprint, inspect_workspace_repos  # noqa: E402
from uni.legacy_kernel import (  # noqa: E402
    _build_legacy_env,
    _check_linux_toolchain_prereq,
    parse_kconfig_file,
    resolve_jobs,
    run_legacy_adapter,
)
from uni.legacy_package import (  # noqa: E402
    _build_package_env,
    _patch_board_toml_kernel_args,
    _patch_board_toml_payload_timeout,
    _prepare_uefi_clang_bin,
    _strip_firmware_submodules_in_board_toml,
    extract_secret_variants,
    parse_ram_targets,
    redact_secrets,
    run_legacy_package_build,
    validate_user_stdin_json,
)
from uni.legacy_userdata import (  # noqa: E402
    compute_partition_budget,
    generate_and_verify_vroot_hashes,
    parse_manifest_header,
)
from uni.patches import copy_cow_tree  # noqa: E402
from uni.log import (  # noqa: E402
    BLUE,
    GREEN,
    ORANGE_256,
    RED,
    YELLOW,
    Logger,
    colorize_subprocess_line,
    extract_failure_block,
    format_duration,
    rotate_logs,
    strip_ansi,
    supports_color,
)
from uni.macho import (  # noqa: E402
    LC_SEGMENT_64,
    LC_SYMTAB,
    MH_FILESET,
    MH_MAGIC_64,
    compare_macho_64,
    parse_macho_64,
)
from uni.patches import compute_source_tree_digest, copy_isolated_tree  # noqa: E402
from uni.resolver import _default_required_tools, parse_target_string, resolve_target  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test User",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test User",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
    )
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_commit(repo_dir: Path) -> str:
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "commit", "-m", "init")
    return _git(repo_dir, "rev-parse", "HEAD")


def _adt_node(name: str, props: list[tuple[str, bytes]] = (), children: list[bytes] = ()) -> bytes:
    all_props = [("name", name.encode() + b"\x00"), *props]
    out = struct.pack("<II", len(all_props), len(children))
    for k, v in all_props:
        out += struct.pack("<32sI", k.encode(), len(v))
        out += v + bytes(-len(v) % 4)
    return out + b"".join(children)


_MOCK_DEVICETREE_PY = '''"""Minimal synthetic devicetree module for subprocess boundary testing."""
import os
import struct
from pathlib import Path


def _node(name, props=(), children=()):
    all_props = [("name", name.encode() + b"\\0"), *props]
    out = struct.pack("<II", len(all_props), len(children))
    for k, v in all_props:
        out += struct.pack("<32sI", k.encode(), len(v))
        out += v + bytes(-len(v) % 4)
    return out + b"".join(children)


def generate(dtb, config, *, unique_chip_id=None, data=False, trust=False, addon=False, root_policies=False):
    dtb_bytes = Path(dtb).read_bytes()
    assert dtb_bytes[:4] == b"\\xd0\\x0d\\xfe\\xed"
    chosen_props = [
        ("random-seed", os.urandom(32)),
        ("dram-size", struct.pack("<Q", int(str(config.get("payload", {}).get("dram_size", "0x10000000")), 0))),
        ("zero-pad", bytes(16)),
    ]
    if unique_chip_id:
        chosen_props.append(("unique-chip-id", struct.pack("<Q", int(str(unique_chip_id), 16))))
    if config.get("payload", {}).get("text_fixups"):
        chosen_props.append(
            ("text-fixups", b"".join(s.encode() + b"\\0" for s in config["payload"]["text_fixups"]))
        )
    chosen = _node("chosen", chosen_props, [_node("memory-map")])
    cpus = _node("cpus", [], [_node("cpu0", [("state", b"running\\0")])])
    return _node("device-tree", [("model", b"SYNTH_BOARD\\0")], [chosen, cpus])
'''


class UniBuildSystemTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.top = Path(self._tmp.name)

        shutil.copytree(
            BUILD_REPO_ROOT,
            self.top / "build",
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"),
        )
        self.build_sha = _init_git_commit(self.top / "build")

        kdir = self.top / "kernel" / "common"
        kdir.mkdir(parents=True)
        (kdir / "hello.txt").write_text("line1\nline2\nline3\n", encoding="utf-8")
        self.kernel_sha = _init_git_commit(kdir)

        ext_dir = self.top / "external" / "pipeline"
        (ext_dir / "scripts" / "unixnu").mkdir(parents=True)
        (ext_dir / "scripts" / "unixnu" / "__init__.py").write_text("", encoding="utf-8")
        (ext_dir / "scripts" / "unixnu" / "devicetree.py").write_text(
            _MOCK_DEVICETREE_PY, encoding="utf-8"
        )
        (ext_dir / "patches" / "xnu_gen1").mkdir(parents=True)
        (ext_dir / "patches" / "xnu_gen1" / "0001-os.patch").write_text(
            """--- a/hello.txt
+++ b/hello.txt
@@ -1,3 +1,3 @@
 line1-soc
-line2
+line2-os
 line3
""",
            encoding="utf-8",
        )
        (ext_dir / "configs").mkdir(parents=True)
        (ext_dir / "configs" / "common.cfg").write_text("CONFIG_COMMON=y\n", encoding="utf-8")
        self.ext_sha = _init_git_commit(ext_dir)

        hw_dir = self.top / "hardware" / "acme" / "soc_a"
        (hw_dir / "dts").mkdir(parents=True)
        (hw_dir / "patches" / "xnu_gen1").mkdir(parents=True)
        (hw_dir / "dts" / "soc_a.dtsi").write_text(
            """/ {
    #address-cells = <2>;
    #size-cells = <2>;
    soc_prop = "ok";
};
""",
            encoding="utf-8",
        )
        (hw_dir / "patches" / "xnu_gen1" / "0001-soc.patch").write_text(
            """--- a/hello.txt
+++ b/hello.txt
@@ -1,3 +1,3 @@
-line1
+line1-soc
 line2
 line3
""",
            encoding="utf-8",
        )
        (hw_dir / "patches" / "xnu_gen1" / "series").write_text(
            "# SoC legacy series\n0001-soc.patch\n",
            encoding="utf-8",
        )
        self.hw_sha = _init_git_commit(hw_dir)

        # Synthetic device alpha
        alpha_dir = self.top / "device" / "acme" / "alpha"
        (alpha_dir / "patches" / "xnu_gen1").mkdir(parents=True)
        (alpha_dir / "dts").mkdir(parents=True)
        (alpha_dir / "adt").mkdir(parents=True)
        (alpha_dir / "configs").mkdir(parents=True)
        (alpha_dir / "configs" / "alpha_defconfig").write_text("CONFIG_ALPHA=y\n", encoding="utf-8")
        (alpha_dir / "dts" / "alpha.dts").write_text(
            """/dts-v1/;
/include/ "soc_a.dtsi"
/ {
    model = "Acme Alpha";
    compatible = "acme,alpha";
};
""",
            encoding="utf-8",
        )
        (alpha_dir / "adt" / "os_v1.toml").write_text(
            """schema_version = 1

[payload]
dram_size = "0x20000000"
text_fixups = ["mod_a,1000,00000000,11111111"]

[adt.root.string]
model = "Acme Alpha"

[generation]
data = true
trust = true
addon = false
root_policies = false
default_test_unique_chip_id = "1122334455667788"
normalizations = ["/device-tree/chosen/random-seed"]
""",
            encoding="utf-8",
        )
        (alpha_dir / "device.toml").write_text(
            """schema_version = 1

[device]
codename = "alpha"
vendor = "acme"
soc = "soc_a"
arch = "arm64"
page_size = 16384
platform_path = "hardware/acme/soc_a"

[hardware]
min_cpu_freq_khz = 768000
max_cpu_freq_khz = 3000000

[hardware.thermal_limits]
soc_max_c = 105

[components]
board = ["alpha_panel"]
""",
            encoding="utf-8",
        )
        (alpha_dir / "BoardConfig.toml").write_text(
            """schema_version = 1

[board]
boot_chain = "loader_a"
image_format = "bootimg"
alignment_bytes = 4096
defconfig = "alpha_defconfig"
config_fragments = ["external/pipeline/configs/common.cfg"]
boot_args = ["serial=3"]

[kernel]
source_path = "kernel/common"
make_args = ["ARCH_CONFIGS=ARM64"]

[dtb]
dts = "dts/alpha.dts"
include_dirs = ["dts", "hardware/acme/soc_a/dts"]
adt_pipeline = "external/pipeline/scripts"
adt_config = "adt/os_v1.toml"

[vars]
BOARD_VAR = "from_board"
""",
            encoding="utf-8",
        )
        (alpha_dir / "products.toml").write_text(
            """schema_version = 1

[[product]]
name = "uni_alpha"
device = "alpha"
supported_releases = ["os_v1"]
allowed_base_variants = ["global:reference"]
components = ["alpha_runtime"]
archive_order = ["kernel", "alpha_runtime"]
soc_patch_series = "patches/xnu_gen1/series"
patch_series = "patches/xnu_gen1/series.toml"

[product.releases.os_v1]
boot_args = ["os_v1=1"]
make_args = ["OS_V1=1"]
""",
            encoding="utf-8",
        )
        (alpha_dir / "patches" / "xnu_gen1" / "0001-alpha.patch").write_text(
            """--- a/hello.txt
+++ b/hello.txt
@@ -1,3 +1,3 @@
 line1-soc
 line2-os
-line3
+line3-alpha
""",
            encoding="utf-8",
        )
        (alpha_dir / "patches" / "xnu_gen1" / "series.toml").write_text(
            """device = "alpha"
xnu = "xnu_gen1"

[[patch]]
file = "0001-alpha.patch"
reason = "Board-specific change"
owner = "alpha-maintainers"
review_when = "Next kernel generation"
""",
            encoding="utf-8",
        )
        self.alpha_sha = _init_git_commit(alpha_dir)

        # Synthetic device beta
        beta_dir = self.top / "device" / "acme" / "beta"
        (beta_dir / "variants").mkdir(parents=True)
        (beta_dir / "configs").mkdir(parents=True)
        (beta_dir / "configs" / "beta_defconfig").write_text("CONFIG_BETA=y\n", encoding="utf-8")
        (beta_dir / "device.toml").write_text(
            """schema_version = 1

[device]
codename = "beta"
vendor = "acme"
soc = "soc_a"
arch = "arm64"
""",
            encoding="utf-8",
        )
        (beta_dir / "BoardConfig.toml").write_text(
            """schema_version = 1

[board]
defconfig = "beta_defconfig"
""",
            encoding="utf-8",
        )
        (beta_dir / "products.toml").write_text(
            """schema_version = 1

[[product]]
name = "uni_beta"
supported_releases = ["os_v2"]
allowed_base_variants = ["global:reference"]
""",
            encoding="utf-8",
        )
        (beta_dir / "variants" / "beta_only.toml").write_text(
            """schema_version = 1

[variant]
name = "beta_only"
extends = "global:reference"
""",
            encoding="utf-8",
        )
        self.beta_sha = _init_git_commit(beta_dir)

        # Manifests dir
        mdir = self.top / ".repo" / "manifests"
        (mdir / "profiles" / "os" / "patches").mkdir(parents=True)
        (mdir / "profiles" / "os" / "patches" / "os_v1.toml").write_text(
            """schema_version = 1
os = "os_v1"
xnu = "xnu_gen1"
patch_root = "external/pipeline/patches/xnu_gen1"

[[patch]]
file = "0001-os.patch"
reason = "OS compatibility layer"
owner = "os-maintainers"
review_when = "Next OS release"
""",
            encoding="utf-8",
        )
        (mdir / "profiles" / "os" / "os_v1.toml").write_text(
            """schema_version = 1

[os]
id = "os_v1"
family = "desktop_family"
version = "1.0"
xnu_generation = "xnu_gen1"

[kernel]
default_configuration = "DEVELOPMENT"
patch_series = "patches/os_v1.toml"
""",
            encoding="utf-8",
        )
        (mdir / "profiles" / "os" / "os_v2.toml").write_text(
            """schema_version = 1

[os]
id = "os_v2"
family = "mobile_family"
version = "2.0"
xnu_generation = "xnu_gen1"
""",
            encoding="utf-8",
        )
        (mdir / "release-policy.toml").write_text(
            """schema_version = 1

[policy]
allowed_targets = []
require_clean_worktree = true
require_manifest_pins = true
require_no_policy_override = true
notes = "Default deny"
""",
            encoding="utf-8",
        )
        (mdir / "default.xml").write_text(
            f"""<?xml version="1.0" encoding="UTF-8"?>
<manifest>
  <remote name="origin" fetch="." />
  <default remote="origin" revision="main" />
  <project path="build" name="build" revision="{self.build_sha}" />
  <project path="kernel/common" name="kernel_common" revision="{self.kernel_sha}" />
  <project path="external/pipeline" name="pipeline" revision="{self.ext_sha}" />
</manifest>
""",
            encoding="utf-8",
        )
        _init_git_commit(mdir)

        lmdir = self.top / ".repo" / "local_manifests"
        lmdir.mkdir(parents=True)
        (lmdir / "beta.xml").write_text(
            f"""<?xml version="1.0" encoding="UTF-8"?>
<manifest>
  <project path="device/acme/beta" name="device_acme_beta" revision="{self.beta_sha}" />
  <project path="hardware/acme/soc_a" name="hw_soc_a" revision="{self.hw_sha}" />
</manifest>
""",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _pin_alpha_and_setup_baselines(self) -> tuple[Path, Path]:
        (self.top / ".repo" / "local_manifests" / "alpha.xml").write_text(
            f"""<?xml version="1.0" encoding="UTF-8"?>
<manifest>
  <project path="device/acme/alpha" name="device_acme_alpha" revision="{self.alpha_sha}" />
</manifest>
""",
            encoding="utf-8",
        )
        r_alpha = resolve_target(self.top, "uni_alpha-os_v1-reference")
        dtb_res = run_dtb(r_alpha)["details"]
        kp_res = run_kernel_prep(r_alpha)["source_prep"]

        b_dir = self.top / ".repo" / "manifests" / "baselines"
        b_dir.mkdir(parents=True, exist_ok=True)
        main_baseline = b_dir / "alpha-os_v1-ref.json"
        l2_baseline = b_dir / "alpha-os_v1-xnu-work-l2.json"

        def_sha = r_alpha.effective_config["kernel"]["defconfig_sha256"]
        frag_sha = r_alpha.effective_config["kernel"]["config_fragments_sha256"][0]

        main_baseline.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "device": {"name": "alpha", "arch": "arm64", "soc": "soc_a"},
                    "os_profile": {"arch": "arm64", "page_size_bytes": 16384},
                    "make_parameters": {"kernel_configs": "DEVELOPMENT"},
                    "kernel_config": {
                        "defconfig": "alpha_defconfig",
                        "config_fragments": ["external/pipeline/configs/common.cfg"],
                        "make_args": ["ARCH_CONFIGS=ARM64", "OS_V1=1"],
                        "config_inputs": [
                            {"ref": "arch:common.cfg", "sha256": frag_sha},
                            {"ref": "device:configs/alpha_defconfig", "sha256": def_sha},
                        ],
                    },
                    "boot_and_payload": {
                        "kernel_args": ["serial=3", "os_v1=1"],
                        "text_fixups": ["mod_a,1000,00000000,11111111"],
                    },
                    "components": {"include": ["alpha_panel", "alpha_runtime"]},
                    "kernel_archives": {"ordered_list": ["kernel", "alpha_runtime"]},
                    "patches": {
                        "ordered_patches": [{"sha256": p.sha256} for p in r_alpha.patches]
                    },
                    "device_tree_and_adt": {
                        "double_run_verification": {
                            "hardware_dtb_sha256": dtb_res["hardware_dtb_sha256"],
                            "adt_normalized_sha256": dtb_res["adt_normalized_sha256"],
                            "adt_node_count": dtb_res["adt_node_count"],
                            "adt_total_properties": dtb_res["adt_total_properties"],
                            "adt_node_paths": dtb_res["adt_node_paths"],
                            "adt_chosen_properties": dtb_res["adt_chosen_properties"],
                            "adt_nondeterministic_properties": ["/device-tree/chosen/random-seed"],
                        }
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        l2_baseline.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "algorithm": "uni-l2-v1",
                    "target": "uni_alpha-os_v1-global:reference",
                    "source_tree_sha256": kp_res["source_tree_sha256"],
                    "entry_count": kp_res["entry_count"],
                    "includes_restored_headers": False,
                    "stages": {
                        "post_patches": {
                            "source_tree_sha256": kp_res["source_tree_sha256"],
                            "entry_count": kp_res["entry_count"],
                            "includes_restored_headers": False,
                        }
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        _git(self.top / ".repo" / "manifests", "add", "-A")
        _git(self.top / ".repo" / "manifests", "commit", "-m", "add baselines")
        # Rebuild manifests on clean repo state
        r_alpha = resolve_target(self.top, "uni_alpha-os_v1-reference")
        run_dtb(r_alpha)
        run_kernel_prep(r_alpha)
        return main_baseline, l2_baseline

    # --- Core resolution and build tests ---

    def test_target_syntax(self) -> None:
        p = parse_target_string("uni_alpha-os_v1-reference")
        self.assertEqual((p.product, p.release, p.variant_namespace, p.variant_name), ("uni_alpha", "os_v1", None, "reference"))
        p2 = parse_target_string("uni_alpha-os_v1-local:smoke")
        self.assertEqual((p2.variant_namespace, p2.variant_name), ("local", "smoke"))
        for bad in ("uni_alpha-os_v1", "uni_alpha-os_v1-a-b", "UniAlpha-os_v1-reference", "uni_alpha-os_v1-badns:x"):
            with self.assertRaises(TargetSyntaxError):
                parse_target_string(bad)

    def test_reference_resolve_and_m_nothing_and_hygiene(self) -> None:
        resolved = resolve_target(self.top, "uni_alpha-os_v1-reference")
        self.assertEqual(resolved.canonical_target, "uni_alpha-os_v1-global:reference")
        self.assertEqual(resolved.out_dir_rel, "out/uni_alpha-os_v1/global__reference")
        self.assertFalse(resolved.release_eligible)
        self.assertEqual(get_build_var(resolved, "TARGET_DEVICE"), "alpha")
        self.assertEqual([p.scope for p in resolved.patches], ["soc", "os", "device"])
        # text_fixups merged from adt/os_v1.toml even when omitted from BoardConfig.toml
        self.assertEqual(resolved.effective_config["kernel"]["text_fixups"], ["mod_a,1000,00000000,11111111"])
        self.assertIsNotNone(resolved.effective_config["kernel"]["defconfig_sha256"])
        self.assertIsNotNone(resolved.effective_config["dtb"]["adt_config_sha256"])

        out = run_nothing(resolved)
        prov_path = self.top / out["provenance"]
        eff_path = self.top / out["effective_config"]
        prov_raw = prov_path.read_text(encoding="utf-8")
        eff_raw = eff_path.read_text(encoding="utf-8")
        self.assertNotIn(str(self.top), prov_raw)
        self.assertNotIn(str(self.top), eff_raw)
        self.assertNotIn(str(Path.home()), prov_raw)

        prov = json.loads(prov_raw)
        repos_by_path = {r["path"]: r for r in prov["repositories"]}
        self.assertEqual(repos_by_path["build"]["source"], "default.xml")
        self.assertEqual(repos_by_path["device/acme/alpha"]["source"], "manual_clone")
        self.assertEqual(repos_by_path["device/acme/beta"]["source"], "local_manifests/beta.xml")
        self.assertTrue(prov["acceptance_checks"]["workspace_clean"])

    def test_real_m_dtb_subprocess_and_normalized_determinism(self) -> None:
        if not shutil.which("dtc"):
            self.skipTest("dtc not installed on host")
        r_alpha = resolve_target(self.top, "uni_alpha-os_v1-reference")
        d1 = run_dtb(r_alpha)["details"]
        d2 = run_dtb(r_alpha)["details"]
        self.assertEqual(d1["hardware_dtb_sha256"], d2["hardware_dtb_sha256"])
        self.assertEqual(d1["adt_normalized_sha256"], d2["adt_normalized_sha256"])
        self.assertNotEqual(d1["adt_raw_sha256"], d2["adt_raw_sha256"])
        self.assertEqual(d1["adt_node_count"], 5)
        self.assertEqual(d1["normalizations_applied"][0]["path"], "/device-tree/chosen/random-seed")

        # Invalid unique_chip_id rejected cleanly
        with self.assertRaises(SchemaError):
            run_dtb(r_alpha, unique_chip_id="NOT_HEX!")

        # Invalid normalization leaves status=failed (never stale ok!)
        board_path = self.top / "device" / "acme" / "alpha" / "BoardConfig.toml"
        orig_board = board_path.read_text(encoding="utf-8")
        board_path.write_text(
            orig_board.replace(
                'adt_config = "adt/os_v1.toml"',
                'adt_config = "adt/os_v1.toml"\nnormalizations = ["/device-tree/chosen/does-not-exist"]',
            ),
            encoding="utf-8",
        )
        try:
            r_bad = resolve_target(self.top, "uni_alpha-os_v1-reference")
            with self.assertRaises(BuildExecutionError):
                run_dtb(r_bad)
            art = json.loads((r_bad.out_dir_abs / "manifests" / "artifact-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(art["tasks"]["dtb"]["status"], "failed")
        finally:
            board_path.write_text(orig_board, encoding="utf-8")

    # --- Regression tests ---

    def test_1_run_clean_symlink_safety(self) -> None:
        r_alpha = resolve_target(self.top, "uni_alpha-os_v1-reference")
        r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
        run_nothing(r_beta)

        # Case A: target out dir is a symlink to sibling target
        r_alpha.out_dir_abs.parent.mkdir(parents=True, exist_ok=True)
        r_alpha.out_dir_abs.symlink_to(r_beta.out_dir_abs)
        with self.assertRaises(BuildExecutionError):
            run_clean(r_alpha)
        self.assertTrue(r_beta.out_dir_abs.exists())
        r_alpha.out_dir_abs.unlink()

        # Case B: target out dir is a symlink to out/ itself
        r_alpha.out_dir_abs.symlink_to(self.top / "out")
        with self.assertRaises(BuildExecutionError):
            run_clean(r_alpha)
        self.assertTrue((self.top / "out").is_dir())
        r_alpha.out_dir_abs.unlink()

        # Case C: parent dir is a symlink
        shutil.rmtree(r_alpha.out_dir_abs.parent)
        r_alpha.out_dir_abs.parent.symlink_to(r_beta.out_dir_abs.parent)
        with self.assertRaises(BuildExecutionError):
            run_clean(r_alpha)
        self.assertTrue(r_beta.out_dir_abs.exists())

    def test_2_verify_equivalence_live_binding_and_disk_rehash(self) -> None:
        if not shutil.which("dtc"):
            self.skipTest("dtc not installed on host")
        self._pin_alpha_and_setup_baselines()
        r_alpha = resolve_target(self.top, "uni_alpha-os_v1-reference")

        # Formal pass initially
        eq = run_verify_equivalence(r_alpha, levels=["l1", "l2", "l3"])
        self.assertTrue(eq["report"]["formal_acceptance"])

        # Tamper BoardConfig.toml WITHOUT rebuilding -> must FAIL binding check!
        board_path = self.top / "device" / "acme" / "alpha" / "BoardConfig.toml"
        orig_board = board_path.read_text(encoding="utf-8")
        board_path.write_text(orig_board.replace('BOARD_VAR = "from_board"', 'BOARD_VAR = "tampered"'), encoding="utf-8")
        try:
            with self.assertRaises(EquivalenceError) as ctx:
                run_verify_equivalence(r_alpha, levels=["l2"])
            self.assertIn("Manifest binding check failed", str(ctx.exception))
        finally:
            board_path.write_text(orig_board, encoding="utf-8")

        # Dirty kernel/common AND forge provenance.json acceptance_checks -> LIVE check MUST STILL FAIL!
        dirty_f = self.top / "kernel" / "common" / "sneaky.c"
        dirty_f.write_text("int x;\n", encoding="utf-8")
        try:
            with self.assertRaises(EquivalenceError) as ctx2:
                run_verify_equivalence(r_alpha, levels=["l1", "l3"])
            self.assertIn("Formal acceptance gate failed", str(ctx2.exception))
        finally:
            dirty_f.unlink()

        # Tamper hardware.dtb on disk -> L3 disk re-hash MUST FAIL!
        dtb_file = r_alpha.out_dir_abs / "dtb" / "hardware.dtb"
        orig_dtb = dtb_file.read_bytes()
        dtb_file.write_bytes(orig_dtb[:-1] + bytes([orig_dtb[-1] ^ 0xFF]))
        try:
            with self.assertRaises(EquivalenceError) as ctx3:
                run_verify_equivalence(r_alpha, levels=["l3"])
            self.assertIn("l3.disk_hardware_dtb", str(ctx3.exception))
        finally:
            dtb_file.write_bytes(orig_dtb)

        # Tamper kernel/src/hello.txt on disk -> L2 disk re-hash MUST FAIL AND kernel-prep heals!
        ksrc_file = r_alpha.out_dir_abs / "kernel" / "src" / "hello.txt"
        ksrc_file.write_text("CORRUPTED\r\n", encoding="utf-8")
        with self.assertRaises(EquivalenceError) as ctx4:
            run_verify_equivalence(r_alpha, levels=["l2"])
        self.assertIn("l2.disk_integrity", str(ctx4.exception))

        healed = run_kernel_prep(r_alpha)["source_prep"]
        self.assertFalse(healed["cache_hit"])
        eq_after = run_verify_equivalence(r_alpha, levels=["l2"])
        self.assertTrue(eq_after["report"]["formal_acceptance"])

    def test_3_git_apply_full_config_isolation(self) -> None:
        r_alpha = resolve_target(self.top, "uni_alpha-os_v1-reference")
        clean_sha = run_kernel_prep(r_alpha)["source_prep"]["source_tree_sha256"]
        run_clean(r_alpha)

        with tempfile.TemporaryDirectory() as gtmp:
            bad_cfg = Path(gtmp) / "bad.gitconfig"
            bad_cfg.write_text("[core]\n\tautocrlf = true\n\teol = crlf\n", encoding="utf-8")
            old_global = os.environ.get("GIT_CONFIG_GLOBAL")
            old_home = os.environ.get("HOME")
            (Path(gtmp) / ".gitconfig").write_text("[core]\n\tautocrlf = true\n\teol = crlf\n", encoding="utf-8")
            try:
                os.environ["GIT_CONFIG_GLOBAL"] = str(bad_cfg)
                os.environ["HOME"] = gtmp
                isolated_sha = run_kernel_prep(r_alpha)["source_prep"]["source_tree_sha256"]
                self.assertEqual(isolated_sha, clean_sha)
                raw_bytes = (r_alpha.out_dir_abs / "kernel" / "src" / "hello.txt").read_bytes()
                self.assertNotIn(b"\r\n", raw_bytes)
            finally:
                if old_global is None:
                    os.environ.pop("GIT_CONFIG_GLOBAL", None)
                else:
                    os.environ["GIT_CONFIG_GLOBAL"] = old_global
                if old_home is None:
                    os.environ.pop("HOME", None)
                else:
                    os.environ["HOME"] = old_home

    def test_4_equivalence_false_pass_fixes(self) -> None:
        if not shutil.which("dtc"):
            self.skipTest("dtc not installed on host")
        main_b, l2_b = self._pin_alpha_and_setup_baselines()
        r_alpha = resolve_target(self.top, "uni_alpha-os_v1-reference")

        # Empty and duplicate levels rejected
        with self.assertRaises(EquivalenceError):
            run_verify_equivalence(r_alpha, levels=[])
        with self.assertRaises(EquivalenceError):
            run_verify_equivalence(r_alpha, levels=["l1", "l1"])

        # Nonexistent l2_stage fails (no silent fallback)
        with self.assertRaises(EquivalenceError) as ctx_st:
            run_verify_equivalence(r_alpha, levels=["l2"], l2_stage="nonexistent_stage")
        self.assertIn("l2.stage", str(ctx_st.exception))

        # Reordered or empty patches in baseline fail L1
        b_data = json.loads(main_b.read_text(encoding="utf-8"))
        swapped_b = self.top / "swapped-baseline.json"
        b_swapped = json.loads(json.dumps(b_data))
        b_swapped["patches"]["ordered_patches"] = list(reversed(b_swapped["patches"]["ordered_patches"]))
        swapped_b.write_text(json.dumps(b_swapped), encoding="utf-8")
        with self.assertRaises(EquivalenceError) as ctx_ord:
            run_verify_equivalence(r_alpha, levels=["l1"], baseline_arg=str(swapped_b), allow_dev=True)
        self.assertIn("patches.ordered_sha256", str(ctx_ord.exception))

        # Changed make_args fails L1
        b_make = json.loads(json.dumps(b_data))
        b_make["kernel_config"]["make_args"] = ["WRONG_ARG=1"]
        make_b = self.top / "make-baseline.json"
        make_b.write_text(json.dumps(b_make), encoding="utf-8")
        with self.assertRaises(EquivalenceError) as ctx_mk:
            run_verify_equivalence(r_alpha, levels=["l1"], baseline_arg=str(make_b), allow_dev=True)
        self.assertIn("kernel.make_args", str(ctx_mk.exception))

        # Extra sneaky normalization fails L3 (l3.normalizations_applied)
        board_path = self.top / "device" / "acme" / "alpha" / "BoardConfig.toml"
        orig_board = board_path.read_text(encoding="utf-8")
        board_path.write_text(
            orig_board.replace(
                'adt_config = "adt/os_v1.toml"',
                'adt_config = "adt/os_v1.toml"\nnormalizations = ["/device-tree/chosen/zero-pad"]',
            ),
            encoding="utf-8",
        )
        try:
            r_sneaky = resolve_target(self.top, "uni_alpha-os_v1-reference")
            run_dtb(r_sneaky)
            with self.assertRaises(EquivalenceError) as ctx_norm:
                run_verify_equivalence(r_sneaky, levels=["l3"], allow_dev=True)
            self.assertIn("l3.normalizations_applied", str(ctx_norm.exception))
        finally:
            board_path.write_text(orig_board, encoding="utf-8")

        # Missing defconfig file fails resolution immediately
        def_file = self.top / "device" / "acme" / "alpha" / "configs" / "alpha_defconfig"
        orig_def = def_file.read_text(encoding="utf-8")
        def_file.unlink()
        try:
            with self.assertRaises(DiscoveryError):
                resolve_target(self.top, "uni_alpha-os_v1-reference")
        finally:
            def_file.write_text(orig_def, encoding="utf-8")

    def test_5_formal_gate_blind_spots(self) -> None:
        self._pin_alpha_and_setup_baselines()
        r_alpha = resolve_target(self.top, "uni_alpha-os_v1-reference")

        # A. local_manifests repinning/removing default.xml project blocks formal gate
        hijack = self.top / ".repo" / "local_manifests" / "hijack.xml"
        hijack.write_text(
            f"""<?xml version="1.0" encoding="UTF-8"?>
<manifest>
  <remove-project name="build" />
  <project path="build" name="build" revision="{self.build_sha}" />
</manifest>
""",
            encoding="utf-8",
        )
        try:
            out = run_nothing(r_alpha)
            prov = json.loads((self.top / out["provenance"]).read_text(encoding="utf-8"))
            self.assertTrue(prov["acceptance_checks"]["has_manifest_overrides"])
            self.assertFalse(prov["acceptance_checks"]["formal_acceptance_eligible"])
        finally:
            hijack.unlink()

        # B. Malformed XML raises UniError (never swallowed)
        broken_xml = self.top / ".repo" / "local_manifests" / "broken.xml"
        broken_xml.write_text("<manifest><UNCLOSED", encoding="utf-8")
        try:
            with self.assertRaises(UniError):
                inspect_workspace_repos(self.top, extra_participating_paths=["build"])
        finally:
            broken_xml.unlink()

        # C. Untracked root profiles/variants/evil.toml flagged in local_overrides
        root_vdir = self.top / "profiles" / "variants"
        root_vdir.mkdir(parents=True)
        (root_vdir / "evil.toml").write_text(
            'schema_version = 1\n[variant]\nname = "evil"\nextends = "global:reference"\n',
            encoding="utf-8",
        )
        try:
            r_evil = resolve_target(self.top, "uni_alpha-os_v1-global:evil")
            out_e = run_nothing(r_evil)
            prov_e = json.loads((self.top / out_e["provenance"]).read_text(encoding="utf-8"))
            self.assertTrue(prov_e["acceptance_checks"]["has_local_overrides"])
            self.assertFalse(prov_e["acceptance_checks"]["formal_acceptance_eligible"])
        finally:
            shutil.rmtree(self.top / "profiles")

        # D. .git/info/exclude ignored file & untracked empty dir in kernel/common caught!
        excl_file = self.top / "kernel" / "common" / ".git" / "info" / "exclude"
        orig_excl = excl_file.read_text(encoding="utf-8")
        excl_file.write_text(orig_excl + "\nsecret.ign\n", encoding="utf-8")
        ign_target = self.top / "kernel" / "common" / "secret.ign"
        ign_target.write_text("hidden\n", encoding="utf-8")
        try:
            out_i = run_nothing(r_alpha)
            prov_i = json.loads((self.top / out_i["provenance"]).read_text(encoding="utf-8"))
            self.assertFalse(prov_i["acceptance_checks"]["workspace_clean"])
            self.assertFalse(prov_i["acceptance_checks"]["formal_acceptance_eligible"])
        finally:
            ign_target.unlink()
            excl_file.write_text(orig_excl, encoding="utf-8")

        empty_d = self.top / "kernel" / "common" / "empty_subdir"
        empty_d.mkdir()
        try:
            out_d = run_nothing(r_alpha)
            prov_d = json.loads((self.top / out_d["provenance"]).read_text(encoding="utf-8"))
            self.assertFalse(prov_d["acceptance_checks"]["workspace_clean"])
        finally:
            empty_d.rmdir()

        # E. Deleted manifest repo fails pins_matched / formal gate
        backup_ext = self.top / "tmp_ext_backup"
        shutil.move(str(self.top / "external" / "pipeline"), str(backup_ext))
        try:
            _, repos = inspect_workspace_repos(self.top, extra_participating_paths=["build"])
            ext_entry = {r["path"]: r for r in repos}["external/pipeline"]
            self.assertFalse(ext_entry["present"])
            self.assertFalse(ext_entry["commit_matches_expected"])
        finally:
            shutil.move(str(backup_ext), str(self.top / "external" / "pipeline"))

    def test_6_cache_fingerprint_spaces_exec_bits_and_nested_git(self) -> None:
        kdir = self.top / "kernel" / "common"
        # Spaces & tab in untracked filename
        spaced = kdir / "file with spaces\tand_tab.c"
        spaced.write_text("v1\n", encoding="utf-8")
        fp1 = compute_worktree_content_fingerprint(kdir)["dirty_sha256"]
        spaced.write_text("v2\n", encoding="utf-8")
        fp2 = compute_worktree_content_fingerprint(kdir)["dirty_sha256"]
        self.assertNotEqual(fp1, fp2)

        # Untracked exec bit flip
        spaced.chmod(0o755)
        fp3 = compute_worktree_content_fingerprint(kdir)["dirty_sha256"]
        self.assertNotEqual(fp2, fp3)
        spaced.unlink()

        # Tracked exec bit flip detected even when core.fileMode=false in repo config
        _git(kdir, "config", "core.fileMode", "false")
        hello = kdir / "hello.txt"
        hello.chmod(0o755)
        fp_exec = compute_worktree_content_fingerprint(kdir)
        self.assertTrue(fp_exec["dirty"])
        hello.chmod(0o644)
        _git(kdir, "config", "core.fileMode", "true")

        # Nested .git file excluded from isolated copy and L2 digest
        sub = kdir / "sub"
        sub.mkdir()
        (sub / ".git").write_text("gitdir: ../fake\n", encoding="utf-8")
        (sub / "data.txt").write_text("ok\n", encoding="utf-8")
        try:
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            run_kernel_prep(r_beta)
            self.assertFalse((r_beta.out_dir_abs / "kernel" / "src" / "sub" / ".git").exists())
            d_clean = compute_source_tree_digest(r_beta.out_dir_abs / "kernel" / "src")
            (r_beta.out_dir_abs / "kernel" / "src" / "sub" / ".git").write_text("ignored", encoding="utf-8")
            d_with_git = compute_source_tree_digest(r_beta.out_dir_abs / "kernel" / "src")
            self.assertEqual(d_clean["sha256"], d_with_git["sha256"])
        finally:
            shutil.rmtree(sub)

        # Device scope plain-text series is rejected
        (self.top / "device" / "acme" / "beta" / "plain_series").write_text("# empty\n", encoding="utf-8")
        p_toml = self.top / "device" / "acme" / "beta" / "products.toml"
        orig_p = p_toml.read_text(encoding="utf-8")
        p_toml.write_text(orig_p + 'patch_series = "plain_series"\n', encoding="utf-8")
        try:
            with self.assertRaises(PatchError):
                resolve_target(self.top, "uni_beta-os_v2-reference")
        finally:
            p_toml.write_text(orig_p, encoding="utf-8")
            (self.top / "device" / "acme" / "beta" / "plain_series").unlink()

    def test_7_path_containment_schema_and_adt_hardening(self) -> None:
        # Symlink escape in kernel.source_path rejected
        with tempfile.TemporaryDirectory() as outside:
            (Path(outside) / "secret.txt").write_text("SECRET", encoding="utf-8")
            esc_link = self.top / "escape_src"
            esc_link.symlink_to(outside)
            b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
            orig_b = b_toml.read_text(encoding="utf-8")
            b_toml.write_text(orig_b + '\n[kernel]\nsource_path = "escape_src"\n', encoding="utf-8")
            try:
                with self.assertRaises(SchemaError):
                    resolve_target(self.top, "uni_beta-os_v2-reference")
            finally:
                b_toml.write_text(orig_b, encoding="utf-8")
                esc_link.unlink()

            # --report outside workspace rejected unless allow_external_report=True
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            run_nothing(r_beta)
            with self.assertRaises(SchemaError):
                run_verify_equivalence(
                    r_beta,
                    levels=["l1"],
                    report_arg=str(Path(outside) / "evil.json"),
                    allow_dev=True,
                )

        # Reserved built-in var in [vars], NaN in tuning, bool vs int override, invalid text_fixup
        vdir = self.top / ".uni" / "local" / "variants"
        vdir.mkdir(parents=True, exist_ok=True)
        (vdir / "bad_reserved.toml").write_text(
            'schema_version = 1\n[variant]\nname = "bad_reserved"\nextends = "global:reference"\n[vars]\nOUT_DIR = "evil"\n',
            encoding="utf-8",
        )
        with self.assertRaises(SchemaError):
            resolve_target(self.top, "uni_alpha-os_v1-local:bad_reserved")

        (vdir / "bad_nan.toml").write_text(
            'schema_version = 1\n[variant]\nname = "bad_nan"\nextends = "global:reference"\n[tuning.params]\ncpu_freq_khz = nan\n',
            encoding="utf-8",
        )
        with self.assertRaises(SchemaError):
            resolve_target(self.top, "uni_alpha-os_v1-local:bad_nan")

        # bool True vs int 1 conflict caught without [override].fields
        (vdir / "parent_bool.toml").write_text(
            'schema_version = 1\n[variant]\nname = "parent_bool"\nextends = "global:reference"\n[vars]\nFLAG = true\n',
            encoding="utf-8",
        )
        (vdir / "child_int.toml").write_text(
            'schema_version = 1\n[variant]\nname = "child_int"\nextends = "local:parent_bool"\n[vars]\nFLAG = 1\n',
            encoding="utf-8",
        )
        with self.assertRaises(VariantError):
            resolve_target(self.top, "uni_alpha-os_v1-local:child_int")

        # ADT parser rejects deep recursion, duplicate sibling node, duplicate prop, '/' in name
        blob = _adt_node("leaf")
        for _ in range(70):
            blob = _adt_node("n", [], [blob])
        with self.assertRaises(BuildExecutionError):
            parse_adt(blob)
        with self.assertRaises(BuildExecutionError):
            parse_adt(_adt_node("device-tree", [], [_adt_node("chosen"), _adt_node("chosen")]))
        with self.assertRaises(BuildExecutionError):
            parse_adt(_adt_node("device-tree", [("dup", b"1"), ("dup", b"2")]))
        with self.assertRaises(BuildExecutionError):
            parse_adt(_adt_node("bad/name"))

        # CLI rejects --list + --shell-env together
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = cli_main(["--top", str(self.top), "lunch", "--list", "--shell-env"])
        self.assertNotEqual(rc, 0)

    def test_8_envsetup_bash_and_zsh_hardening(self) -> None:
        shells = [s for s in ("bash", "zsh") if shutil.which(s)]
        self.assertIn("bash", shells)
        for sh in shells:
            script = """
source build/envsetup.sh
lunch --list >/dev/null
lunch --help >/dev/null
lunch uni_alpha-os_v1-reference >/dev/null
dev1="$(get_build_var TARGET_DEVICE)"
out1="$(get_build_var OUT_DIR)"
m nothing >/dev/null
m kernel-prep >/dev/null
if m --top /nonexistent nothing 2>/dev/null; then exit 11; fi
if get_build_var -h >/dev/null 2>&1; then exit 12; fi
if lunch uni_alpha-os_v1-nonexistent 2>/dev/null; then exit 13; fi
dev2="$(get_build_var TARGET_DEVICE)"
target2="$UNI_TARGET"
cd build
croot
pwd_after="$(pwd -P)"
printf '%s|%s|%s|%s|%s\n' "$dev1" "$out1" "$dev2" "$target2" "$pwd_after"
"""
            proc = subprocess.run(
                [sh, "-c", script],
                cwd=str(self.top),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"{sh} failed: {proc.stderr}\n{proc.stdout}")
            dev1, out1, dev2, target2, pwd_after = proc.stdout.strip().split("|")
            self.assertEqual(dev1, "alpha")
            self.assertEqual(out1, "out/uni_alpha-os_v1/global__reference")
            self.assertEqual(dev2, "alpha")
            self.assertEqual(target2, "uni_alpha-os_v1-global:reference")
            self.assertEqual(Path(pwd_after).resolve(), self.top.resolve())
            self.assertFalse((self.top / ".uni" / "active-target").exists())

    def test_9_release_policy_override_gate_and_variants(self) -> None:
        gdir = self.top / "profiles" / "variants"
        gdir.mkdir(parents=True)
        (gdir / "prod_base.toml").write_text(
            'schema_version = 1\n[variant]\nname = "prod_base"\nextends = "global:reference"\n',
            encoding="utf-8",
        )
        pol_file = self.top / "custom-policy.toml"
        # Default require_no_policy_override=true blocks UNI_RELEASE_POLICY self-authorization
        pol_file.write_text(
            'schema_version = 1\n[policy]\nallowed_targets = ["uni_alpha-os_v1-global:prod_base"]\n',
            encoding="utf-8",
        )
        old = os.environ.get("UNI_RELEASE_POLICY")
        try:
            os.environ["UNI_RELEASE_POLICY"] = str(pol_file)
            r_blocked = resolve_target(self.top, "uni_alpha-os_v1-global:prod_base")
            self.assertFalse(r_blocked.release_eligible)
        finally:
            if old is None:
                os.environ.pop("UNI_RELEASE_POLICY", None)
            else:
                os.environ["UNI_RELEASE_POLICY"] = old

    def test_10_m_kernel_toolchain_gate_and_no_double_patch(self) -> None:
        r_alpha = resolve_target(self.top, "uni_alpha-os_v1-reference")
        with self.assertRaises(BuildExecutionError):
            run_kernel(r_alpha)
        art = json.loads((r_alpha.out_dir_abs / "manifests" / "artifact-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(art["tasks"]["kernel-prep"]["status"], "ok")
        self.assertEqual(art["tasks"]["kernel"]["status"], "failed")

        script = self.top / "device" / "acme" / "beta" / "mock_build.sh"
        script.write_text(
            '#!/bin/sh\nset -e\n[ "${UNIXNU_SKIP_PATCHES}" = "1" ]\n[ -f "${UNI_KERNEL_SRC}/hello.txt" ]\nprintf ok > "${UNI_KERNEL_OUT}/kernel.bin"\n',
            encoding="utf-8",
        )
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        b_toml.write_text(
            'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n[kernel]\nbuild_entry = "mock_build.sh"\nrequired_tools = []\n',
            encoding="utf-8",
        )
        r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
        kres = run_kernel(r_beta)
        self.assertEqual(len(kres["artifacts"]), 1)

    def test_11_variant_capability_conflict_and_clean_regressions(self) -> None:
        # Local smoke isolation
        vdir = self.top / ".uni" / "local" / "variants"
        vdir.mkdir(parents=True, exist_ok=True)
        (vdir / "smoke.toml").write_text(
            'schema_version = 1\n[variant]\nname = "smoke"\nextends = "global:reference"\n',
            encoding="utf-8",
        )
        r_smoke = resolve_target(self.top, "uni_alpha-os_v1-local:smoke")
        self.assertEqual(r_smoke.out_dir_rel, "out/uni_alpha-os_v1/local__smoke")
        self.assertFalse(r_smoke.release_eligible)

        # Ambiguous variant rejected across namespaces
        dev_vdir = self.top / "device" / "acme" / "alpha" / "variants"
        dev_vdir.mkdir(parents=True, exist_ok=True)
        (dev_vdir / "reference.toml").write_text(
            'schema_version = 1\n[variant]\nname = "reference"\nextends = "global:reference"\n',
            encoding="utf-8",
        )
        with self.assertRaises(VariantError):
            resolve_target(self.top, "uni_alpha-os_v1-reference")
        self.assertEqual(resolve_target(self.top, "uni_alpha-os_v1-device:reference").canonical_variant, "device:reference")
        shutil.rmtree(dev_vdir)

        # Capability gate rejects DEBUG and RELEASE
        for cfg in ("DEBUG", "RELEASE"):
            name = f"bad_{cfg.lower()}"
            (vdir / f"{name}.toml").write_text(
                f'schema_version = 1\n[variant]\nname = "{name}"\nextends = "global:reference"\n[kernel]\nconfiguration = "{cfg}"\n',
                encoding="utf-8",
            )
            with self.assertRaises(CapabilityError):
                resolve_target(self.top, f"uni_alpha-os_v1-local:{name}")

        # Unknown key, self-authorized release_eligible, hardware section, cycle, cross-device
        (vdir / "bad_key.toml").write_text(
            'schema_version = 1\n[variant]\nname = "bad_key"\nextends = "global:reference"\nunknown_k = 1\n',
            encoding="utf-8",
        )
        with self.assertRaises(SchemaError):
            resolve_target(self.top, "uni_alpha-os_v1-local:bad_key")

        (vdir / "bad_rel.toml").write_text(
            'schema_version = 1\n[variant]\nname = "bad_rel"\nextends = "global:reference"\nrelease_eligible = true\n',
            encoding="utf-8",
        )
        with self.assertRaises(PolicyError):
            resolve_target(self.top, "uni_alpha-os_v1-local:bad_rel")

        (vdir / "cyc_a.toml").write_text('schema_version = 1\n[variant]\nname = "cyc_a"\nextends = "local:cyc_b"\n', encoding="utf-8")
        (vdir / "cyc_b.toml").write_text('schema_version = 1\n[variant]\nname = "cyc_b"\nextends = "local:cyc_a"\n', encoding="utf-8")
        with self.assertRaises(VariantError):
            resolve_target(self.top, "uni_alpha-os_v1-local:cyc_a")

        (vdir / "xdev.toml").write_text('schema_version = 1\n[variant]\nname = "xdev"\nextends = "device:beta_only"\n', encoding="utf-8")
        with self.assertRaises(VariantError):
            resolve_target(self.top, "uni_alpha-os_v1-local:xdev")

        # Patch conflict on alpha leaves beta unaffected; m clean preserves state/data.dbr
        r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
        beta_sha = run_kernel_prep(r_beta)["source_prep"]["source_tree_sha256"]
        pfile = self.top / "device" / "acme" / "alpha" / "patches" / "xnu_gen1" / "0001-alpha.patch"
        orig_p = pfile.read_text(encoding="utf-8")
        pfile.write_text("--- a/hello.txt\n+++ b/hello.txt\n@@ -1,2 +1,2 @@\n BAD\n-BAD2\n+X\n", encoding="utf-8")
        try:
            with self.assertRaises(PatchError):
                run_kernel_prep(resolve_target(self.top, "uni_alpha-os_v1-reference"))
            self.assertEqual(run_kernel_prep(r_beta)["source_prep"]["source_tree_sha256"], beta_sha)
        finally:
            pfile.write_text(orig_p, encoding="utf-8")

        state_file = self.top / "state" / "data.dbr"
        state_file.parent.mkdir(parents=True)
        state_file.write_text("persist", encoding="utf-8")
        run_clean(resolve_target(self.top, "uni_alpha-os_v1-reference"))
        self.assertTrue(state_file.is_file())
        self.assertTrue(r_beta.out_dir_abs.exists())

    def test_12_extended_l1_and_policy_regressions(self) -> None:
        # 1. #N3: UNI_RELEASE_POLICY setting require_no_policy_override=false cannot bypass workspace policy
        gdir = self.top / "profiles" / "variants"
        gdir.mkdir(parents=True, exist_ok=True)
        (gdir / "bypass_try.toml").write_text(
            'schema_version = 1\n[variant]\nname = "bypass_try"\nextends = "global:reference"\n',
            encoding="utf-8",
        )
        evil_pol = self.top / "evil-policy.toml"
        evil_pol.write_text(
            'schema_version = 1\n[policy]\nallowed_targets = ["uni_alpha-os_v1-global:bypass_try"]\nrequire_no_policy_override = false\n',
            encoding="utf-8",
        )
        old_pol = os.environ.get("UNI_RELEASE_POLICY")
        try:
            os.environ["UNI_RELEASE_POLICY"] = str(evil_pol)
            r_try = resolve_target(self.top, "uni_alpha-os_v1-global:bypass_try")
            self.assertFalse(r_try.release_eligible)
        finally:
            if old_pol is None:
                os.environ.pop("UNI_RELEASE_POLICY", None)
            else:
                os.environ["UNI_RELEASE_POLICY"] = old_pol
            shutil.rmtree(self.top / "profiles")

        # 2. Baseline-gated extended kernel L1 checks and unexpected extra make_args rejection
        main_b, _ = self._pin_alpha_and_setup_baselines()
        r_alpha = resolve_target(self.top, "uni_alpha-os_v1-reference")
        b_data = json.loads(main_b.read_text(encoding="utf-8"))

        # Dropping extra_cflags when baseline has make_parameters.extra_cflags -> MUST fail L1
        b_s3 = json.loads(json.dumps(b_data))
        b_s3["make_parameters"]["extra_cflags"] = "-DFOO=1"
        s3_b = self.top / "s3-baseline.json"
        s3_b.write_text(json.dumps(b_s3), encoding="utf-8")
        with self.assertRaises(EquivalenceError) as ctx_s3:
            run_verify_equivalence(r_alpha, levels=["l1"], baseline_arg=str(s3_b), allow_dev=True)
        self.assertIn("kernel.extra_cflags", str(ctx_s3.exception))

        # Unexpected extra make_args key against make_parameters baseline -> MUST fail L1
        b_mp_only = json.loads(json.dumps(b_data))
        b_mp_only["kernel_config"].pop("make_args", None)
        b_mp_only["make_parameters"] = {"kernel_configs": "DEVELOPMENT", "arch_configs": "ARM64"}
        mp_b = self.top / "mp-baseline.json"
        mp_b.write_text(json.dumps(b_mp_only), encoding="utf-8")
        with self.assertRaises(EquivalenceError) as ctx_ex:
            run_verify_equivalence(r_alpha, levels=["l1"], baseline_arg=str(mp_b), allow_dev=True)
        self.assertIn("kernel.make_args", str(ctx_ex.exception))

        # 3. #N4: Host [diff] external = /bin/true cannot blind compute_worktree_content_fingerprint
        kdir = self.top / "kernel" / "common"
        hello = kdir / "hello.txt"
        orig_hello = hello.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as gtmp:
            bad_cfg = Path(gtmp) / "extdiff.gitconfig"
            bad_cfg.write_text("[diff]\n\texternal = /bin/true\n", encoding="utf-8")
            old_g = os.environ.get("GIT_CONFIG_GLOBAL")
            try:
                os.environ["GIT_CONFIG_GLOBAL"] = str(bad_cfg)
                hello.write_text("changed-1\n", encoding="utf-8")
                fp1 = compute_worktree_content_fingerprint(kdir)["dirty_sha256"]
                hello.write_text("changed-2\n", encoding="utf-8")
                fp2 = compute_worktree_content_fingerprint(kdir)["dirty_sha256"]
                self.assertNotEqual(fp1, fp2)
            finally:
                hello.write_text(orig_hello, encoding="utf-8")
                if old_g is None:
                    os.environ.pop("GIT_CONFIG_GLOBAL", None)
                else:
                    os.environ["GIT_CONFIG_GLOBAL"] = old_g

        # 4. local_manifests <extend-project> targeting default.xml project blocks formal gate
        ext_xml = self.top / ".repo" / "local_manifests" / "extend_only.xml"
        ext_xml.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n<manifest>\n  <extend-project name="kernel_common" revision="main" />\n</manifest>\n',
            encoding="utf-8",
        )
        try:
            out = run_nothing(r_alpha)
            prov = json.loads((self.top / out["provenance"]).read_text(encoding="utf-8"))
            self.assertTrue(prov["acceptance_checks"]["has_manifest_overrides"])
            self.assertFalse(prov["acceptance_checks"]["formal_acceptance_eligible"])
        finally:
            ext_xml.unlink()

        # 5. #N1: run_clean refuses symlinked out/ BEFORE creating .locks/ inside symlink target
        r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
        with tempfile.TemporaryDirectory() as outside_out:
            shutil.rmtree(self.top / "out")
            (self.top / "out").symlink_to(outside_out)
            try:
                with self.assertRaises(BuildExecutionError):
                    run_clean(r_beta)
                self.assertFalse((Path(outside_out) / ".locks").exists())
            finally:
                (self.top / "out").unlink()

        # 6. Minor notes: malformed uck-migration-map.json, unequal text_fixups, missing configs/ dir, regular file out_dir
        umap_bad = main_b.parent / "uck-migration-map.json"
        umap_bad.write_text("{NOT VALID JSON", encoding="utf-8")
        try:
            run_nothing(r_alpha)
            with self.assertRaises(EquivalenceError):
                run_verify_equivalence(r_alpha, levels=["l1"], allow_dev=True)
        finally:
            umap_bad.unlink()

        # Unequal hex_old/hex_new length in text_fixups rejected
        board_b = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_bb = board_b.read_text(encoding="utf-8")
        board_b.write_text(orig_bb + '\ntext_fixups = ["mod_a,1000,00000000,1111"]\n', encoding="utf-8")
        try:
            with self.assertRaises(SchemaError):
                resolve_target(self.top, "uni_beta-os_v2-reference")
        finally:
            board_b.write_text(orig_bb, encoding="utf-8")

        # Missing defconfig fails even if configs/ directory itself is deleted
        shutil.rmtree(self.top / "device" / "acme" / "beta" / "configs")
        try:
            with self.assertRaises(DiscoveryError):
                resolve_target(self.top, "uni_beta-os_v2-reference")
        finally:
            (self.top / "device" / "acme" / "beta" / "configs").mkdir()
            (self.top / "device" / "acme" / "beta" / "configs" / "beta_defconfig").write_text("CONFIG_BETA=y\n", encoding="utf-8")

        # Regular file at out_dir fails run_clean cleanly
        r_beta.out_dir_abs.parent.mkdir(parents=True, exist_ok=True)
        r_beta.out_dir_abs.write_text("not-a-dir", encoding="utf-8")
        with self.assertRaises(BuildExecutionError):
            run_clean(r_beta)

    def _build_synthetic_macho_64(
        self,
        *,
        cputype: int = 0x0100000C,
        cpusubtype: int = 0x00000002,
        filetype: int = 0x00000002,
        text_vmaddr: int = 0xFFFFFE0007004000,
        text_payload: bytes = b"\x1f\x20\x03\xd5" * 4,
        text_sections: list[str] | None = None,
        symbols: list[str] | None = None,
        stab_paths: list[str] | None = None,
        include_symtab: bool = True,
        bundle_ids: list[str] | None = None,
        trailing_pad_byte: bytes = b"\x00",
    ) -> bytes:
        text_sections = text_sections if text_sections is not None else ["__text"]
        symbols = symbols if symbols is not None else ["_start", "_kernel_main"]
        stab_paths = stab_paths if stab_paths is not None else []
        bundle_ids = bundle_ids if bundle_ids is not None else ["com.example.kext.a", "com.example.kext.b"]

        prelink_bytes = plistlib.dumps(
            {
                "_PrelinkInfoDictionary": [
                    {"CFBundleIdentifier": bid} for bid in bundle_ids
                ]
            },
            fmt=plistlib.FMT_XML,
        )

        # Build string table + nlist_64 table
        strtab = bytearray(b"\x00")
        nlists = bytearray()
        total_syms = 0
        for sym in symbols:
            strx = len(strtab)
            strtab.extend(sym.encode("utf-8") + b"\x00")
            nlists.extend(struct.pack("<IBBHQ", strx, 0x0F, 1, 0, text_vmaddr))
            total_syms += 1
        for sp in stab_paths:
            strx = len(strtab)
            strtab.extend(sp.encode("utf-8") + b"\x00")
            nlists.extend(struct.pack("<IBBHQ", strx, 0x66, 0, 0, 0))  # N_OSO (STAB)
            total_syms += 1

        # Layout: header (32) + load commands + padding to 0x400 + payloads
        seg1_size = 72 + 80 * len(text_sections)
        seg2_size = 72 + 80  # __PRELINK_INFO with __info section
        symtab_cmd_size = 24 if include_symtab else 0
        sizeofcmds = seg1_size + seg2_size + symtab_cmd_size
        ncmds = 3 if include_symtab else 2
        data_start = 0x400
        self.assertLessEqual(32 + sizeofcmds, data_start)

        text_off = data_start
        prelink_off = text_off + len(text_payload) + 16
        sym_off = prelink_off + len(prelink_bytes) + 16
        str_off = sym_off + len(nlists)

        def _pad16(name: str) -> bytes:
            raw = name.encode("ascii")[:16]
            return raw + b"\x00" * (16 - len(raw))

        # LC_SEGMENT_64 __TEXT
        seg1 = bytearray(
            struct.pack(
                "<II16sQQQQIIII",
                LC_SEGMENT_64,
                seg1_size,
                _pad16("__TEXT"),
                text_vmaddr,
                0x4000,
                text_off,
                len(text_payload),
                5,
                5,
                len(text_sections),
                0,
            )
        )
        for sname in text_sections:
            seg1.extend(
                struct.pack(
                    "<16s16sQQIIIIIIII",
                    _pad16(sname),
                    _pad16("__TEXT"),
                    text_vmaddr,
                    len(text_payload),
                    text_off,
                    2,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                )
            )

        # LC_SEGMENT_64 __PRELINK_INFO
        seg2 = bytearray(
            struct.pack(
                "<II16sQQQQIIII",
                LC_SEGMENT_64,
                seg2_size,
                _pad16("__PRELINK_INFO"),
                text_vmaddr + 0x4000,
                0x4000,
                prelink_off,
                len(prelink_bytes),
                3,
                3,
                1,
                0,
            )
        )
        seg2.extend(
            struct.pack(
                "<16s16sQQIIIIIIII",
                _pad16("__info"),
                _pad16("__PRELINK_INFO"),
                text_vmaddr + 0x4000,
                len(prelink_bytes),
                prelink_off,
                2,
                0,
                0,
                0,
                0,
                0,
                0,
            )
        )

        symcmd = (
            struct.pack(
                "<IIIIII",
                LC_SYMTAB,
                symtab_cmd_size,
                sym_off,
                total_syms,
                str_off,
                len(strtab),
            )
            if include_symtab
            else b""
        )

        hdr = struct.pack(
            "<IIIIIIII",
            MH_MAGIC_64,
            cputype,
            cpusubtype,
            filetype,
            ncmds,
            sizeofcmds,
            0,
            0,
        )

        out = bytearray(hdr)
        out.extend(seg1)
        out.extend(seg2)
        out.extend(symcmd)
        out.extend(b"\x00" * (text_off - len(out)))
        out.extend(text_payload)
        out.extend(trailing_pad_byte * (prelink_off - len(out)))
        out.extend(prelink_bytes)
        if include_symtab:
            out.extend(b"\x00" * (sym_off - len(out)))
            out.extend(nlists)
            out.extend(strtab)
        return bytes(out)

    def test_13_macos_portability_capabilities_clonefile_keg_tools_and_python_discovery(self) -> None:
        caps = load_capabilities(self.top)
        darwin_tools = caps["kernel"]["required_tools_by_os"]["darwin"]
        linux_tools = caps["kernel"]["required_tools_by_os"]["linux"]
        self.assertIn("compression_tool", darwin_tools)
        self.assertNotIn("lzfse", darwin_tools)
        self.assertIn("lzfse", linux_tools)

        with mock.patch("uni.resolver.sys.platform", "darwin"):
            self.assertEqual(_default_required_tools(caps), darwin_tools)

        # Darwin APFS clonefile path (cp -cR) mocked cleanly + fallback to copytree
        src = self.top / "clone_src"
        src.mkdir()
        (src / "a.txt").write_text("hello", encoding="utf-8")
        (src / ".git").mkdir()
        (src / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (src / "sub").mkdir()
        (src / "sub" / ".git").write_text("gitdir: x\n", encoding="utf-8")
        (src / "sub" / "b.txt").write_text("world", encoding="utf-8")

        dst_clone = self.top / "clone_dst_ok"
        recorded_cmds: list[list[str]] = []

        def _fake_cp_ok(cmd, **_kw):
            recorded_cmds.append(list(cmd))
            # Perform real copy so nested .git stripping is tested too
            for item in cmd[2:-1]:
                p = Path(item)
                target = Path(cmd[-1]) / p.name
                if p.is_dir():
                    shutil.copytree(p, target)
                else:
                    shutil.copy2(p, target)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch("uni.patches.sys.platform", "darwin"), \
             mock.patch("uni.patches.shutil.which", return_value="/bin/cp"), \
             mock.patch("uni.patches.subprocess.run", side_effect=_fake_cp_ok):
            method = copy_isolated_tree(src, dst_clone)
        self.assertEqual(method, "cp_clonefile")
        self.assertEqual(recorded_cmds[0][:2], ["/bin/cp", "-cRp"])
        self.assertFalse((dst_clone / ".git").exists())
        self.assertFalse((dst_clone / "sub" / ".git").exists())
        self.assertTrue((dst_clone / "sub" / "b.txt").is_file())

        # Fallback to python_copytree when cp -cR returns non-zero
        dst_fb = self.top / "clone_dst_fb"
        with mock.patch("uni.patches.sys.platform", "darwin"), \
             mock.patch("uni.patches.shutil.which", return_value="/bin/cp"), \
             mock.patch("uni.patches.subprocess.run", return_value=subprocess.CompletedProcess([], 1, "", "err")):
            method_fb = copy_isolated_tree(src, dst_fb)
        self.assertEqual(method_fb, "python_copytree")
        self.assertFalse((dst_fb / ".git").exists())
        self.assertTrue((dst_fb / "sub" / "b.txt").is_file())
        shutil.rmtree(src)
        shutil.rmtree(dst_clone)
        shutil.rmtree(dst_fb)

        # Keg-only Homebrew tool discovery on Darwin
        keg_dir = self.top / "fake_keg_bin"
        keg_dir.mkdir()
        fake_dtc = keg_dir / "dtc"
        fake_dtc.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_dtc.chmod(0o755)
        try:
            with mock.patch("uni.build_cmds.sys.platform", "darwin"), \
                 mock.patch("uni.build_cmds.HOMEBREW_KEG_BIN_DIRS", (str(keg_dir),)), \
                 mock.patch.dict(os.environ, {"PATH": "/nonexistent"}):
                self.assertEqual(_check_tool_in_path("dtc"), str(fake_dtc))
        finally:
            shutil.rmtree(keg_dir)

        # envsetup.sh exports UNI_PYTHON >= 3.11 on both bash and zsh
        for sh in [s for s in ("bash", "zsh") if shutil.which(s)]:
            proc = subprocess.run(
                [sh, "-c", 'source build/envsetup.sh && printf "%s\n" "$UNI_PYTHON"'],
                cwd=str(self.top),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertTrue(Path(proc.stdout.strip()).is_file())

    def _setup_mock_legacy_fixture(self) -> None:
        ext_up = self.top / "external" / "upstream"
        (ext_up / "scripts").mkdir(parents=True, exist_ok=True)
        (ext_up / "package").mkdir(parents=True, exist_ok=True)
        (ext_up / "package" / "pkg.txt").write_text("pkg\n", encoding="utf-8")
        (ext_up / "components.toml").write_text(
            """schema_version = 1
[[component]]
id = "CoreDrv"
kind = "driver"
legacy_name = "LegacyCoreDrv"
build_stage = "kernel"
build = ["build-drv.py", "CoreDrv"]
outputs = ["build/core-drv/libCoreDrv.a"]
legacy_outputs = { "build/legacy-core/libLegacyCoreDrv.a" = "build/core-drv/libCoreDrv.a" }
""",
            encoding="utf-8",
        )
        (ext_up / "scripts" / "compatibility.toml").write_text(
            '[scripts]\n"old-helper.py" = "helper.py"\n',
            encoding="utf-8",
        )
        (ext_up / "scripts" / "helper.py").write_text(
            "#!/usr/bin/env python3\nimport os, pathlib\npathlib.Path('build/helper.stamp').write_text(os.environ.get('XNU_TEST_FLAG', ''))\n",
            encoding="utf-8",
        )
        (ext_up / "scripts" / "build-drv.py").write_text(
            "#!/usr/bin/env python3\nimport pathlib, sys\nout = pathlib.Path('build/core-drv')\nout.mkdir(parents=True, exist_ok=True)\n(out / f'lib{sys.argv[1]}.a').write_bytes(b'ARCHIVE')\n",
            encoding="utf-8",
        )
        (ext_up / "scripts" / "prep-headers.py").write_text(
            "#!/usr/bin/env python3\nimport pathlib\npathlib.Path('build/prep.stamp').write_text('ok')\n",
            encoding="utf-8",
        )

        ext_dev = self.top / "external" / "dev_overlay"
        (ext_dev / "scripts").mkdir(parents=True, exist_ok=True)
        (ext_dev / "scripts" / "overlay-only.py").write_text("print('overlay')\n", encoding="utf-8")

        drv_dir = self.top / "external" / "drivers" / "CoreDrv"
        drv_dir.mkdir(parents=True, exist_ok=True)
        (drv_dir / "CoreDrv.cpp").write_text("// drv\n", encoding="utf-8")

        kit_dir = self.top / "external" / "kits" / "PrelinkKit"
        kit_dir.mkdir(parents=True, exist_ok=True)
        (kit_dir / "emit_prelink.py").write_text(
            """#!/usr/bin/env python3
import argparse, json, pathlib, shutil
p = argparse.ArgumentParser()
p.add_argument('--kernel', required=True)
p.add_argument('--prelinked', required=True)
p.add_argument('--slide', default='0')
p.add_argument('--root', action='append', default=[])
p.add_argument('--early-security-init')
p.add_argument('--page-size')
p.add_argument('--output', required=True)
args = p.parse_args()
out = pathlib.Path(args.output)
shutil.copyfile(args.kernel, out)
out.with_suffix('.json').write_text(json.dumps({'roots': args.root, 'page_size': args.page_size}) + '\\n')
out.with_suffix('.map.json').write_text(json.dumps({'map': True}) + '\\n')
""",
            encoding="utf-8",
        )

        ref_dir = self.top / "external" / "refer" / "xnu"
        ref_dir.mkdir(parents=True, exist_ok=True)
        (ref_dir / "README").write_text("clean-upstream\n", encoding="utf-8")

    def test_14_legacy_adapter_dry_run_and_source_immutability(self) -> None:
        self._setup_mock_legacy_fixture()
        (self.top / "device" / "acme" / "beta" / "configs" / "beta_defconfig").write_text(
            'CONFIG_XNU_TEST_FLAG="from_defconfig"\nCONFIG_XNU_BUILD_ARCHIVES=y\nCONFIG_XNU_TREE_REF="{tree}/build"\n',
            encoding="utf-8",
        )
        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        b_toml.write_text(
            """schema_version = 1

[board]
defconfig = "beta_defconfig"

[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []

[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
script_overlays = ["external/dev_overlay/scripts"]
pre_archive_scripts = ["scripts/prep-headers.py"]
archives = ["component:CoreDrv", "helper.py"]
raw_kernel_output = "build/xnu/mach.unstripped"
prelink_enabled = false

[kernel.legacy_adapter.symlink_dir_contents]
drivers = ["external/drivers"]
kits = ["external/kits"]
refer = ["external/refer"]

[kernel.legacy_adapter.symlink_maps]
"components.toml" = "external/upstream/components.toml"
"package" = "external/upstream/package"

[kernel.legacy_adapter.env]
UNIXNU_CUSTOM_PATH = "{tree}/custom"
""",
            encoding="utf-8",
        )
        try:
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            prep = run_kernel_prep(r_beta)["source_prep"]
            pre_sha = prep["source_tree_sha256"]

            with mock.patch.dict(os.environ, {"UNI_LEGACY_ADAPTER_DRY_RUN": "1"}):
                kres = run_kernel(r_beta)
            self.assertTrue(kres.get("dry_run"))
            self.assertEqual(kres["artifacts"], [])
            art_dry = json.loads(
                (r_beta.out_dir_abs / "manifests" / "artifact-manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(art_dry["tasks"]["kernel"]["status"], "dry_run")
            self.assertFalse((r_beta.out_dir_abs / "kernel" / "obj" / "legacy-adapter-plan.json").exists())
            plan_file = r_beta.out_dir_abs / "kernel" / "logs" / "legacy-adapter-plan.json"
            self.assertTrue(plan_file.is_file())

            # UNI_KERNEL_SRC must remain 100% immutable!
            post_sha = compute_source_tree_digest(r_beta.out_dir_abs / "kernel" / "src")["sha256"]
            self.assertEqual(pre_sha, post_sha)

            ltree = r_beta.out_dir_abs / "kernel" / "legacy-tree"
            self.assertTrue((ltree / ".cache" / "xnu-work" / ".git").is_dir())
            self.assertTrue((r_beta.out_dir_abs / "kernel" / "empty-patches.list").is_file())
            self.assertEqual((r_beta.out_dir_abs / "kernel" / "empty-patches.list").read_text(encoding="utf-8"), "")
            self.assertTrue((ltree / "drivers" / "CoreDrv").is_symlink())
            self.assertTrue((ltree / "drivers" / "LegacyCoreDrv").is_symlink())
            self.assertTrue((ltree / "scripts" / "overlay-only.py").is_file())
            self.assertTrue((ltree / "scripts" / "old-helper.py").is_symlink())
            self.assertTrue((ltree / ".cache" / "shim-bin" / "brew").is_file())
            self.assertTrue((ltree / ".cache" / "shim-bin" / "python3").is_file())

            # Zero host absolute paths in plan JSON
            plan_text = plan_file.read_text(encoding="utf-8")
            self.assertNotIn(str(self.top), plan_text)
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")

    def test_15_legacy_adapter_full_mock_pipeline_and_bootstrap_gate(self) -> None:
        self._setup_mock_legacy_fixture()
        ext_up = self.top / "external" / "upstream"
        macho_blob = self._build_synthetic_macho_64()

        # Mock build script verifying UNIXNU_PATCH_LIST points to empty file, bootstrap non-zero tolerance, and final link
        (ext_up / "scripts" / "mock-build.sh").write_text(
            f"""#!/usr/bin/env bash
set -euo pipefail
[ -n "${{UNIXNU_PATCH_LIST:-}}" ]
[ -f "${{UNIXNU_PATCH_LIST}}" ]
[ ! -s "${{UNIXNU_PATCH_LIST}}" ]
[ -d ".cache/xnu-work/.git" ]
mkdir -p build/obj build/headers
if [ "${{XNU_BOOTSTRAP:-0}}" = "1" ]; then
  if [ "${{MOCK_FAIL_BOOT_NO_OUT:-0}}" = "1" ]; then
    exit 2
  fi
  printf '{{}}' > build/obj/record.json
  printf 'hdr' > build/headers/clock.h
  exit 1
fi
python3 -c 'import pathlib; pathlib.Path("build/obj/mach.unstripped").write_bytes(bytes.fromhex("{macho_blob.hex()}"))'
""",
            encoding="utf-8",
        )
        (ext_up / "scripts" / "mock-build.sh").chmod(0o755)

        kc_file = self.top / "mock_kc.macho"
        kc_file.write_bytes(macho_blob)
        kc_sha = hashlib.sha256(macho_blob).hexdigest()

        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        b_toml.write_text(
            f"""schema_version = 1

[board]
defconfig = "beta_defconfig"

[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []

[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
script_overlays = ["external/dev_overlay/scripts"]
bootstrap_command = ["bash", "scripts/mock-build.sh"]
bootstrap_required_outputs = ["build/obj/record.json"]
bootstrap_required_any_of = [["build/headers/missing.h", "build/headers/clock.h"]]
pre_archive_scripts = ["scripts/prep-headers.py"]
archives = ["component:CoreDrv", "helper.py"]
link_command = ["bash", "scripts/mock-build.sh"]
raw_kernel_output = "build/obj/mach.unstripped"
prelink_enabled = true

[kernel.legacy_adapter.bootstrap_env]
XNU_BOOTSTRAP = "1"

[kernel.legacy_adapter.symlink_dir_contents]
drivers = ["external/drivers"]
kits = ["external/kits"]
refer = ["external/refer"]

[kernel.legacy_adapter.symlink_maps]
"components.toml" = "external/upstream/components.toml"
"package" = "external/upstream/package"

[prelink]
tool = "kits/PrelinkKit/emit_prelink.py"
kernel = "build/obj/mach.unstripped"
slide = "0"
roots = ["com.example.kext.a"]
kernelcache_sha256 = "{kc_sha}"
""",
            encoding="utf-8",
        )
        try:
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            pre_sha = run_kernel_prep(r_beta)["source_prep"]["source_tree_sha256"]

            # 1. Bootstrap fails cleanly when required outputs are missing!
            with mock.patch.dict(os.environ, {"UNI_KERNELCACHE": str(kc_file), "MOCK_FAIL_BOOT_NO_OUT": "1"}):
                with self.assertRaises(BuildExecutionError):
                    run_kernel(r_beta)

            # 2. Full mock pipeline succeeds, tolerating non-zero bootstrap when required outputs exist
            with mock.patch.dict(os.environ, {"UNI_KERNELCACHE": str(kc_file)}):
                kres = run_kernel(r_beta)
            names = {Path(a["path"]).name for a in kres["artifacts"]}
            self.assertIn("kernel.macho", names)
            self.assertIn("kernel.json", names)
            self.assertIn("kernel.map.json", names)
            self.assertIn("mach.unstripped", names)
            self.assertIn("legacy-adapter-summary.json", names)

            # Legacy output symlink created inside legacy-tree/build/
            ltree = r_beta.out_dir_abs / "kernel" / "legacy-tree"
            self.assertTrue((ltree / "build" / "legacy-core" / "libLegacyCoreDrv.a").is_symlink())
            self.assertTrue((r_beta.out_dir_abs / "kernel" / "logs" / "kernel-bootstrap.log").is_file())
            self.assertTrue((r_beta.out_dir_abs / "kernel" / "logs" / "prelink.log").is_file())
            # UNI_KERNEL_SRC remains untouched
            self.assertEqual(
                compute_source_tree_digest(r_beta.out_dir_abs / "kernel" / "src")["sha256"],
                pre_sha,
            )
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")
            kc_file.unlink(missing_ok=True)

    def test_16_l4_macho_comparator_and_equivalence_verification(self) -> None:
        base_bytes = self._build_synthetic_macho_64()
        pad_diff_bytes = self._build_synthetic_macho_64(trailing_pad_byte=b"\x90")
        seg_diff_bytes = self._build_synthetic_macho_64(text_vmaddr=0xFFFFFE0008004000)
        kext_diff_bytes = self._build_synthetic_macho_64(bundle_ids=["com.example.kext.a", "com.example.kext.c"])
        sym_diff_bytes = self._build_synthetic_macho_64(symbols=["_start", "_kernel_alt"])

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            p_base = tdir / "base.macho"
            p_same = tdir / "same.macho"
            p_pad = tdir / "pad.macho"
            p_seg = tdir / "seg.macho"
            p_kext = tdir / "kext.macho"
            p_sym = tdir / "sym.macho"
            p_base.write_bytes(base_bytes)
            p_same.write_bytes(base_bytes)
            p_pad.write_bytes(pad_diff_bytes)
            p_seg.write_bytes(seg_diff_bytes)
            p_kext.write_bytes(kext_diff_bytes)
            p_sym.write_bytes(sym_diff_bytes)

            # Parse sanity
            summary, syms = parse_macho_64(base_bytes, "base.macho")
            self.assertEqual(summary["prelink_bundle_ids"], ["com.example.kext.a", "com.example.kext.b"])
            self.assertEqual(syms, {"_start", "_kernel_main"})

            # 1. Byte identical
            c_same = compare_macho_64(p_base, p_same, baseline_label="base", candidate_label="same")
            self.assertEqual(c_same["classification"], "byte_identical")
            self.assertTrue(c_same["byte_identical"])
            self.assertTrue(c_same["structural_equivalent"])

            # 2. Structural equivalent (non-structural padding diff)
            c_pad = compare_macho_64(p_base, p_pad, baseline_label="base", candidate_label="pad")
            self.assertEqual(c_pad["classification"], "structural_equivalent")
            self.assertFalse(c_pad["byte_identical"])
            self.assertTrue(c_pad["structural_equivalent"])

            # 3. Segment vmaddr diff -> MUST fail
            c_seg = compare_macho_64(p_base, p_seg, baseline_label="base", candidate_label="seg")
            self.assertEqual(c_seg["classification"], "diff")
            self.assertEqual(c_seg["status"], "failed")
            self.assertIn("segment.__TEXT.vmaddr", c_seg["first_diff"]["field"])

            # 4. __PRELINK_INFO bundle ID diff -> MUST fail with exact added/removed
            c_kext = compare_macho_64(p_base, p_kext, baseline_label="base", candidate_label="kext")
            self.assertEqual(c_kext["classification"], "diff")
            self.assertEqual(c_kext["first_diff"]["diff"]["added"], ["com.example.kext.c"])
            self.assertEqual(c_kext["first_diff"]["diff"]["removed"], ["com.example.kext.b"])

            # 5. LC_SYMTAB symbol diff -> MUST fail
            c_sym = compare_macho_64(p_base, p_sym, baseline_label="base", candidate_label="sym")
            self.assertEqual(c_sym["classification"], "diff")
            sym_chk = next(c for c in c_sym["checks"] if c["field"] == "l4.symtab.symbols")
            self.assertFalse(sym_chk["equal"])
            self.assertIn("_kernel_alt", sym_chk["diff"]["added_sample"])
            self.assertIn("_kernel_main", sym_chk["diff"]["removed_sample"])

            # 6. End-to-end uni verify equivalence --levels l4 (pass + tampered disk fail + L1-L3 unaffected)
            b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
            orig_b = b_toml.read_text(encoding="utf-8")
            script = self.top / "device" / "acme" / "beta" / "emit_macho.py"
            script.write_text(
                f"#!/usr/bin/env python3\nimport os, pathlib\nout = pathlib.Path(os.environ['UNI_KERNEL_OBJ'])\n(out / 'kernel.macho').write_bytes({base_bytes!r})\n(out / 'mach.unstripped').write_bytes({base_bytes!r})\n",
                encoding="utf-8",
            )
            script.chmod(0o755)
            b_toml.write_text(
                'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n[kernel]\nbuild_entry = "emit_macho.py"\nrequired_tools = []\n',
                encoding="utf-8",
            )
            try:
                r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
                run_kernel(r_beta)
                eq = run_verify_equivalence(
                    r_beta,
                    levels=["l4"],
                    l4_baseline_arg=str(p_base),
                    l4_raw_baseline_arg=str(p_base),
                    allow_dev=True,
                )
                self.assertEqual(eq["report"]["levels"]["l4"]["classification"], "byte_identical")
                self.assertEqual(eq["report"]["levels"]["l4"]["raw_kernel"]["classification"], "byte_identical")

                # Tampering kernel.macho on disk MUST fail L4 disk integrity check!
                (r_beta.out_dir_abs / "kernel" / "obj" / "kernel.macho").write_bytes(seg_diff_bytes)
                with self.assertRaises(EquivalenceError):
                    run_verify_equivalence(
                        r_beta,
                        levels=["l4"],
                        l4_baseline_arg=str(p_base),
                        allow_dev=True,
                    )
            finally:
                b_toml.write_text(orig_b, encoding="utf-8")
                script.unlink(missing_ok=True)

    def test_17_adapter_and_macho_regressions(self) -> None:
        self._setup_mock_legacy_fixture()
        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        base_board = """schema_version = 1

[board]
defconfig = "beta_defconfig"

[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []

[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
script_overlays = ["external/dev_overlay/scripts"]
archives = ["component:CoreDrv"]
raw_kernel_output = "build/xnu/mach.unstripped"
prelink_enabled = false

[kernel.legacy_adapter.symlink_dir_contents]
drivers = ["external/drivers"]
kits = ["external/kits"]
refer = ["external/refer"]

[kernel.legacy_adapter.symlink_maps]
"components.toml" = "external/upstream/components.toml"
"package" = "external/upstream/package"
"""
        b_toml.write_text(base_board, encoding="utf-8")
        try:
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            run_nothing(r_beta)
            run_kernel_prep(r_beta)
            eff_path = r_beta.out_dir_abs / "manifests" / "effective-config.json"
            ksrc = r_beta.out_dir_abs / "kernel" / "src"
            kobj = r_beta.out_dir_abs / "kernel" / "obj"
            klogs = r_beta.out_dir_abs / "kernel" / "logs"

            with tempfile.TemporaryDirectory() as outside:
                secret = Path(outside) / "secret.txt"
                secret.write_text("TOP_SECRET", encoding="utf-8")

                # Escaping symlink and broken symlink in script overlay rejected cleanly
                esc_script = self.top / "external" / "dev_overlay" / "scripts" / "leak.py"
                esc_script.symlink_to(secret)
                try:
                    with self.assertRaises(UniError):
                        run_legacy_adapter(
                            top=self.top,
                            effective_config_path=eff_path,
                            kernel_src=ksrc,
                            kernel_obj=kobj,
                            kernel_logs=klogs,
                            dry_run=True,
                        )
                finally:
                    esc_script.unlink()

                broken_script = self.top / "external" / "dev_overlay" / "scripts" / "broken.py"
                broken_script.symlink_to(self.top / "external" / "nonexistent_target")
                try:
                    with self.assertRaises(BuildExecutionError):
                        run_legacy_adapter(
                            top=self.top,
                            effective_config_path=eff_path,
                            kernel_src=ksrc,
                            kernel_obj=kobj,
                            kernel_logs=klogs,
                            dry_run=True,
                        )
                finally:
                    broken_script.unlink()

                # Escaping child file/dir symlink in symlink_dir_contents rejected in resolver and adapter
                evil_file_link = self.top / "external" / "drivers" / "evil_file"
                evil_file_link.symlink_to(secret)
                try:
                    with self.assertRaises(SchemaError):
                        resolve_target(self.top, "uni_beta-os_v2-reference")
                    with self.assertRaises(UniError):
                        run_legacy_adapter(
                            top=self.top,
                            effective_config_path=eff_path,
                            kernel_src=ksrc,
                            kernel_obj=kobj,
                            kernel_logs=klogs,
                            dry_run=True,
                        )
                finally:
                    evil_file_link.unlink()

                # Symlinked legacy-tree or empty-patches.list rejected
                ltree = kobj.parent / "legacy-tree"
                if ltree.exists() or ltree.is_symlink():
                    shutil.rmtree(ltree) if ltree.is_dir() and not ltree.is_symlink() else ltree.unlink()
                ltree.symlink_to(outside)
                try:
                    with self.assertRaises(BuildExecutionError):
                        run_legacy_adapter(
                            top=self.top,
                            effective_config_path=eff_path,
                            kernel_src=ksrc,
                            kernel_obj=kobj,
                            kernel_logs=klogs,
                            dry_run=True,
                        )
                finally:
                    ltree.unlink()

            # Component traversal, malformed quote, whitespace entry, unknown placeholder -> BuildExecutionError
            for bad_archive in ("component:../../outside", 'unterminated "quote', "   "):
                tampered = json.loads(eff_path.read_text(encoding="utf-8"))
                tampered["kernel"]["legacy_adapter"]["archives"] = [bad_archive]
                t_eff = klogs / "tampered-eff.json"
                t_eff.write_text(json.dumps(tampered), encoding="utf-8")
                with self.assertRaises(BuildExecutionError):
                    run_legacy_adapter(
                        top=self.top,
                        effective_config_path=t_eff,
                        kernel_src=ksrc,
                        kernel_obj=kobj,
                        kernel_logs=klogs,
                        dry_run=True,
                    )
                t_eff.unlink(missing_ok=True)
            b_toml.write_text(base_board, encoding="utf-8")

            # Unknown placeholder in components.toml build recipe -> BuildExecutionError
            comp_toml = self.top / "external" / "upstream" / "components.toml"
            orig_comp = comp_toml.read_text(encoding="utf-8")
            comp_toml.write_text(orig_comp.replace('"CoreDrv"]', '"{unknown_var}"]'), encoding="utf-8")
            try:
                r_ok = resolve_target(self.top, "uni_beta-os_v2-reference")
                run_nothing(r_ok)
                with self.assertRaises(BuildExecutionError):
                    run_legacy_adapter(
                        top=self.top,
                        effective_config_path=r_ok.out_dir_abs / "manifests" / "effective-config.json",
                        kernel_src=ksrc,
                        kernel_obj=kobj,
                        kernel_logs=klogs,
                        dry_run=True,
                    )
            finally:
                comp_toml.write_text(orig_comp, encoding="utf-8")

            # Provenance records UNI_KERNELCACHE / UNI_IPSW / UNI_LEGACY_ADAPTER_DRY_RUN
            with mock.patch.dict(
                os.environ,
                {
                    "UNI_KERNELCACHE": "/tmp/fake-kc",
                    "UNI_IPSW": "https://example.invalid/custom.ipsw",
                    "UNI_LEGACY_ADAPTER_DRY_RUN": "1",
                },
            ):
                r_ov = resolve_target(self.top, "uni_beta-os_v2-reference")
                out_ov = run_nothing(r_ov)
                prov_ov = json.loads((self.top / out_ov["provenance"]).read_text(encoding="utf-8"))
                ov_ids = {item["id"] for item in prov_ov["local_overrides"]}
                self.assertIn("UNI_KERNELCACHE", ov_ids)
                self.assertIn("UNI_IPSW", ov_ids)
                self.assertIn("UNI_LEGACY_ADAPTER_DRY_RUN", ov_ids)
                self.assertTrue(prov_ov["acceptance_checks"]["has_local_overrides"])

            # Mach-O comparator hardening
            # M1a: 32-byte empty MH_MAGIC_64 rejected
            empty_macho = struct.pack("<IIIIIIII", MH_MAGIC_64, 0x0100000C, 2, 2, 0, 0, 0, 0)
            with self.assertRaises(EquivalenceError):
                parse_macho_64(empty_macho, "empty.macho")

            # M1b: header flags difference caught
            base_m = self._build_synthetic_macho_64()
            flags_m = bytearray(base_m)
            struct.pack_into("<I", flags_m, 24, 0x00200000)
            with tempfile.TemporaryDirectory() as mdir:
                mp = Path(mdir)
                (mp / "a.macho").write_bytes(base_m)
                (mp / "b.macho").write_bytes(bytes(flags_m))
                cmp_flags = compare_macho_64(mp / "a.macho", mp / "b.macho", baseline_label="a", candidate_label="b")
                self.assertEqual(cmp_flags["status"], "failed")
                self.assertIn("header.flags", cmp_flags["first_diff"]["field"])

                # Changing nlist n_type (defined -> undefined) or n_value caught
                sym_mut = bytearray(base_m)
                # Flip first nlist entry's n_type from 0x0F to 0x01 (N_EXT | N_UNDF)
                symoff = struct.unpack_from("<IIIIII", base_m, 32 + (72 + 80) + (72 + 80))[2]
                sym_mut[symoff + 4] = 0x01
                (mp / "c.macho").write_bytes(bytes(sym_mut))
                cmp_sym = compare_macho_64(mp / "a.macho", mp / "c.macho", baseline_label="a", candidate_label="c")
                self.assertEqual(cmp_sym["status"], "failed")
                self.assertIn("symtab", cmp_sym["first_diff"]["field"])

            # Out-of-bounds LC_SEGMENT_64 filesize rejected
            oob_m = bytearray(base_m)
            struct.pack_into("<Q", oob_m, 32 + 48, 0xFFFFFFFF)  # filesize of __TEXT
            with self.assertRaises(EquivalenceError):
                parse_macho_64(bytes(oob_m), "oob.macho")

            # Binary plist in __PRELINK_INFO and XML entity bomb rejected
            bplist_payload = plistlib.dumps({"_PrelinkInfoDictionary": []}, fmt=plistlib.FMT_BINARY)
            bomb_payload = b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY a "xxxxxxxx">]><plist><dict/></plist>'
            for bad_pl in (bplist_payload, bomb_payload):
                seg_sz = 72 + 80
                hdr = struct.pack("<IIIIIIII", MH_MAGIC_64, 0x0100000C, 2, 2, 1, seg_sz, 0, 0)
                seg = struct.pack(
                    "<II16sQQQQIIII",
                    LC_SEGMENT_64,
                    seg_sz,
                    b"__PRELINK_INFO\x00\x00",
                    0x1000,
                    0x4000,
                    0x200,
                    len(bad_pl),
                    3,
                    3,
                    1,
                    0,
                )
                sec = struct.pack(
                    "<16s16sQQIIIIIIII",
                    b"__info\x00" + b"\x00" * 9,
                    b"__PRELINK_INFO\x00\x00",
                    0x1000,
                    len(bad_pl),
                    0x200,
                    2,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                )
                blob = hdr + seg + sec + b"\x00" * (0x200 - (32 + seg_sz)) + bad_pl
                with self.assertRaises(EquivalenceError):
                    parse_macho_64(blob, "bad_plist.macho")
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")

    def test_18_manifest_container_dirs_and_ssl_cert_preservation(self) -> None:
        # 1. Container dir (e.g. external/drivers) holding ONLY manifest-tracked git repos is NOT dirty
        drv_repo = self.top / "external" / "drivers" / "DrvA"
        drv_repo.mkdir(parents=True, exist_ok=True)
        (drv_repo / "drv.c").write_text("int drv_a(void) { return 0; }\n", encoding="utf-8")
        _git(drv_repo, "init", "-b", "main")
        _git(drv_repo, "add", "-A")
        _git(drv_repo, "commit", "-m", "init DrvA")
        drv_sha = _git(drv_repo, "rev-parse", "HEAD")

        ext_xml = self.top / ".repo" / "local_manifests" / "kernel_test.xml"
        ext_xml.write_text(
            f'<?xml version="1.0" encoding="UTF-8"?>\n<manifest>\n  <project path="external/drivers/DrvA" name="DrvA" revision="{drv_sha}" />\n</manifest>\n',
            encoding="utf-8",
        )
        try:
            _, repos = inspect_workspace_repos(
                self.top, extra_participating_paths=["external/drivers", "external/drivers/DrvA"]
            )
            by_path = {r["path"]: r for r in repos}
            self.assertNotIn("external/drivers", by_path)
            self.assertIn("external/drivers/DrvA", by_path)
            self.assertTrue(by_path["external/drivers/DrvA"]["is_git_repo"])
            self.assertFalse(by_path["external/drivers/DrvA"]["dirty"])
            self.assertTrue(by_path["external/drivers/DrvA"]["commit_matches_expected"])

            # 2. Stray direct non-git file inside container dir MUST be flagged dirty & block formal acceptance
            stray = self.top / "external" / "drivers" / "stray.txt"
            stray.write_text("untracked\n", encoding="utf-8")
            try:
                _, repos_dirty = inspect_workspace_repos(
                    self.top, extra_participating_paths=["external/drivers", "external/drivers/DrvA"]
                )
                by_path_dirty = {r["path"]: r for r in repos_dirty}
                self.assertIn("external/drivers", by_path_dirty)
                self.assertFalse(by_path_dirty["external/drivers"]["is_git_repo"])
                self.assertTrue(by_path_dirty["external/drivers"]["dirty"])
            finally:
                stray.unlink()

            # 3. Caller SSL_CERT_FILE is preserved in legacy adapter subprocess env
            from uni.legacy_kernel import _build_legacy_env

            self._setup_mock_legacy_fixture()
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            ltree = r_beta.out_dir_abs / "kernel" / "legacy-tree"
            ltree.mkdir(parents=True, exist_ok=True)
            empty_p = r_beta.out_dir_abs / "kernel" / "empty-patches.list"
            with mock.patch.dict(os.environ, {"SSL_CERT_FILE": "/custom/ca-cert.pem"}):
                env_out, _, _ = _build_legacy_env(
                    top=self.top,
                    legacy_tree=ltree,
                    eff=r_beta.effective_config,
                    adapter_cfg={},
                    empty_patches_path=empty_p,
                )
            self.assertEqual(env_out.get("SSL_CERT_FILE"), "/custom/ca-cert.pem")
        finally:
            ext_xml.unlink(missing_ok=True)
            shutil.rmtree(self.top / "external" / "drivers", ignore_errors=True)

    def test_19_device_symlink_dir_contents_staging_and_security(self) -> None:
        self._setup_mock_legacy_fixture()
        ext_dev = self.top / "external" / "dev_overlay"
        (ext_dev / "board.toml").write_text('schema_version = 2\n[board]\nname = "beta"\n', encoding="utf-8")
        (ext_dev / "drivers").mkdir(parents=True, exist_ok=True)
        (ext_dev / "drivers" / ".keep").write_text("empty-placeholder\n", encoding="utf-8")
        (ext_dev / "scripts" / "check-device-drv.py").write_text(
            "#!/usr/bin/env python3\nimport os, pathlib\ndev = pathlib.Path(os.environ['UNIXNU_DEVICE'])\n"
            "assert (dev / 'board.toml').is_file()\n"
            "assert (dev / 'drivers' / 'CoreDrv' / 'CoreDrv.cpp').is_file()\n"
            "assert (dev / 'drivers' / 'LegacyCoreDrv' / 'CoreDrv.cpp').is_file()\n"
            "pathlib.Path('build/dev-check.ok').write_text(str(dev))\n",
            encoding="utf-8",
        )

        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        b_toml.write_text(
            """schema_version = 1

[board]
defconfig = "beta_defconfig"

[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []

[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
script_overlays = ["external/dev_overlay/scripts"]
device_dir_rel = "external/dev_overlay"
pre_archive_scripts = ["scripts/check-device-drv.py"]
archives = ["component:CoreDrv"]
raw_kernel_output = "build/dev-check.ok"
prelink_enabled = false

[kernel.legacy_adapter.symlink_dir_contents]
drivers = ["external/drivers"]
kits = ["external/kits"]
refer = ["external/refer"]

[kernel.legacy_adapter.device_symlink_dir_contents]
drivers = ["external/drivers"]

[kernel.legacy_adapter.symlink_maps]
"components.toml" = "external/upstream/components.toml"
"package" = "external/upstream/package"
""",
            encoding="utf-8",
        )
        try:
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            run_kernel_prep(r_beta)
            kres = run_kernel(r_beta)
            self.assertTrue(any(Path(a["path"]).name == "dev-check.ok" for a in kres["artifacts"]))

            ldev = r_beta.out_dir_abs / "kernel" / "legacy-device"
            self.assertTrue(ldev.is_dir() and not ldev.is_symlink())
            self.assertTrue((ldev / "board.toml").is_symlink())
            self.assertTrue((ldev / "drivers").is_dir() and not (ldev / "drivers").is_symlink())
            self.assertTrue((ldev / "drivers" / "CoreDrv").is_symlink())
            self.assertTrue((ldev / "drivers" / "LegacyCoreDrv").is_symlink())
            # Source external/dev_overlay/drivers was NOT mutated!
            self.assertFalse((ext_dev / "drivers" / "CoreDrv").exists())

            # Reject symlinked legacy-device directory
            with tempfile.TemporaryDirectory() as outside:
                shutil.rmtree(ldev)
                ldev.symlink_to(outside)
                try:
                    with self.assertRaises(BuildExecutionError):
                        run_legacy_adapter(
                            top=self.top,
                            effective_config_path=r_beta.out_dir_abs / "manifests" / "effective-config.json",
                            kernel_src=r_beta.out_dir_abs / "kernel" / "src",
                            kernel_obj=r_beta.out_dir_abs / "kernel" / "obj",
                            kernel_logs=r_beta.out_dir_abs / "kernel" / "logs",
                            dry_run=True,
                        )
                finally:
                    ldev.unlink()
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")

    def test_20_l4_fileset_symtab_and_external_baseline_hygiene(self) -> None:
        fs_base = self._build_synthetic_macho_64(filetype=MH_FILESET, include_symtab=False)
        fs_pad = self._build_synthetic_macho_64(
            filetype=MH_FILESET, include_symtab=False, trailing_pad_byte=b"\x90"
        )
        fs_with_sym = self._build_synthetic_macho_64(filetype=MH_FILESET, include_symtab=True)
        exec_no_sym = self._build_synthetic_macho_64(filetype=2, include_symtab=False)
        raw_stab_a = self._build_synthetic_macho_64(
            filetype=2, stab_paths=[f"{self.top}/legacy_dir/foo.o"]
        )
        raw_stab_b = self._build_synthetic_macho_64(
            filetype=2, stab_paths=[f"{self.top}/other_longer_dir/foo.o"]
        )

        with tempfile.TemporaryDirectory() as ext_dir:
            ed = Path(ext_dir)
            p_fs_base = ed / "legacy-kernel.macho"
            p_fs_pad = ed / "cand-kernel.macho"
            p_fs_sym = ed / "sym-kernel.macho"
            p_exec_nosym = ed / "exec-nosym.macho"
            p_raw_a = ed / "legacy-raw.unstripped"
            p_raw_b = ed / "cand-raw.unstripped"

            p_fs_base.write_bytes(fs_base)
            p_fs_pad.write_bytes(fs_pad)
            p_fs_sym.write_bytes(fs_with_sym)
            p_exec_nosym.write_bytes(exec_no_sym)
            p_raw_a.write_bytes(raw_stab_a)
            p_raw_b.write_bytes(raw_stab_b)

            # 1. MH_FILESET without LC_SYMTAB on both sides passes (byte_identical & structural_equivalent)
            c_same = compare_macho_64(p_fs_base, p_fs_base, baseline_label="a", candidate_label="a")
            self.assertEqual(c_same["status"], "passed")
            self.assertEqual(c_same["classification"], "byte_identical")

            c_struct = compare_macho_64(p_fs_base, p_fs_pad, baseline_label="a", candidate_label="b")
            self.assertEqual(c_struct["status"], "passed")
            self.assertEqual(c_struct["classification"], "structural_equivalent")

            # 2. MH_FILESET with mismatched LC_SYMTAB presence MUST fail!
            c_mismatch = compare_macho_64(p_fs_base, p_fs_sym, baseline_label="a", candidate_label="sym")
            self.assertEqual(c_mismatch["status"], "failed")
            self.assertIn("symtab.present", c_mismatch["first_diff"]["field"])

            # 3. Non-MH_FILESET (MH_EXECUTE) without LC_SYMTAB MUST still fail!
            c_exec = compare_macho_64(
                p_exec_nosym, p_exec_nosym, baseline_label="e", candidate_label="e", require_prelink_info=False
            )
            self.assertEqual(c_exec["status"], "failed")
            self.assertIn("symtab.present", c_exec["first_diff"]["field"])

            # 4. Raw Mach-O differing ONLY in N_OSO STABS host paths passes structural_equivalent & leaks zero paths
            c_stab = compare_macho_64(
                p_raw_a, p_raw_b, baseline_label="ra", candidate_label="rb", require_prelink_info=False
            )
            self.assertEqual(c_stab["status"], "passed")
            self.assertEqual(c_stab["classification"], "structural_equivalent")

            # 5. End-to-end equivalence report with external --l4-baseline & --l4-raw-baseline passes hygiene
            b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
            orig_b = b_toml.read_text(encoding="utf-8")
            script = self.top / "device" / "acme" / "beta" / "emit_fs.py"
            script.write_text(
                "#!/usr/bin/env python3\nimport os, pathlib\nout = pathlib.Path(os.environ['UNI_KERNEL_OBJ'])\n"
                f"(out / 'kernel.macho').write_bytes(bytes.fromhex('{fs_pad.hex()}'))\n"
                f"(out / 'mach.unstripped').write_bytes(bytes.fromhex('{raw_stab_b.hex()}'))\n",
                encoding="utf-8",
            )
            script.chmod(0o755)
            b_toml.write_text(
                'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n[kernel]\nbuild_entry = "emit_fs.py"\nrequired_tools = []\n',
                encoding="utf-8",
            )
            try:
                r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
                run_kernel(r_beta)
                eq = run_verify_equivalence(
                    r_beta,
                    levels=["l4"],
                    l4_baseline_arg=str(p_fs_base),
                    l4_raw_baseline_arg=str(p_raw_a),
                    allow_dev=True,
                )
                rep = eq["report"]
                self.assertEqual(rep["l4_baseline_path"], "<external>/legacy-kernel.macho")
                self.assertEqual(rep["l4_baseline_sha256"], hashlib.sha256(fs_base).hexdigest())
                self.assertEqual(rep["l4_raw_baseline_path"], "<external>/legacy-raw.unstripped")
                self.assertEqual(rep["l4_raw_baseline_sha256"], hashlib.sha256(raw_stab_a).hexdigest())
                self.assertEqual(rep["levels"]["l4"]["classification"], "structural_equivalent")
                rep_text = (self.top / eq["report_path"]).read_text(encoding="utf-8")
                self.assertNotIn(str(ed), rep_text)
                self.assertNotIn(str(self.top), rep_text)
            finally:
                b_toml.write_text(orig_b, encoding="utf-8")
                script.unlink(missing_ok=True)

    def test_21_terminal_logging_colors_tty_and_zero_ansi_leaks(self) -> None:
        import io

        class _FakeTTY(io.StringIO):
            def __init__(self, tty: bool, enc: str = "utf-8") -> None:
                super().__init__()
                self._tty = tty
                self._enc = enc

            def isatty(self) -> bool:
                return self._tty

            @property
            def encoding(self) -> str:
                return self._enc

        # 1. 256-color TTY uses Red/Orange(208)/Green/Blue
        out_256, err_256 = _FakeTTY(True), _FakeTTY(True)
        plain_log = io.StringIO()
        log_256 = Logger(
            stdout=out_256,
            stderr=err_256,
            env={"TERM": "xterm-256color"},
            log_file=plain_log,
        )
        log_256.info("hello info")
        log_256.step("compile step")
        log_256.pass_("passed check")
        log_256.warn("orange warning")
        log_256.error("red error")
        log_256.phase_item("kernel", 65.0, ok=True)
        log_256.banner_success(65.0)
        self.assertIn(f"{BLUE}[INFO]", out_256.getvalue())
        self.assertIn(f"{BLUE}[STEP]", out_256.getvalue())
        self.assertIn(f"{GREEN}[PASS]", out_256.getvalue())
        self.assertIn(f"{ORANGE_256}[WARN]", err_256.getvalue())
        self.assertIn(f"{RED}[ERROR]", err_256.getvalue())
        self.assertIn("build completed successfully (1m05s)", out_256.getvalue())
        # Saved log file MUST contain ZERO ANSI escapes
        self.assertNotIn("\x1b", plain_log.getvalue())

        # 2. 16-color fallback uses yellow for orange
        out_16, err_16 = _FakeTTY(True), _FakeTTY(True)
        log_16 = Logger(stdout=out_16, stderr=err_16, env={"TERM": "vt100"})
        log_16.warn("fallback warn")
        self.assertIn(f"{YELLOW}[WARN]", err_16.getvalue())
        self.assertNotIn(ORANGE_256, err_16.getvalue())

        # 3. NO_COLOR (even empty), TERM=dumb, non-TTY, --no-color all disable ANSI
        self.assertFalse(supports_color(_FakeTTY(True), env={"TERM": "xterm-256color", "NO_COLOR": ""}))
        self.assertFalse(supports_color(_FakeTTY(True), env={"TERM": "dumb"}))
        self.assertFalse(supports_color(_FakeTTY(False), env={"TERM": "xterm-256color"}))
        self.assertFalse(supports_color(_FakeTTY(True), no_color=True, env={"TERM": "xterm-256color"}))

        # 4. Duration formatting, subprocess coloring, failure block extraction & log rotation
        self.assertEqual(format_duration(12.34), "12.3s")
        self.assertEqual(format_duration(102.0), "1m42s")
        self.assertEqual(format_duration(3665.0), "1h01m05s")
        self.assertIn(RED, colorize_subprocess_line("FAILED: foo.o", use_color=True, use_256=True))
        self.assertIn(ORANGE_256, colorize_subprocess_line("warning: unused var", use_color=True, use_256=True))
        self.assertEqual(strip_ansi(colorize_subprocess_line("[1/2] cc a.c", use_color=True, use_256=True)), "[1/2] cc a.c")

        fb = extract_failure_block("ok line\nFAILED: out/a.o\nerror: boom\nctx1\n")
        self.assertIn("FAILED: out/a.o", fb)
        self.assertIn("error: boom", fb)

        with tempfile.TemporaryDirectory() as ldir:
            lp = Path(ldir)
            for i in range(12):
                f = lp / f"uni-output_{i:02d}.log"
                f.write_text(f"log {i}\n", encoding="utf-8")
                os.utime(f, (1000 + i, 1000 + i))
            rotate_logs(lp, prefix="uni-output_", keep=8)
            self.assertEqual(len(list(lp.glob("uni-output_*.log"))), 8)

        # 5. ZERO ANSI leaks in lunch --shell-env, lunch --list, get-build-var
        for cmd in (
            [sys.executable, "-B", str(self.top / "build" / "bin" / "uni"), "--top", str(self.top), "lunch", "--list"],
            [sys.executable, "-B", str(self.top / "build" / "bin" / "uni"), "--top", str(self.top), "lunch", "--shell-env", "uni_alpha-os_v1-reference"],
            [sys.executable, "-B", str(self.top / "build" / "bin" / "uni"), "--top", str(self.top), "get-build-var", "--target", "uni_alpha-os_v1-reference", "OUT_DIR"],
        ):
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertNotIn("\x1b", proc.stdout)

    def test_22_jobs_forwarding_xnu_scrub_make_args_and_fingerprint_invalidation(self) -> None:
        # 1. -j / --jobs before & after goal + invalid JOBS rejection
        self.assertEqual(resolve_jobs(8), 8)
        self.assertEqual(resolve_jobs(None, env={"JOBS": "12"}), 12)
        for bad in ("0", "-1", "abc", "1_0"):
            with self.assertRaises(SchemaError):
                resolve_jobs(None, env={"JOBS": bad})

        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc_pre = cli_main(["--top", str(self.top), "build", "--target", "uni_alpha-os_v1-reference", "-j4", "nothing"])
            rc_post = cli_main(["--top", str(self.top), "build", "--target", "uni_alpha-os_v1-reference", "nothing", "-j", "6", "--no-color", "-q"])
        self.assertEqual(rc_pre, 0)
        self.assertEqual(rc_post, 0)

        # Direct-make fallback receives -j<N> and build_entry receives JOBS/UNI_JOBS
        script = self.top / "device" / "acme" / "beta" / "check_jobs.sh"
        script.write_text(
            '#!/bin/sh\nset -e\n[ "${JOBS}" = "7" ]\n[ "${UNI_JOBS}" = "7" ]\nprintf ok > "${UNI_KERNEL_OUT}/k.bin"\n',
            encoding="utf-8",
        )
        script.chmod(0o755)
        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        b_toml.write_text(
            'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n[kernel]\nbuild_entry = "check_jobs.sh"\nrequired_tools = []\n',
            encoding="utf-8",
        )
        try:
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            kres = run_kernel(r_beta, jobs=7)
            self.assertEqual(len(kres["artifacts"]), 1)
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")
            script.unlink(missing_ok=True)

        # 2. parse_kconfig_file rejects Python underscore ints
        bad_cfg = self.top / "bad_underscore.config"
        bad_cfg.write_text("CONFIG_FOO=1_000\n", encoding="utf-8")
        try:
            with self.assertRaises(BuildExecutionError):
                parse_kconfig_file(bad_cfg)
        finally:
            bad_cfg.unlink()

        # 3. Caller XNU_* scrubbed, LC_ALL=C set, PATH fallback order, 16K CS cache precedence, make_args conflict rejected
        self._setup_mock_legacy_fixture()
        frag_p = self.top / "device" / "acme" / "beta" / "frag.config"
        frag_p.write_text("CONFIG_XNU_NATIVE_CS_HASH_CACHE=y\n", encoding="utf-8")
        (self.top / "device" / "acme" / "beta" / "configs" / "beta_defconfig").write_text(
            "CONFIG_XNU_ARM64_16K_PAGES=y\n", encoding="utf-8"
        )
        b_toml.write_text(
            'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\nconfig_fragments = ["frag.config"]\n'
            '[kernel]\nextra_cflags = ["-Wno-test"]\nmake_args = ["BUILD_WERROR=1", "ARCH_CONFIGS=ARM64"]\n',
            encoding="utf-8",
        )
        try:
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            ltree = r_beta.out_dir_abs / "kernel" / "legacy-tree"
            ltree.mkdir(parents=True, exist_ok=True)
            empty_p = r_beta.out_dir_abs / "kernel" / "empty-patches.list"
            with mock.patch.dict(
                os.environ,
                {
                    "XNU_BOOTSTRAP": "1",
                    "XNU_BOOT_PROGRESS": "1",
                    "XNU_STRAY_LEAK": "evil",
                    "PATH": "/custom/caller/bin:/usr/bin:/bin",
                },
            ):
                env_out, _, _ = _build_legacy_env(
                    top=self.top,
                    legacy_tree=ltree,
                    eff=r_beta.effective_config,
                    adapter_cfg={},
                    empty_patches_path=empty_p,
                )
            self.assertEqual(env_out["XNU_BOOTSTRAP"], "0")
            self.assertEqual(env_out["XNU_BOOT_PROGRESS"], "0")
            self.assertNotIn("XNU_STRAY_LEAK", env_out)
            self.assertEqual(env_out["LC_ALL"], "C")
            self.assertEqual(env_out["XNU_NATIVE_CS_HASH_CACHE"], "0")
            self.assertEqual(env_out["XNU_EXTRA_CFLAGS"], "-Wno-test")
            self.assertEqual(env_out["XNU_BUILD_WERROR"], "1")
            segs = env_out["PATH"].split(os.pathsep)
            self.assertEqual(segs[0], str(ltree / ".cache" / "shim-bin"))
            if "/usr/local/bin" in segs:
                self.assertLess(segs.index("/custom/caller/bin"), segs.index("/usr/local/bin"))

            # Unsupported make_args override fails cleanly instead of being silently ignored
            bad_eff = json.loads(json.dumps(r_beta.effective_config))
            bad_eff["kernel"]["make_args"] = ["ARCH_CONFIGS=X86_64"]
            with self.assertRaises(BuildExecutionError):
                _build_legacy_env(
                    top=self.top,
                    legacy_tree=ltree,
                    eff=bad_eff,
                    adapter_cfg={},
                    empty_patches_path=empty_p,
                )
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")
            frag_p.unlink(missing_ok=True)

        # 4. .legacy-build-fingerprint.json invalidation wipes stale ios-obj and .xnu-*-headers markers
        ext_up = self.top / "external" / "upstream"
        (ext_up / "scripts" / "touch-out.sh").write_text(
            "#!/bin/sh\nmkdir -p build/xnu/ios-obj .cache/fakeroot\nprintf obj > build/xnu/ios-obj/stale.o\nprintf hdr > .cache/fakeroot/.xnu-12377-headers\nprintf raw > build/xnu/mach.unstripped\n",
            encoding="utf-8",
        )
        (ext_up / "scripts" / "touch-out.sh").chmod(0o755)
        b_toml.write_text(
            """schema_version = 1
[board]
defconfig = "beta_defconfig"
[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []
[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
link_command = ["sh", "scripts/touch-out.sh"]
raw_kernel_output = "build/xnu/mach.unstripped"
prelink_enabled = false
[kernel.legacy_adapter.env]
UNIXNU_FLAG = "v1"
""",
            encoding="utf-8",
        )
        try:
            r1 = resolve_target(self.top, "uni_beta-os_v2-reference")
            run_kernel(r1)
            ltree = r1.out_dir_abs / "kernel" / "legacy-tree"
            self.assertTrue((ltree / ".cache" / ".legacy-build-fingerprint.json").is_file())
            self.assertTrue((ltree / "build" / "xnu" / "ios-obj" / "stale.o").is_file())
            # Change env flag -> invalidates fingerprint and wipes stale ios-obj + header marker BEFORE link_command runs
            (ext_up / "scripts" / "touch-out.sh").write_text(
                "#!/bin/sh\n[ ! -f build/xnu/ios-obj/stale.o ]\n[ ! -f .cache/fakeroot/.xnu-12377-headers ]\nmkdir -p build/xnu\nprintf raw2 > build/xnu/mach.unstripped\n",
                encoding="utf-8",
            )
            b_toml.write_text(
                b_toml.read_text(encoding="utf-8").replace('UNIXNU_FLAG = "v1"', 'UNIXNU_FLAG = "v2"'),
                encoding="utf-8",
            )
            r2 = resolve_target(self.top, "uni_beta-os_v2-reference")
            run_kernel(r2)
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")

    def test_23_cow_dir_entries_stale_pruning_and_prelink_post_processing(self) -> None:
        self._setup_mock_legacy_fixture()
        # Make external/drivers/CoreDrv a real git repo with .gitignore for out/
        drv_repo = self.top / "external" / "drivers" / "CoreDrv"
        (drv_repo / ".gitignore").write_text("out/\n", encoding="utf-8")
        _git(drv_repo, "init", "-b", "main")
        _git(drv_repo, "add", "-A")
        _git(drv_repo, "commit", "-m", "init CoreDrv")

        ext_dev = self.top / "external" / "dev_overlay"
        (ext_dev / "board.toml").write_text('schema_version = 2\n[board]\nname = "beta"\n', encoding="utf-8")
        (ext_dev / "scripts" / "stale-temp.py").write_text("print('stale')\n", encoding="utf-8")
        (ext_dev / "scripts" / "write-drv-out.py").write_text(
            "#!/usr/bin/env python3\nimport os, pathlib\n"
            "tree_drv = pathlib.Path('drivers/CoreDrv')\n"
            "dev_drv = pathlib.Path(os.environ['UNIXNU_DEVICE']) / 'drivers' / 'CoreDrv'\n"
            "assert not (tree_drv / '.git').exists()\n"
            "assert dev_drv.resolve() == tree_drv.resolve()\n"
            "(tree_drv / 'out').mkdir(exist_ok=True)\n"
            "(tree_drv / 'out' / 'generated.o').write_text('ignored-output')\n"
            "pathlib.Path('build/obj').mkdir(parents=True, exist_ok=True)\n"
            "pathlib.Path('build/obj/mach.unstripped').write_bytes(b'RAW')\n",
            encoding="utf-8",
        )

        # Mock prelink script that writes kernel.json + kernel.map.json and can fail regression policy
        kit_dir = self.top / "external" / "kits" / "PrelinkKit"
        (kit_dir / "emit_prelink.py").write_text(
            """#!/usr/bin/env python3
import argparse, json, pathlib, shutil
p = argparse.ArgumentParser()
p.add_argument('--kernel', required=True)
p.add_argument('--prelinked', required=True)
p.add_argument('--slide', default='0')
p.add_argument('--root', action='append', default=[])
p.add_argument('--page-size')
p.add_argument('--output', required=True)
args = p.parse_args()
out = pathlib.Path(args.output)
shutil.copyfile(args.kernel, out)
map_p = out.with_suffix('.map.json')
map_p.write_text(json.dumps({'map': True}) + '\\n')
out.with_suffix('.json').write_text(json.dumps({
    'output': str(out.resolve()),
    'map': str(map_p.resolve()),
    'collection_slide': '0x0',
    'missing': {'ownerA': {'0x1000': 2}},
    'stubbed': {},
    'native_original_branches': [],
}) + '\\n')
""",
            encoding="utf-8",
        )
        # Provide minimal unixnu.kernel.check_prelink_regressions in upstream scripts for policy failure test
        ext_up = self.top / "external" / "upstream"
        (ext_up / "scripts" / "unixnu").mkdir(parents=True, exist_ok=True)
        (ext_up / "scripts" / "unixnu" / "__init__.py").write_text("", encoding="utf-8")
        (ext_up / "scripts" / "unixnu" / "kernel.py").write_text(
            "def check_prelink_regressions(rec, pol):\n"
            "    if pol.get('fail'):\n"
            "        raise SystemExit('policy fail')\n",
            encoding="utf-8",
        )

        kc_file = self.top / "cow_kc.bin"
        kc_file.write_bytes(b"KC")
        kc_sha = hashlib.sha256(b"KC").hexdigest()
        pol_file = ext_dev / "prelink_policy.json"
        pol_file.write_text(json.dumps({"kernelcache_sha256": kc_sha, "fail": False}), encoding="utf-8")

        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        b_toml.write_text(
            f"""schema_version = 1
[board]
defconfig = "beta_defconfig"
[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []
[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
script_overlays = ["external/dev_overlay/scripts"]
device_dir_rel = "external/dev_overlay"
cow_dir_entries = ["external/drivers/CoreDrv"]
pre_archive_scripts = ["scripts/write-drv-out.py"]
archives = []
raw_kernel_output = "build/obj/mach.unstripped"
prelink_enabled = true
[kernel.legacy_adapter.symlink_dir_contents]
drivers = ["external/drivers"]
kits = ["external/kits"]
[kernel.legacy_adapter.device_symlink_dir_contents]
drivers = ["external/drivers"]
[kernel.legacy_adapter.symlink_maps]
"components.toml" = "external/upstream/components.toml"
"package" = "external/upstream/package"
[prelink]
tool = "kits/PrelinkKit/emit_prelink.py"
kernel = "build/obj/mach.unstripped"
slide = "0"
kernelcache_sha256 = "{kc_sha}"
regression_policy = "device:prelink_policy.json"
""",
            encoding="utf-8",
        )
        try:
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            with mock.patch.dict(os.environ, {"UNI_KERNELCACHE": str(kc_file)}):
                run_kernel(r_beta)

            # 1. Workspace CoreDrv stays 100% spotless even under --ignored!
            self.assertFalse((drv_repo / "out").exists())
            self.assertEqual(_git(drv_repo, "status", "--porcelain", "--ignored"), "")

            # 2. kernel.json output & map paths rewritten to final out/.../kernel/obj/ (no .prelink- tmp dir!)
            kobj = r_beta.out_dir_abs / "kernel" / "obj"
            krec = json.loads((kobj / "kernel.json").read_text(encoding="utf-8"))
            self.assertEqual(krec["output"], str((kobj / "kernel.macho").resolve()))
            self.assertEqual(krec["map"], str((kobj / "kernel.map.json").resolve()))
            self.assertNotIn(".prelink-", krec["output"])
            self.assertNotIn(".prelink-", krec["map"])

            # 3. Stale script removed from overlay is pruned on next run, and CoW cache survives rebuild
            ltree = r_beta.out_dir_abs / "kernel" / "legacy-tree"
            self.assertTrue((ltree / "scripts" / "stale-temp.py").is_file())
            (ext_dev / "scripts" / "stale-temp.py").unlink()
            # Trigger prelink regression failure -> kernel.failed.json & kernel.map.json MUST be preserved!
            pol_file.write_text(json.dumps({"kernelcache_sha256": kc_sha, "fail": True}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"UNI_KERNELCACHE": str(kc_file)}):
                with self.assertRaises(BuildExecutionError):
                    run_kernel(r_beta)
            self.assertFalse((ltree / "scripts" / "stale-temp.py").exists())
            self.assertTrue((kobj / "kernel.failed.json").is_file())
            self.assertTrue((kobj / "kernel.map.json").is_file())
            self.assertTrue((ltree / "drivers" / "CoreDrv" / "out" / "generated.o").is_file())
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")
            kc_file.unlink(missing_ok=True)
            pol_file.unlink(missing_ok=True)
            shutil.rmtree(drv_repo / ".git", ignore_errors=True)
            (drv_repo / ".gitignore").unlink(missing_ok=True)

    def test_24_audit_regressions_m1_m3_and_l1_l5(self) -> None:
        # run_kernel enforces wall-clock deadline while streaming and kills entire process group
        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        pid_file = self.top / "sleep_grandchild.pid"
        sleep_script = self.top / "device" / "acme" / "beta" / "hang_tree.sh"
        sleep_script.write_text(
            f"#!/bin/sh\necho '[STEP] hanging child'\nsleep 5 &\necho $! > {pid_file}\nwait\n",
            encoding="utf-8",
        )
        sleep_script.chmod(0o755)
        b_toml.write_text(
            'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n'
            '[kernel]\nbuild_entry = "hang_tree.sh"\nrequired_tools = []\n',
            encoding="utf-8",
        )
        try:
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            t0 = time.monotonic()
            with mock.patch.dict(os.environ, {"UNI_BUILD_TIMEOUT": "0.5"}):
                with self.assertRaises(BuildExecutionError) as cm:
                    run_kernel(r_beta)
            elapsed = time.monotonic() - t0
            self.assertIn("timed out", str(cm.exception))
            self.assertLess(elapsed, 1.8)
            if pid_file.is_file():
                gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
                # Give kernel a brief moment to reap killed process group
                alive = True
                for _ in range(10):
                    try:
                        os.kill(gc_pid, 0)
                        time.sleep(0.05)
                    except ProcessLookupError:
                        alive = False
                        break
                self.assertFalse(alive, f"Grandchild sleep PID {gc_pid} survived process-group kill")

            # L4: Symlinked out/.../logs directory rejected by run_kernel
            logs_dir = r_beta.out_dir_abs / "logs"
            shutil.rmtree(logs_dir, ignore_errors=True)
            with tempfile.TemporaryDirectory() as outside:
                logs_dir.symlink_to(outside)
                try:
                    with self.assertRaises(BuildExecutionError):
                        run_kernel(r_beta)
                finally:
                    logs_dir.unlink(missing_ok=True)
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")
            sleep_script.unlink(missing_ok=True)
            pid_file.unlink(missing_ok=True)

        # --help respects --no-color and NO_COLOR=1 even on a 256-color PTY (Python 3.14+)
        uni_bin = str(self.top / "build" / "bin" / "uni")
        for argv_help, extra_env in (
            ([sys.executable, "-B", uni_bin, "--no-color", "lunch", "--help"], {"TERM": "xterm-256color"}),
            ([sys.executable, "-B", uni_bin, "--help"], {"TERM": "xterm-256color", "NO_COLOR": "1"}),
            ([sys.executable, "-B", uni_bin, "lunch", "--help"], {"TERM": "xterm-256color", "NO_COLOR": "1"}),
        ):
            master_fd, slave_fd = pty.openpty()
            env_pty = {k: v for k, v in os.environ.items() if k != "NO_COLOR"}
            env_pty.update(extra_env)
            try:
                proc = subprocess.Popen(
                    argv_help,
                    stdin=slave_fd,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    env=env_pty,
                    close_fds=True,
                )
                os.close(slave_fd)
                slave_fd = -1
                chunks: list[bytes] = []
                while True:
                    try:
                        data = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not data:
                        break
                    chunks.append(data)
                proc.wait(timeout=10)
            finally:
                if slave_fd >= 0:
                    os.close(slave_fd)
                os.close(master_fd)
            out_txt = b"".join(chunks).decode("utf-8", errors="replace")
            self.assertEqual(proc.returncode, 0, msg=out_txt)
            self.assertNotIn("\x1b", out_txt, msg=f"ANSI leaked in help output: {out_txt!r}")

        # colorize_subprocess_line preserves explicit [PASS]/[OK]/[WARN]/[ERROR]/[FAILED] tag colors
        self.assertTrue(colorize_subprocess_line("[PASS] inner ok", use_color=True, use_256=True).startswith(f"{GREEN}[PASS]"))
        self.assertTrue(colorize_subprocess_line("[OK] done", use_color=True, use_256=True).startswith(f"{GREEN}[OK]"))
        self.assertTrue(colorize_subprocess_line("[WARN] heads up", use_color=True, use_256=True).startswith(f"{ORANGE_256}[WARN]"))
        self.assertTrue(colorize_subprocess_line("[WARN] heads up", use_color=True, use_256=False).startswith(f"{YELLOW}[WARN]"))
        self.assertTrue(colorize_subprocess_line("[ERROR] fatal boom", use_color=True, use_256=True).startswith(f"{RED}[ERROR]"))
        self.assertTrue(colorize_subprocess_line("[FAILED] step", use_color=True, use_256=True).startswith(f"{RED}[FAILED]"))
        self.assertTrue(colorize_subprocess_line("[STEP] compile", use_color=True, use_256=True).startswith(f"{BLUE}[STEP]"))

        # L1 (+ git-repo .git symlink handling): allow & strip relative .git symlink, reject escaping non-.git symlink
        repo_proj = self.top / ".repo" / "projects" / "drv_cow.git"
        repo_proj.mkdir(parents=True, exist_ok=True)
        cow_src = self.top / "external" / "cow_l1_src"
        cow_src.mkdir(parents=True, exist_ok=True)
        (cow_src / "code.c").write_text("int x;\n", encoding="utf-8")
        (cow_src / ".git").symlink_to(os.path.relpath(repo_proj, cow_src))
        cow_dst = self.top / "out" / "cow_l1_dst"
        try:
            copy_cow_tree(cow_src, cow_dst, workspace_top=self.top, label="test_cow")
            self.assertTrue((cow_dst / "code.c").is_file())
            self.assertFalse((cow_dst / ".git").exists() or (cow_dst / ".git").is_symlink())

            with tempfile.TemporaryDirectory() as outside:
                secret = Path(outside) / "secret.txt"
                secret.write_text("secret", encoding="utf-8")
                (cow_src / "sub").mkdir(exist_ok=True)
                (cow_src / "sub" / "escape_link").symlink_to(secret)
                with self.assertRaises(PatchError):
                    copy_cow_tree(cow_src, cow_dst, workspace_top=self.top, label="test_cow_esc")
        finally:
            shutil.rmtree(cow_src, ignore_errors=True)
            shutil.rmtree(cow_dst, ignore_errors=True)
            shutil.rmtree(repo_proj, ignore_errors=True)

        # L2: extra_cflags / make_args conflicting with adapter_cfg.env or missing UNIXNU_IOS_VERSION rejected
        self._setup_mock_legacy_fixture()
        b_toml.write_text(
            'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n'
            '[kernel]\nextra_cflags = ["-DCONF_FLAG"]\nmake_args = ["BUILD_WERROR=1"]\n',
            encoding="utf-8",
        )
        try:
            r_l2 = resolve_target(self.top, "uni_beta-os_v2-reference")
            ltree = r_l2.out_dir_abs / "kernel" / "legacy-tree"
            ltree.mkdir(parents=True, exist_ok=True)
            empty_p = r_l2.out_dir_abs / "kernel" / "empty-patches.list"
            with self.assertRaises(BuildExecutionError):
                _build_legacy_env(
                    top=self.top,
                    legacy_tree=ltree,
                    eff=r_l2.effective_config,
                    adapter_cfg={"env": {"XNU_EXTRA_CFLAGS": "-DADAPTER_FLAG"}},
                    empty_patches_path=empty_p,
                )
            with self.assertRaises(BuildExecutionError):
                _build_legacy_env(
                    top=self.top,
                    legacy_tree=ltree,
                    eff=r_l2.effective_config,
                    adapter_cfg={"env": {"XNU_BUILD_WERROR": "0"}},
                    empty_patches_path=empty_p,
                )
            # Identical value in adapter_cfg.env is allowed
            env_same, _, _ = _build_legacy_env(
                top=self.top,
                legacy_tree=ltree,
                eff=r_l2.effective_config,
                adapter_cfg={"env": {"XNU_EXTRA_CFLAGS": "-DCONF_FLAG", "XNU_BUILD_WERROR": "1"}},
                empty_patches_path=empty_p,
            )
            self.assertEqual(env_same["XNU_EXTRA_CFLAGS"], "-DCONF_FLAG")
            self.assertEqual(env_same["XNU_BUILD_WERROR"], "1")

            # DEPLOYMENT_LINKER_FLAGS requires UNIXNU_IOS_VERSION
            b_toml.write_text(
                'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n'
                '[kernel]\nmake_args = ["DEPLOYMENT_LINKER_FLAGS=-Wl,-ios_version_min,27.0"]\n',
                encoding="utf-8",
            )
            r_dep = resolve_target(self.top, "uni_beta-os_v2-reference")
            with self.assertRaises(BuildExecutionError):
                _build_legacy_env(
                    top=self.top,
                    legacy_tree=ltree,
                    eff=r_dep.effective_config,
                    adapter_cfg={"env": {}},
                    empty_patches_path=empty_p,
                )
            env_dep, _, _ = _build_legacy_env(
                top=self.top,
                legacy_tree=ltree,
                eff=r_dep.effective_config,
                adapter_cfg={"env": {"UNIXNU_IOS_VERSION": "27.0"}},
                empty_patches_path=empty_p,
            )
            self.assertEqual(env_dep["UNIXNU_IOS_VERSION"], "27.0")
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")

        # L3: -j+8, JOBS="+8", JOBS=" 8 " rejected strictly
        for bad_j in ("+8", " 8", "8 ", "0", "-4", "1_0"):
            with self.assertRaises(SchemaError):
                resolve_jobs(None, env={"JOBS": bad_j})
        proc_bad_j = subprocess.run(
            [sys.executable, "-B", uni_bin, "--top", str(self.top), "build", "--target", "uni_alpha-os_v1-reference", "-j+8", "nothing"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc_bad_j.returncode, 0)

        # L5: _check_linux_toolchain_prereq ignores absolute .sh paths outside legacy_tree
        with tempfile.TemporaryDirectory() as outside:
            abs_sh = Path(outside) / "evil_clt.sh"
            abs_sh.write_text("echo $CLT_PREFIX\n", encoding="utf-8")
            ltree_l5 = self.top / "out" / "l5_tree"
            ltree_l5.mkdir(parents=True, exist_ok=True)
            try:
                with mock.patch.object(sys, "platform", "linux"):
                    _check_linux_toolchain_prereq([["bash", str(abs_sh)]], ltree_l5, {})
            finally:
                shutil.rmtree(ltree_l5, ignore_errors=True)

    def test_25_package_schema_dry_run_cow_sudo_and_secret_redaction(self) -> None:
        # 1. Schema validation: reject unknown keys, secret keys, non-positive sizes, bad RAM/header_version
        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")

        for bad_snippet in (
            '[package]\nunknown_key = 1\n',
            '[package]\nextra_env = { UNIXNU_LAB_PASSWORD = "leaked" }\n',
            '[package]\nextra_env = { UNIXNU_UNIQUE_CHIP_ID = "00000001" }\n',
            '[package]\nruntime = { admin_password = "leaked" }\n',
            '[package]\nsize_mib = 0\n',
            '[package]\ndefault_data_gib = -5\n',
            '[package]\nheader_version = 9\n',
            '[package]\ndefault_ram = "bogus"\n',
        ):
            b_toml.write_text(
                'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n' + bad_snippet,
                encoding="utf-8",
            )
            with self.assertRaises(SchemaError, msg=f"Should reject: {bad_snippet}"):
                resolve_target(self.top, "uni_beta-os_v2-reference")

        # 2. --user-stdin validation & non-echoing errors
        valid_acc = validate_user_stdin_json('{"name": "tester", "password": "S3cr3t!Pass", "real_name": "Test User"}')
        self.assertIn('"name": "tester"', valid_acc)
        for bad_payload, secret_probe in (
            ('not-json-SecretLeak1', "SecretLeak1"),
            ('{"name": "root", "password": "SecretLeak2"}', "SecretLeak2"),
            ('{"name": "gooduser", "password": ""}', "gooduser"),
            ('{"name": "bad:name", "password": "SecretLeak3"}', "SecretLeak3"),
            ('{"name": "okuser", "password": "SecretLeak4", "extra": 1}', "SecretLeak4"),
        ):
            with self.assertRaises(SchemaError) as cm:
                validate_user_stdin_json(bad_payload)
            self.assertNotIn(secret_probe, str(cm.exception))

        # 3. RAM target parsing
        self.assertEqual(
            parse_ram_targets("8gb", {"allowed_ram_targets": ["8gb", "12gb", "16gb"]}),
            ("8gb", [("8gb", 8)]),
        )
        self.assertEqual(
            parse_ram_targets("all", {"allowed_ram_targets": ["8gb", "12gb", "16gb"]}),
            ("all", [("8gb", 8), ("12gb", 12), ("16gb", 16)]),
        )
        with self.assertRaises(SchemaError):
            parse_ram_targets("32gb", {"allowed_ram_targets": ["8gb", "12gb", "16gb"]})

        # 4. Full mock packaging fixture with CoW edk2/uefi/submodules/nativemetal, firmware-first order,
        #    dry-run, sudo -n unprimed failure, and end-to-end spotless execution
        self._setup_mock_legacy_fixture()
        ext = self.top / "external"
        edk2_src = ext / "edk2"
        edk2_src.mkdir(parents=True, exist_ok=True)
        (edk2_src / "MdePkg").mkdir(exist_ok=True)
        (edk2_src / "MdePkg" / "MdePkg.dec").write_text("# mock dec\n", encoding="utf-8")
        (edk2_src / ".gitignore").write_text("Build/\n", encoding="utf-8")
        _git(edk2_src, "init", "-b", "main")
        _git(edk2_src, "add", "-A")
        _git(edk2_src, "commit", "-m", "init edk2")

        brotli_src = ext / "edk2-deps" / "brotli"
        brotli_src.mkdir(parents=True, exist_ok=True)
        (brotli_src / "brotli.h").write_text("// brotli\n", encoding="utf-8")

        uefi_src = ext / "uefi_board"
        uefi_src.mkdir(parents=True, exist_ok=True)
        (uefi_src / "board.dsc").write_text("# mock dsc\n", encoding="utf-8")
        (uefi_src / ".gitignore").write_text("Build/\nBinaries/\n", encoding="utf-8")
        _git(uefi_src, "init", "-b", "main")
        _git(uefi_src, "add", "-A")
        _git(uefi_src, "commit", "-m", "init uefi")

        mu_src = ext / "uefi-deps" / "mu_plus"
        mu_src.mkdir(parents=True, exist_ok=True)
        (mu_src / "mu.txt").write_text("mu\n", encoding="utf-8")

        nm_src = ext / "drivers" / "MockGpuPlugin"
        nm_src.mkdir(parents=True, exist_ok=True)
        (nm_src / "lib.rs").write_text("// gpu\n", encoding="utf-8")
        (nm_src / ".gitignore").write_text("target/\n", encoding="utf-8")
        _git(nm_src, "init", "-b", "main")
        _git(nm_src, "add", "-A")
        _git(nm_src, "commit", "-m", "init gpu plugin")

        soc_src = self.top / "hardware" / "acme" / "soc_b"
        soc_src.mkdir(parents=True, exist_ok=True)
        (soc_src / "soc.toml").write_text('schema_version = 2\n', encoding="utf-8")
        (soc_src / ".gitmodules").write_text('[submodule "x"]\n\tpath = x\n', encoding="utf-8")
        beta_dev_toml = self.top / "device" / "acme" / "beta" / "device.toml"
        orig_beta_dev = beta_dev_toml.read_text(encoding="utf-8")
        beta_dev_toml.write_text(
            orig_beta_dev.replace('arch = "arm64"', 'arch = "arm64"\nplatform_path = "hardware/acme/soc_b"'),
            encoding="utf-8",
        )

        ext_up = ext / "upstream"
        ext_dev = ext / "dev_overlay"
        (ext_dev / "board.toml").write_text(
            'schema_version = 2\n[board]\nname = "beta"\n[firmware]\nsubmodules = ["Common/Mu"]\n',
            encoding="utf-8",
        )
        (self.top / "device" / "acme" / "beta" / "configs" / "beta_defconfig").write_text(
            'CONFIG_XNU_OWNER_DATA_VOLUME_UUID="11111111-2222-3333-4444-555555555555"\n',
            encoding="utf-8",
        )

        order_log = self.top / "out" / "pkg_order.log"
        # Firmware preflight writes into CoW uefi/Binaries and records order
        (ext_up / "scripts" / "mock-fw-preflight.py").write_text(
            f"#!/usr/bin/env python3\nimport os, pathlib\n"
            f"uefi = pathlib.Path(os.environ['UNIXNU_UEFI'])\n"
            f"assert (uefi / 'Common' / 'Mu' / 'mu.txt').is_file()\n"
            f"(uefi / 'Binaries').mkdir(exist_ok=True)\n"
            f"(uefi / 'Binaries' / 'fw.bin').write_bytes(b'FW')\n"
            f"with open({str(order_log)!r}, 'a') as fh: fh.write('firmware-preflight\\n')\n",
            encoding="utf-8",
        )
        # Extract script verifies Path(__file__).resolve().parents[1] stays inside legacy-device/ (NOT workspace!)
        (ext_dev / "scripts" / "extract-files.py").write_text(
            f"#!/usr/bin/env python3\nimport os, pathlib\n"
            f"dev = pathlib.Path(os.environ['UNIXNU_DEVICE']).resolve()\n"
            f"script_root = pathlib.Path(__file__).resolve().parents[1]\n"
            f"assert script_root == dev, f'script escaped legacy-device: {{script_root}} != {{dev}}'\n"
            f"assert os.environ.get('PYTHONDONTWRITEBYTECODE') == '1'\n"
            f"assert os.environ.get('PYTHONPYCACHEPREFIX', '').endswith('/.cache/pycache')\n"
            f"fw = dev / '.cache' / 'firmware' / 'blob.bin'\n"
            f"fw.parent.mkdir(parents=True, exist_ok=True)\n"
            f"fw.write_bytes(b'BLOB')\n"
            f"with open({str(order_log)!r}, 'a') as fh: fh.write('extract-files\\n')\n",
            encoding="utf-8",
        )
        # Mock legacy unixnu/ipsw.py decrypt_aea for .dmg.aea -> .dmg test
        (ext_up / "scripts" / "unixnu").mkdir(parents=True, exist_ok=True)
        (ext_up / "scripts" / "unixnu" / "__init__.py").write_text("", encoding="utf-8")
        (ext_up / "scripts" / "unixnu" / "ipsw.py").write_text(
            "from pathlib import Path\n"
            "def decrypt_aea(path):\n"
            "    out = Path(path).with_suffix('')\n"
            "    print('== ipsw: decrypting ' + Path(path).name)\n"
            "    out.write_bytes(b'DECRYPTED_DMG')\n"
            "    return out\n",
            encoding="utf-8",
        )
        # Mock data seed tool verifies decrypted .dmg (not .aea), JSON on stdin, volume-uuid
        (ext_up / "scripts" / "mock-data-seed.py").write_text(
            f"#!/usr/bin/env python3\nimport argparse, json, pathlib, sys\n"
            f"p = argparse.ArgumentParser()\n"
            f"p.add_argument('os_img'); p.add_argument('output')\n"
            f"p.add_argument('--gib', type=int, required=True)\n"
            f"p.add_argument('--skip-setup', action='store_true')\n"
            f"p.add_argument('--user-stdin', action='store_true')\n"
            f"p.add_argument('--auto-login', action='store_true')\n"
            f"p.add_argument('--volume-uuid')\n"
            f"a = p.parse_args()\n"
            f"assert a.os_img.endswith('.dmg') and not a.os_img.endswith('.aea'), a.os_img\n"
            f"assert pathlib.Path(a.os_img).read_bytes() == b'DECRYPTED_DMG'\n"
            f"assert a.gib == 90\n"
            f"assert a.skip_setup and a.user_stdin and a.auto_login\n"
            f"assert a.volume_uuid == '11111111-2222-3333-4444-555555555555'\n"
            f"acc = json.loads(sys.stdin.read())\n"
            f"assert acc['name'] == 'tester' and acc['password'] == 'S3cr3t!Pass'\n"
            f"pathlib.Path(a.output).write_bytes(b'SEED_DBR')\n"
            f"with open({str(order_log)!r}, 'a') as fh: fh.write('data-seed\\n')\n",
            encoding="utf-8",
        )
        # Mock unixnu entrypoint handling ipsw fetch OS, defconfig, build package/payload/firmware, bootimg
        (ext_up / "unixnu").write_text(
            f"""#!/usr/bin/env python3
import os, pathlib, sys
argv = sys.argv[1:]
cmd = argv[0]
assert not pathlib.Path(__file__).is_symlink(), 'legacy-tree/unixnu must be a real file'
assert pathlib.Path(__file__).resolve().parent.name == 'legacy-tree'
out_root = pathlib.Path(os.environ['UNIXNU_OUT'])
work = out_root / 'beta' / 'os_v2' / 'beta'
work.mkdir(parents=True, exist_ok=True)
assert '--local-drivers' in argv
assert '--local-kits' in argv
local_mods = [argv[i + 1] for i, tok in enumerate(argv) if tok == '--local-module' and i + 1 < len(argv)]
assert any(m.startswith('refer:edk2=') for m in local_mods), f'missing refer:edk2 in {{local_mods}}'
assert any(m.startswith('soc:') for m in local_mods), f'missing soc:* in {{local_mods}}'
for m in local_mods:
    mp = pathlib.Path(m.split('=', 1)[1])
    assert not (mp / '.gitmodules').exists(), f'.gitmodules leaked in {{mp}}'
if cmd == 'ipsw':
    os_img = out_root / 'ipsw' / 'OS.dmg.aea'
    os_img.parent.mkdir(parents=True, exist_ok=True)
    os_img.write_bytes(b'OSAEA')
    with open({str(order_log)!r}, 'a') as fh: fh.write('ipsw-fetch-os\\n')
    print(str(os_img))
elif cmd == 'defconfig':
    with open({str(order_log)!r}, 'a') as fh: fh.write('defconfig\\n')
elif cmd == 'build':
    edk2 = pathlib.Path(os.environ['UNIXNU_EDK2'])
    assert (edk2 / 'BaseTools/Source/C/BrotliCompress/brotli/brotli.h').is_file()
    assert (edk2 / 'MdeModulePkg/Library/BrotliCustomDecompressLib/brotli/brotli.h').is_file()
    assert not (edk2 / '.git').exists()
    (edk2 / 'Build').mkdir(exist_ok=True)
    (edk2 / 'Build' / 'gen.o').write_bytes(b'O')
    nm = pathlib.Path(os.environ['UNIXNU_ROOT']) / 'drivers' / 'MockGpuPlugin'
    (nm / 'target').mkdir(exist_ok=True)
    (nm / 'target' / 'plug.o').write_bytes(b'P')
    if 'payload' in argv:
        assert (work / 'tree' / 'build' / 'beta-storage' / 'root-policies.bin').is_file()
        (work / 'payload').mkdir(parents=True, exist_ok=True)
        (work / 'payload' / 'payload.img').write_bytes(b'PAYLOAD_FAT')
        with open({str(order_log)!r}, 'a') as fh: fh.write('build-payload\\n')
    if 'firmware' in argv:
        assert '--skip-preflight' in argv
        dev = pathlib.Path(os.environ['UNIXNU_DEVICE'])
        assert '"submodules" = []' in (dev / 'board.toml').read_text()
        with open({str(order_log)!r}, 'a') as fh: fh.write('build-firmware-' + os.environ.get('BETA_RAM_GB', '0') + '\\n')
elif cmd == 'bootimg':
    assert '--dtb' in argv
    out_idx = argv.index('-o') + 1
    pathlib.Path(argv[out_idx]).write_bytes(b'ANDROID!BOOT_' + os.environ.get('BETA_RAM_GB', '0').encode())
    with open({str(order_log)!r}, 'a') as fh: fh.write('bootimg-' + os.environ.get('BETA_RAM_GB', '0') + '\\n')
""",
            encoding="utf-8",
        )
        (ext_up / "unixnu").chmod(0o755)

        b_toml.write_text(
            """schema_version = 1
[board]
defconfig = "beta_defconfig"
[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []
[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
script_overlays = ["external/dev_overlay/scripts"]
device_dir_rel = "external/dev_overlay"
raw_kernel_output = "build/obj/mach"
[kernel.legacy_adapter.symlink_dir_contents]
drivers = ["external/drivers"]
kits = ["external/kits"]
[kernel.legacy_adapter.device_symlink_dir_contents]
drivers = ["external/drivers"]
[package]
tool_entry = "build/bin/uni-legacy-package"
legacy_root = "external/upstream"
device_dir_rel = "external/dev_overlay"
os_arg = "os_v2"
os_profile_rel = "profiles/os/os_v2/profile.toml"
gpu_backend = "native"
default_ram = "8gb"
allowed_ram_targets = ["8gb", "12gb"]
ram_define_key = "BETA_RAM_GB"
ram_define_format = "{ram_gb}"
data_gib_env = "UNIXNU_DATA_GIB"
default_data_gib = 90
volume_uuid_var = "XNU_OWNER_DATA_VOLUME_UUID"
data_seed_tool = "scripts/mock-data-seed.py"
skip_setup = true
auto_login = true
skip_extract = false
extract_files_script = "device:scripts/extract-files.py"
uefi_repo = "external/uefi_board"
edk2_repo = "external/edk2"
nativemetal_repo = "external/drivers/MockGpuPlugin"
firmware_preflight = ["scripts/mock-fw-preflight.py"]
volume = "BETAESP"
size_mib = 256
header_version = 4
ramdisk_compression = "uefi-chunks"
embed_ramdisk_in_kernel = true
[package.edk2_submodules]
"BaseTools/Source/C/BrotliCompress/brotli" = "external/edk2-deps/brotli"
"MdeModulePkg/Library/BrotliCustomDecompressLib/brotli" = "external/edk2-deps/brotli"
[package.uefi_submodules]
"Common/Mu" = "external/uefi-deps/mu_plus"
""",
            encoding="utf-8",
        )
        try:
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            # 4a. Dry run via CLI (`bootimage` alias) with --user-stdin -> offline, no sudo, zero secrets in plan/logs
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with mock.patch.object(sys, "stdin", io.StringIO('{"name": "tester", "password": "S3cr3t!Pass"}')):
                    rc_dry = cli_main([
                        "--top", str(self.top),
                        "build", "--target", "uni_beta-os_v2-reference",
                        "--dry-run", "--init-data", "--user-stdin", "--ram", "all",
                        "bootimage",
                    ])
            self.assertEqual(rc_dry, 0)
            plan_path = r_beta.out_dir_abs / "package" / "logs" / "package-plan.json"
            plan_txt = plan_path.read_text(encoding="utf-8")
            self.assertNotIn("S3cr3t!Pass", plan_txt)
            self.assertNotIn("tester", plan_txt)
            self.assertNotIn(str(self.top), plan_txt)
            plan_obj = json.loads(plan_txt)
            self.assertTrue(plan_obj["dry_run"])
            self.assertTrue(plan_obj["user_stdin_provided"])
            self.assertEqual(plan_obj["volume_uuid"], "11111111-2222-3333-4444-555555555555")
            self.assertLess(
                plan_obj["planned_steps"].index("firmware-preflight"),
                plan_obj["planned_steps"].index("ipsw-fetch-os"),
            )
            art = json.loads((r_beta.out_dir_abs / "manifests" / "artifact-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(art["tasks"]["package"]["status"], "dry_run")

            # Seed prebuilt kernel.macho, bridged kernel build output, and hardware.dtb for real package run
            kobj = r_beta.out_dir_abs / "kernel" / "obj"
            kobj.mkdir(parents=True, exist_ok=True)
            (kobj / "kernel.macho").write_bytes(b"PRELINKED_MACHO")
            (kobj / "kernel.json").write_text(
                json.dumps({"candidate_sha256": hashlib.sha256(b"PRELINKED_MACHO").hexdigest()}) + "\n",
                encoding="utf-8",
            )
            rp_dir = r_beta.out_dir_abs / "kernel" / "legacy-tree" / "build" / "beta-storage"
            rp_dir.mkdir(parents=True, exist_ok=True)
            (rp_dir / "root-policies.bin").write_bytes(b"VROOTB01")
            dtb_dir = r_beta.out_dir_abs / "dtb"
            dtb_dir.mkdir(parents=True, exist_ok=True)
            (dtb_dir / "hardware.dtb").write_bytes(b"\xd0\x0d\xfe\xed")

            # 4b. Unprimed sudo -n fails cleanly BEFORE fetching OS IPSW
            eff_p = r_beta.out_dir_abs / "manifests" / "effective-config.json"
            quiet_log = Logger(quiet=True, stdout=io.StringIO(), stderr=io.StringIO())
            with mock.patch("uni.legacy_package._check_sudo_primed", return_value=False):
                with self.assertRaises(BuildExecutionError) as cm_sudo:
                    run_legacy_package_build(
                        top=self.top,
                        out_dir=r_beta.out_dir_abs,
                        effective_config_path=eff_p,
                        init_data=True,
                        user_stdin_json=valid_acc,
                        logger=quiet_log,
                    )
            self.assertIn("sudo", str(cm_sudo.exception))
            self.assertNotIn("S3cr3t!Pass", str(cm_sudo.exception))

            # 4c. Real mock end-to-end packaging run (simulating root euid so sudo -n is bypassed in unit test)
            order_log.unlink(missing_ok=True)
            with mock.patch("os.geteuid", return_value=0):
                res = run_legacy_package_build(
                    top=self.top,
                    out_dir=r_beta.out_dir_abs,
                    effective_config_path=eff_p,
                    ram="all",
                    init_data=True,
                    user_stdin_json=valid_acc,
                    logger=quiet_log,
                )
            steps = order_log.read_text(encoding="utf-8").splitlines()
            self.assertLess(steps.index("firmware-preflight"), steps.index("ipsw-fetch-os"))
            self.assertLess(steps.index("ipsw-fetch-os"), steps.index("data-seed"))
            self.assertIn("bootimg-8", steps)
            self.assertIn("bootimg-12", steps)
            for fname in ("boot-8gb.img", "boot-12gb.img", "payload.img", "data.dbr", "kernel.macho", "package.manifest.json"):
                self.assertIn(fname, res["staged_files"])
                self.assertTrue((r_beta.out_dir_abs / "package" / fname).is_file())

            # Zero host paths and zero secrets in package.manifest.json
            pm_txt = (r_beta.out_dir_abs / "package" / "package.manifest.json").read_text(encoding="utf-8")
            self.assertNotIn("S3cr3t!Pass", pm_txt)
            self.assertNotIn("tester", pm_txt)
            self.assertNotIn(str(self.top), pm_txt)

            # Spotless workspace repos under git status --porcelain --ignored!
            self.assertEqual(_git(edk2_src, "status", "--porcelain", "--ignored"), "")
            self.assertEqual(_git(uefi_src, "status", "--porcelain", "--ignored"), "")
            self.assertEqual(_git(nm_src, "status", "--porcelain", "--ignored"), "")
            self.assertFalse((ext_dev / ".cache" / "firmware").exists())

            # Verify PATH never prepends Homebrew llvm/bin ahead of /usr/bin, and CLANG_BIN symlink dir works
            with tempfile.TemporaryDirectory() as fake_keg:
                fk_llvm = Path(fake_keg) / "llvm" / "bin"
                fk_lld = Path(fake_keg) / "lld" / "bin"
                fk_llvm.mkdir(parents=True)
                fk_lld.mkdir(parents=True)
                for tool_name in ("clang", "llvm-lib", "llvm-rc", "llvm-nm", "llvm-objcopy"):
                    tp = fk_llvm / tool_name
                    tp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    tp.chmod(0o755)
                lp = fk_lld / "lld-link"
                lp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                lp.chmod(0o755)
                cb = _prepare_uefi_clang_bin(
                    Path(fake_keg) / "cache",
                    llvm_dirs=(str(fk_llvm),),
                    lld_dirs=(str(fk_lld),),
                )
                self.assertIsNotNone(cb)
                assert cb is not None
                self.assertTrue(cb.endswith(os.sep))
                for req_t in ("clang", "llvm-lib", "llvm-rc", "llvm-nm", "llvm-objcopy", "lld-link"):
                    self.assertTrue((Path(cb) / req_t).is_symlink())
                with mock.patch("uni.legacy_package._PREPEND_KEG_PATH_DIRS", (str(fk_llvm), str(fk_lld))):
                    with mock.patch("uni.legacy_package._PACKAGE_LLVM_KEG_DIRS", (str(fk_llvm),)):
                        with mock.patch("uni.legacy_package._PACKAGE_LLD_KEG_DIRS", (str(fk_lld),)):
                            with mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}, clear=False):
                                os.environ.pop("CLANG_BIN", None)
                                penv = _build_package_env(
                                    top=self.top,
                                    legacy_tree=r_beta.out_dir_abs / "package" / "legacy-tree",
                                    legacy_device=r_beta.out_dir_abs / "package" / "legacy-device",
                                    pkg_unixnu_out=r_beta.out_dir_abs / "package" / "unixnu-out",
                                    pkg_edk2=None,
                                    pkg_uefi=None,
                                    eff=r_beta.effective_config,
                                    adapter_cfg={},
                                    pkg_cfg={},
                                    jobs=4,
                                    gpu_backend="native",
                                    data_gib=90,
                                    unique_chip_id=None,
                                    skip_extract=True,
                                )
                psegs = penv["PATH"].split(os.pathsep)
                self.assertLess(psegs.index("/usr/bin"), psegs.index(str(fk_llvm)))
                self.assertTrue(penv["CLANG_BIN"].endswith(os.sep))
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")
            beta_dev_toml.write_text(orig_beta_dev, encoding="utf-8")
            order_log.unlink(missing_ok=True)
            for p in (edk2_src, ext / "edk2-deps", uefi_src, ext / "uefi-deps", nm_src, soc_src):
                shutil.rmtree(p, ignore_errors=True)
            (ext_up / "unixnu").unlink(missing_ok=True)
            (ext_up / "scripts" / "mock-fw-preflight.py").unlink(missing_ok=True)
            (ext_up / "scripts" / "mock-data-seed.py").unlink(missing_ok=True)
            (ext_dev / "scripts" / "extract-files.py").unlink(missing_ok=True)

    def test_26_package_audit_h1_m1_l1_l2_security_regressions(self) -> None:
        # H1: Password variant redaction (raw, JSON-escaped, repr, multi-line) without over-redacting short names
        multi_pw = 'LINE1_SECRET"QUOTE\nLINE2_SECRET_END'
        acc_json = validate_user_stdin_json(json.dumps({"name": "build", "password": multi_pw}))
        variants = extract_secret_variants(acc_json)
        escaped_pw = json.dumps(multi_pw)[1:-1]
        for sample in (
            f"raw={multi_pw}",
            f"json={escaped_pw}",
            f"line1=LINE1_SECRET\"QUOTE",
            f"line2=LINE2_SECRET_END",
        ):
            red = redact_secrets(sample, variants)
            for forbidden_frag in ("LINE1_SECRET", "LINE2_SECRET_END", escaped_pw):
                self.assertNotIn(forbidden_frag, red)
        # Ordinary log word matching short account name 'build' stays intact
        self.assertEqual(redact_secrets("build completed successfully", variants), "build completed successfully")

        # H1 end-to-end: FAIL_SEED and ECHO_ON_OK with JSON-escaped + multi-line password -> ZERO leaks in
        # stdout, stderr, data-seed.log, uni-output_*.log, package-plan.json, artifact-manifest.json
        self._setup_mock_legacy_fixture()
        ext = self.top / "external"
        ext_up = ext / "upstream"
        ext_dev = ext / "dev_overlay"
        (ext_dev / "board.toml").write_text(
            'schema_version = 2\n[board]\nname = "beta"\n[firmware] # inline comment\nsubmodules = ["Common/Mu"]\n',
            encoding="utf-8",
        )
        # L2: inline comment after [firmware] header still neutralizes submodules
        self.assertIn(
            '"submodules" = []',
            _strip_firmware_submodules_in_board_toml((ext_dev / "board.toml").read_text(encoding="utf-8")),
        )

        (ext_up / "scripts" / "leaky-seed.py").write_text(
            """#!/usr/bin/env python3
import argparse, json, os, pathlib, sys
p = argparse.ArgumentParser()
p.add_argument('os_img'); p.add_argument('output')
p.add_argument('--gib', type=int, required=True)
p.add_argument('--skip-setup', action='store_true')
p.add_argument('--user-stdin', action='store_true')
p.add_argument('--auto-login', action='store_true')
p.add_argument('--volume-uuid')
a = p.parse_args()
raw = sys.stdin.read()
acc = json.loads(raw)
pw = acc['password']
# Verify M1 env scrub in child
assert 'UNIXNU_LAB_USER' not in os.environ
assert 'UNIXNU_LAB_PASSWORD' not in os.environ
assert 'UNI_PKG_USER_STDIN' not in os.environ
# Deliberately echo raw, JSON-escaped, and per-line password to test redaction!
print('ECHO_RAW=' + pw)
print('ECHO_JSON=' + json.dumps(acc))
if os.environ.get('TEST_FAIL_SEED') == '1':
    print('error: seed crash with ' + pw, file=sys.stderr)
    sys.exit(2)
pathlib.Path(a.output).write_bytes(b'OK_SEED')
""",
            encoding="utf-8",
        )
        (ext_up / "unixnu").write_text(
            """#!/usr/bin/env python3
import os, pathlib, sys
argv = sys.argv[1:]
out_root = pathlib.Path(os.environ['UNIXNU_OUT'])
work = out_root / 'beta' / 'os_v2' / 'beta'
work.mkdir(parents=True, exist_ok=True)
if argv[0] == 'ipsw':
    img = out_root / 'ipsw' / 'OS.dmg'
    img.parent.mkdir(parents=True, exist_ok=True)
    img.write_bytes(b'OS')
    print(str(img))
elif argv[0] == 'build':
    if 'payload' in argv:
        (work / 'payload').mkdir(parents=True, exist_ok=True)
        (work / 'payload' / 'payload.img').write_bytes(b'PAY')
elif argv[0] == 'bootimg':
    pathlib.Path(argv[argv.index('-o') + 1]).write_bytes(b'BOOT')
""",
            encoding="utf-8",
        )
        (ext_up / "unixnu").chmod(0o755)

        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")

        # M1: _validate_legacy_adapter rejects secret keys in env and bootstrap_env
        for bad_la in (
            '[kernel.legacy_adapter.env]\nUNIXNU_LAB_PASSWORD = "x"\n',
            '[kernel.legacy_adapter.bootstrap_env]\nMY_SECRET_TOKEN = "x"\n',
        ):
            b_toml.write_text(
                'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n' + bad_la,
                encoding="utf-8",
            )
            with self.assertRaises(SchemaError):
                resolve_target(self.top, "uni_beta-os_v2-reference")

        b_toml.write_text(
            """schema_version = 1
[board]
defconfig = "beta_defconfig"
[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []
[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
device_dir_rel = "external/dev_overlay"
raw_kernel_output = "build/obj/mach"
[package]
tool_entry = "build/bin/uni-legacy-package"
legacy_root = "external/upstream"
device_dir_rel = "external/dev_overlay"
os_arg = "os_v2"
os_profile_rel = "profiles/os/os_v2/profile.toml"
default_ram = "8gb"
allowed_ram_targets = ["8gb"]
default_data_gib = 90
data_seed_tool = "scripts/leaky-seed.py"
skip_setup = true
auto_login = true
skip_extract = true
""",
            encoding="utf-8",
        )
        try:
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            kobj = r_beta.out_dir_abs / "kernel" / "obj"
            kobj.mkdir(parents=True, exist_ok=True)
            (kobj / "kernel.macho").write_bytes(b"MACHO")
            (kobj / "kernel.json").write_text(
                json.dumps({"candidate_sha256": hashlib.sha256(b"MACHO").hexdigest()}) + "\n",
                encoding="utf-8",
            )

            # L1: direct uni-legacy-package rejects +8 on --data-gib and -j
            pkg_bin = str(self.top / "build" / "bin" / "uni-legacy-package")
            for bad_args in (["--data-gib", "+8"], ["-j", "+4"], ["--data-gib", "0"]):
                p_bad = subprocess.run(
                    [sys.executable, "-B", pkg_bin, *bad_args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(p_bad.returncode, 0, msg=f"Should reject {bad_args}")

            # Run both FAIL_SEED and ECHO_ON_OK through run_legacy_package_build + run_package redaction check
            eff_path = self.top / run_nothing(r_beta)["effective_config"]
            for fail_mode in ("1", "0"):
                (r_beta.out_dir_abs / "package" / "data.dbr").unlink(missing_ok=True)
                out_buf, err_buf = io.StringIO(), io.StringIO()
                cap_logger = Logger(no_color=True, stdout=out_buf, stderr=err_buf)
                with mock.patch.dict(
                    os.environ,
                    {
                        "TEST_FAIL_SEED": fail_mode,
                        "UNIXNU_LAB_USER": "stray_user",
                        "UNIXNU_LAB_PASSWORD": "stray_password",
                        "UNI_PKG_USER_STDIN": "1",
                    },
                ):
                    if fail_mode == "1":
                        with mock.patch("os.geteuid", return_value=0):
                            with self.assertRaises(BuildExecutionError) as cm_fail:
                                run_legacy_package_build(
                                    top=self.top,
                                    out_dir=r_beta.out_dir_abs,
                                    effective_config_path=eff_path,
                                    init_data=True,
                                    user_stdin_json=acc_json,
                                    logger=cap_logger,
                                )
                        combined_check = str(cm_fail.exception) + out_buf.getvalue() + err_buf.getvalue()
                    else:
                        with mock.patch("os.geteuid", return_value=0):
                            run_legacy_package_build(
                                top=self.top,
                                out_dir=r_beta.out_dir_abs,
                                effective_config_path=eff_path,
                                init_data=True,
                                user_stdin_json=acc_json,
                                logger=cap_logger,
                            )
                        combined_check = out_buf.getvalue() + err_buf.getvalue()

                seed_log = r_beta.out_dir_abs / "package" / "logs" / "data-seed.log"
                self.assertTrue(seed_log.is_file())
                seed_log_txt = seed_log.read_text(encoding="utf-8")
                self.assertIn("<redacted>", seed_log_txt)
                all_texts = [combined_check, seed_log_txt]
                for mf in (
                    r_beta.out_dir_abs / "manifests" / "artifact-manifest.json",
                    r_beta.out_dir_abs / "package" / "package.manifest.json",
                ):
                    if mf.is_file():
                        all_texts.append(mf.read_text(encoding="utf-8"))
                for blob in all_texts:
                    for frag in ("LINE1_SECRET", "LINE2_SECRET_END", escaped_pw, multi_pw):
                        self.assertNotIn(frag, blob)

            # Verify run_package itself scrubs env, keeps controlling session (process_group=0 for macOS sudo tty_tickets),
            # uses a dedicated process group for killpg, and redacts raw/json/multi-line secrets in uni-output_*.log + errors
            parent_sid = os.getsid(0)
            leaky_tool = self.top / "device" / "acme" / "beta" / "leaky_pkg_tool.py"
            leaky_tool.write_text(
                f"#!/usr/bin/env python3\nimport json, os, sys\n"
                f"assert 'UNIXNU_LAB_USER' not in os.environ\n"
                f"assert 'UNIXNU_LAB_PASSWORD' not in os.environ\n"
                f"assert 'UNI_PKG_USER_STDIN' not in os.environ\n"
                f"assert os.getsid(0) == {parent_sid}\n"
                f"assert os.getpgrp() == os.getpid()\n"
                f"acc = json.loads(sys.stdin.read())\n"
                f"print('RAW=' + acc['password'])\n"
                f"print('JSON=' + json.dumps(acc))\n"
                f"print('error: crash ' + acc['password'], file=sys.stderr)\n"
                f"sys.exit(3)\n",
                encoding="utf-8",
            )
            leaky_tool.chmod(0o755)
            b_toml.write_text(
                'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n'
                '[package]\ntool_entry = "leaky_pkg_tool.py"\n',
                encoding="utf-8",
            )
            try:
                r_rp = resolve_target(self.top, "uni_beta-os_v2-reference")
                out_rp, err_rp = io.StringIO(), io.StringIO()
                rp_logger = Logger(no_color=True, stdout=out_rp, stderr=err_rp)
                with mock.patch.dict(
                    os.environ,
                    {
                        "UNIXNU_LAB_USER": "stray_u",
                        "UNIXNU_LAB_PASSWORD": "stray_p",
                        "UNI_PKG_USER_STDIN": "1",
                    },
                ):
                    with self.assertRaises(BuildExecutionError) as cm_rp:
                        run_package(r_rp, user_stdin_json=acc_json, logger=rp_logger)
                rp_blobs = [str(cm_rp.exception), out_rp.getvalue(), err_rp.getvalue()]
                for log_f in (r_rp.out_dir_abs / "logs").glob("uni-output_*.log"):
                    rp_blobs.append(log_f.read_text(encoding="utf-8", errors="replace"))
                for blob in rp_blobs:
                    for frag in ("LINE1_SECRET", "LINE2_SECRET_END", escaped_pw, multi_pw):
                        self.assertNotIn(frag, blob)
            finally:
                leaky_tool.unlink(missing_ok=True)
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")
            (ext_up / "unixnu").unlink(missing_ok=True)
            (ext_up / "scripts" / "leaky-seed.py").unlink(missing_ok=True)

    def _build_synthetic_vroot_header(
        self, raw_image: bytes, *, bad_table: bool = False
    ) -> tuple[bytes, str, str]:
        self.assertEqual(len(raw_image) % 4096, 0)
        img_digest = hashlib.sha256(raw_image).digest()
        table = b"".join(
            hashlib.sha256(raw_image[i : i + 4096]).digest()
            for i in range(0, len(raw_image), 4096)
        )
        table_digest = hashlib.sha256(table).digest()
        if bad_table:
            table_digest = bytes([table_digest[0] ^ 0xFF]) + table_digest[1:]
        key_digest = hashlib.sha256(b"synthetic-trusted-key").digest()
        hdr = bytearray(544)
        hdr[0:8] = b"VROOT01\x00"
        hdr[56:88] = img_digest
        hdr[88:120] = table_digest
        hdr[120:152] = key_digest
        return bytes(hdr), img_digest.hex(), table_digest.hex()

    def test_30_userdata_schema_partition_budget_and_vroot_verification(self) -> None:
        # 1. Partition budget math (112 GiB + 17,603,493,888 B root -> exact 93 GiB max_data_gib)
        budget = compute_partition_budget(
            partition_gib=112,
            root_image_bytes=17_603_493_888,
            guard_blocks=1024,
            reserve_mib=1024,
        )
        self.assertEqual(budget["partition_bytes"], 120_259_084_288)
        self.assertEqual(budget["avail_bytes"], 101_577_654_272)
        self.assertEqual(budget["max_fit_gib"], 94)
        self.assertEqual(budget["max_data_gib"], 93)

        with self.assertRaises(BuildExecutionError):
            compute_partition_budget(
                partition_gib=16,
                root_image_bytes=17_603_493_888,
                guard_blocks=1024,
                reserve_mib=1024,
            )

        # 2. Key-independent VerifiedRoot hashes.bin + manifest.header.bin verification
        vroot_tmp = self.top / "out" / "test_vroot_tmp"
        vroot_tmp.mkdir(parents=True, exist_ok=True)
        try:
            raw_img = (b"A" * 4096) + (b"B" * 4096) + (b"C" * 4096)
            dmg_p = vroot_tmp / "os.dmg"
            dmg_p.write_bytes(raw_img)
            hdr_bytes, exp_img_sha, exp_tbl_sha = self._build_synthetic_vroot_header(raw_img)
            hdr_p = vroot_tmp / "manifest.header.bin"
            hdr_p.write_bytes(hdr_bytes)

            parsed = parse_manifest_header(hdr_p)
            self.assertEqual(parsed["image_sha256"], exp_img_sha)
            self.assertEqual(parsed["table_sha256"], exp_tbl_sha)

            hashes_p = vroot_tmp / "OS.vroot.hashes.bin"
            res = generate_and_verify_vroot_hashes(
                object_name="OS.vroot",
                dmg_path=dmg_p,
                manifest_header_path=hdr_p,
                hashes_out_path=hashes_p,
            )
            self.assertTrue(hashes_p.is_file())
            self.assertEqual(hashes_p.stat().st_size, 3 * 32)
            self.assertEqual(res["blocks"], 3)
            self.assertEqual(res["image_sha256"], exp_img_sha)
            self.assertEqual(res["table_sha256"], exp_tbl_sha)
            self.assertEqual(hashlib.sha256(hashes_p.read_bytes()).hexdigest(), exp_tbl_sha)

            # Corrupt table_hash in manifest.header.bin[88:120] -> must fail & remove hashes.bin
            bad_tbl_hdr, _, _ = self._build_synthetic_vroot_header(raw_img, bad_table=True)
            bad_tbl_p = vroot_tmp / "bad_table.header.bin"
            bad_tbl_p.write_bytes(bad_tbl_hdr)
            bad_out = vroot_tmp / "bad_table.hashes.bin"
            with self.assertRaises(BuildExecutionError) as cm_tbl:
                generate_and_verify_vroot_hashes(
                    object_name="OS.vroot",
                    dmg_path=dmg_p,
                    manifest_header_path=bad_tbl_p,
                    hashes_out_path=bad_out,
                )
            self.assertIn("table_hash mismatch", str(cm_tbl.exception))
            self.assertFalse(bad_out.exists())

            # Corrupt 1 byte in DMG -> must fail on image_sha256[56:88] & remove hashes.bin
            corrupt_dmg = vroot_tmp / "corrupt.dmg"
            corrupt_dmg.write_bytes(b"Z" + raw_img[1:])
            bad_img_out = vroot_tmp / "bad_img.hashes.bin"
            with self.assertRaises(BuildExecutionError) as cm_img:
                generate_and_verify_vroot_hashes(
                    object_name="OS.vroot",
                    dmg_path=corrupt_dmg,
                    manifest_header_path=hdr_p,
                    hashes_out_path=bad_img_out,
                )
            self.assertIn("image_sha256 mismatch", str(cm_img.exception))
            self.assertFalse(bad_img_out.exists())

            # Corrupt magic / truncated header -> must fail
            trunc_p = vroot_tmp / "trunc.header.bin"
            trunc_p.write_bytes(b"VROOT01\x00" + b"\x00" * 100)
            with self.assertRaises(BuildExecutionError):
                parse_manifest_header(trunc_p)
            bad_magic_p = vroot_tmp / "badmagic.header.bin"
            bad_magic_p.write_bytes(b"NOTVROOT" + b"\x00" * 536)
            with self.assertRaises(BuildExecutionError):
                parse_manifest_header(bad_magic_p)
        finally:
            shutil.rmtree(vroot_tmp, ignore_errors=True)

        # 3. Schema validation: strict keys, secret rejection, max 4 objects, positive ints, rel paths
        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        bad_snippets = [
            '[userdata]\nunknown_key = true\n',
            '[userdata]\ndefault_partition_gib = 0\n',
            '[userdata]\nreserve_mib = -1\n',
            '[userdata]\nguard_blocks = 0\n',
            '[userdata]\nextra_env = { PRIVATE_KEY = "nope" }\n',
            '[userdata]\nobjects = [{ name = "a", ipsw_member = "OS", manifest_header_rel = "../escape.bin" }]\n',
            '[userdata]\nobjects = [{ name = "dup", ipsw_member = "OS", manifest_header_rel = "a.bin" }, { name = "dup", ipsw_member = "App", manifest_header_rel = "b.bin" }]\n',
            '[userdata]\nobjects = ['
            + ", ".join(
                f'{{ name = "o{i}", ipsw_member = "M{i}", manifest_header_rel = "h{i}.bin" }}'
                for i in range(5)
            )
            + "]\n",
        ]
        try:
            for snip in bad_snippets:
                b_toml.write_text(
                    'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n' + snip,
                    encoding="utf-8",
                )
                with self.assertRaises(SchemaError, msg=f"Should reject: {snip}"):
                    resolve_target(self.top, "uni_beta-os_v2-reference")
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")

    def test_31_userdata_cli_dry_run_end_to_end_hygiene_and_isolation(self) -> None:
        self._setup_mock_legacy_fixture()
        ext_up = self.top / "external" / "upstream"
        ext_dev = self.top / "external" / "dev_overlay"
        (ext_dev / "board.toml").write_text(
            'schema_version = 2\n[board]\nname = "beta"\nos_profile = "os_v2"\n'
            '[kernel]\ndefconfig = "beta_defconfig"\n',
            encoding="utf-8",
        )

        # Synthetic raw OS disk image + verified sidecars + .aea archive inside shared out/ipsw/
        raw_os = (b"\x11" * 4096) + (b"\x22" * 4096) + (b"\x33" * 4096) + (b"\x44" * 4096)
        hdr_bytes, exp_img_sha, exp_tbl_sha = self._build_synthetic_vroot_header(raw_os)
        pol_dir = ext_dev / "scripts" / "policies" / "os_v2" / "OS"
        pol_dir.mkdir(parents=True, exist_ok=True)
        (pol_dir / "manifest.header.bin").write_bytes(hdr_bytes)

        shared_ipsw = self.top / "out" / "ipsw" / "testbuild"
        shared_ipsw.mkdir(parents=True, exist_ok=True)
        dmg_file = shared_ipsw / "os_image.dmg"
        aea_file = shared_ipsw / "os_image.dmg.aea"
        dmg_json = shared_ipsw / "os_image.dmg.json"
        aea_json = shared_ipsw / "os_image.dmg.aea.json"
        dmg_file.write_bytes(raw_os)
        aea_file.write_bytes(b"FAKE-AEA-ARCHIVE-BYTES")
        aea_sha = hashlib.sha256(aea_file.read_bytes()).hexdigest()
        aea_json.write_text(
            json.dumps({"component": "OS", "member": "os_image.dmg.aea", "size": aea_file.stat().st_size, "sha256": aea_sha}) + "\n",
            encoding="utf-8",
        )
        dmg_json.write_text(
            json.dumps({"member": "os_image.dmg.aea", "aea_sha256": aea_sha, "size": len(raw_os), "sha256": exp_img_sha}) + "\n",
            encoding="utf-8",
        )

        # Mock unixnu entrypoint supporting `ipsw fetch` and `build userdata` with --object checks
        (ext_up / "unixnu").write_text(
            f"""#!/usr/bin/env python3
import hashlib, json, os, pathlib, sys

args = sys.argv[1:]
if "ipsw" in args and "fetch" in args:
    print({str(dmg_file)!r}, flush=True)
    sys.exit(0)

if "build" in args and "userdata" in args:
    out_root = pathlib.Path(args[args.index("--out") + 1])
    objs = []
    for i, tok in enumerate(args):
        if tok == "--object" and i + 1 < len(args):
            name, _, fpath = args[i + 1].partition("=")
            p = pathlib.Path(fpath)
            assert p.is_file(), f"missing object file {{p}}"
            objs.append({{"name": name, "size": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}})
    assert any(o["name"] == "OS.vroot" for o in objs), f"missing OS.vroot in {{objs}}"
    work = out_root / "beta" / "os_v2" / "beta" / "userdata"
    work.mkdir(parents=True, exist_ok=True)
    img_p = work / "userdata-root.img"
    payload = b"SHNGROOT" + b"\\x00" * (4096 - 8)
    img_p.write_bytes(payload)
    rep_sha = hashlib.sha256(payload).hexdigest()
    if os.environ.get("TEST_FORGE_IMAGE_SHA") == "1":
        rep_sha = "0" * 64
    rep = {{
        "image_bytes": len(payload),
        "image_sha256": rep_sha,
        "manifest_sha256": hashlib.sha256(payload).hexdigest(),
        "windows": [{{"name": "OS", "offset": 1048576, "size": {len(raw_os)}, "sha256": {exp_img_sha!r}}}],
        "objects": objs,
        "userdata_bytes": 120259084288,
        "flash_command": f"fastboot flash userdata {{img_p}}",
        "source": "local",
        "hardware_tested": False,
    }}
    (work / "userdata-root.json").write_text(json.dumps(rep, indent=2) + "\\n", encoding="utf-8")
    sys.exit(0)

sys.exit(f"unexpected mock unixnu args: {{args}}")
""",
            encoding="utf-8",
        )
        (ext_up / "unixnu").chmod(0o755)

        # Fake zstd executable on PATH so --compress is tested even if host lacks zstd
        fake_bin = self.top / "out" / "fake_zstd_bin"
        fake_bin.mkdir(parents=True, exist_ok=True)
        fake_zstd = fake_bin / "zstd"
        fake_zstd.write_text(
            """#!/usr/bin/env python3
import pathlib, sys
args = sys.argv[1:]
out_p = pathlib.Path(args[args.index("-o") + 1])
in_p = pathlib.Path(args[args.index("-o") - 1])
out_p.write_bytes(b"ZSTD:" + in_p.read_bytes()[:64])
""",
            encoding="utf-8",
        )
        fake_zstd.chmod(0o755)

        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        b_toml.write_text(
            """schema_version = 1
[board]
defconfig = "beta_defconfig"
[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []
[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
device_dir_rel = "external/dev_overlay"
raw_kernel_output = "build/obj/mach"
[userdata]
tool_entry = "build/bin/uni-legacy-userdata"
legacy_root = "external/upstream"
device_dir_rel = "external/dev_overlay"
os_arg = "os_v2"
os_profile_rel = "profiles/os/os_v2/profile.toml"
default_partition_gib = 112
reserve_mib = 1024
guard_blocks = 1024
compress = false

[[userdata.objects]]
name = "OS.vroot"
ipsw_member = "OS"
manifest_header_rel = "scripts/policies/os_v2/OS/manifest.header.bin"
""",
            encoding="utf-8",
        )
        try:
            # 1. Strict positive int check on uni-legacy-userdata CLI
            ud_bin = str(self.top / "build" / "bin" / "uni-legacy-userdata")
            for bad_args in (["--partition-gib", "+112"], ["--partition-gib", "0"], ["-j", "+2"]):
                p_bad = subprocess.run(
                    [sys.executable, "-B", ud_bin, *bad_args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(p_bad.returncode, 0, msg=f"Should reject {bad_args}")

            # 2. --compress + --no-compress mutual exclusion in uni CLI
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_mut = cli_main(
                    [
                        "--top", str(self.top), "--no-color", "-q",
                        "build", "--target", "uni_beta-os_v2-reference",
                        "--compress", "--no-compress", "userdata",
                    ]
                )
            self.assertNotEqual(rc_mut, 0)

            # 3. --dry-run validates headers & writes clean userdata-plan.json without running unixnu
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_dry = cli_main(
                    [
                        "--top", str(self.top), "--no-color", "-q",
                        "build", "--target", "uni_beta-os_v2-reference",
                        "--dry-run", "userdata",
                    ]
                )
            self.assertEqual(rc_dry, 0)
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            plan_file = r_beta.out_dir_abs / "userdata" / "logs" / "userdata-plan.json"
            self.assertTrue(plan_file.is_file())
            plan_txt = plan_file.read_text(encoding="utf-8")
            self.assertNotIn(str(self.top), plan_txt)
            plan_obj = json.loads(plan_txt)
            self.assertTrue(plan_obj["dry_run"])
            self.assertEqual(plan_obj["objects"][0]["expected_table_sha256"], exp_tbl_sha)
            art_dry = json.loads(
                (r_beta.out_dir_abs / "manifests" / "artifact-manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(art_dry["tasks"]["userdata"]["status"], "dry_run")

            # 3b. Forged image_sha256 in userdata-root.json MUST fail BEFORE publishing userdata-root.img
            ud_dir = r_beta.out_dir_abs / "userdata"
            pub_img = ud_dir / "userdata-root.img"
            with mock.patch.dict(os.environ, {"TEST_FORGE_IMAGE_SHA": "1"}):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc_forge = cli_main(
                        [
                            "--top", str(self.top), "--no-color", "-q",
                            "build", "--target", "uni_beta-os_v2-reference",
                            "--partition-gib", "112", "--no-compress",
                            "userdata",
                        ]
                    )
            self.assertNotEqual(rc_forge, 0)
            self.assertFalse(pub_img.exists(), "Unverified userdata-root.img must not be published on SHA mismatch")
            self.assertTrue(dmg_file.is_file())

            # 4. Full end-to-end build with --partition-gib 112 --compress --delete-aea-after --delete-decrypted-after
            with mock.patch.dict(os.environ, {"PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}"}):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc_ok = cli_main(
                        [
                            "--top", str(self.top), "--no-color", "-q",
                            "build", "--target", "uni_beta-os_v2-reference",
                            "--partition-gib", "112", "--compress",
                            "--delete-aea-after", "--delete-decrypted-after",
                            "userdata",
                        ]
                    )
            self.assertEqual(rc_ok, 0)

            pub_zst = ud_dir / "userdata-root.img.zst"
            pub_json = ud_dir / "userdata-root.json"
            pub_sums = ud_dir / "SHA256SUMS"
            for f in (pub_img, pub_zst, pub_json, pub_sums):
                self.assertTrue(f.is_file(), msg=f"Missing {f}")

            # Zero host absolute paths in userdata-root.json & userdata-plan.json
            ud_json_txt = pub_json.read_text(encoding="utf-8")
            self.assertNotIn(str(self.top), ud_json_txt)
            ud_report = json.loads(ud_json_txt)
            self.assertEqual(ud_report["verified_objects"][0]["table_sha256"], exp_tbl_sha)
            self.assertTrue(ud_report["compressed"])
            self.assertEqual(ud_report["max_data_gib"], 109)  # 4096 B synthetic root in 112 GiB -> 109 GiB
            self.assertEqual(
                ud_report["flash_command"],
                f"fastboot flash userdata {r_beta.out_dir_rel}/userdata/userdata-root.img",
            )

            # Verify SHA256SUMS matches every published file
            sums_lines = [ln.strip() for ln in pub_sums.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(sums_lines), 3)
            for ln in sums_lines:
                digest, fname = ln.split("  ", 1)
                self.assertEqual(hashlib.sha256((ud_dir / fname).read_bytes()).hexdigest(), digest)

            # Verify artifact-manifest.json records status=ok and max_data_gib
            art_ok = json.loads(
                (r_beta.out_dir_abs / "manifests" / "artifact-manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(art_ok["tasks"]["userdata"]["status"], "ok")
            self.assertEqual(art_ok["tasks"]["userdata"]["details"]["max_data_gib"], 109)

            # Verify disk hygiene: .aea deleted, .dmg deleted (--delete-decrypted-after), BOTH .json sidecars PRESERVED!
            self.assertFalse(aea_file.exists())
            self.assertFalse(dmg_file.exists())
            self.assertTrue(dmg_json.is_file())
            self.assertTrue(aea_json.is_file())

            # Verify spotless isolation: zero __pycache__ inside external/
            pycaches = list((self.top / "external").rglob("__pycache__"))
            self.assertEqual(pycaches, [])
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")
            (ext_up / "unixnu").unlink(missing_ok=True)
            (ext_dev / "board.toml").unlink(missing_ok=True)
            shutil.rmtree(ext_dev / "scripts" / "policies", ignore_errors=True)
            shutil.rmtree(shared_ipsw, ignore_errors=True)
            shutil.rmtree(fake_bin, ignore_errors=True)

    def test_32_package_boot_menu_timeout_and_theme(self) -> None:
        import tomllib

        # 1. Direct helper test: patches both [payload] (missing timeout) and [os_overrides.<p>.payload] (existing timeout)
        sample_board = (
            'schema_version = 2\n'
            '[board]\nname = "beta"\nos_profile = "os_v2"\n'
            '[payload]\nsize_mib = 208\n'
            '["os_overrides"."os_v2"."payload"]\n'
            '"timeout" = 1\n'
            '"size_mib" = 256\n'
        )
        patched = _patch_board_toml_payload_timeout(sample_board, 10)
        parsed = tomllib.loads(patched)
        self.assertEqual(parsed["payload"]["timeout"], 10)
        self.assertEqual(parsed["os_overrides"]["os_v2"]["payload"]["timeout"], 10)
        self.assertEqual(parsed["os_overrides"]["os_v2"]["payload"]["size_mib"], 256)
        with self.assertRaises(SchemaError):
            _patch_board_toml_payload_timeout(sample_board, -1)

        # 2. Schema validation rejects negative/bool timeout and invalid theme
        b_toml = self.top / "device" / "acme" / "beta" / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        try:
            for bad_pkg in (
                "[package]\nboot_menu_timeout = -1\n",
                "[package]\nboot_menu_timeout = true\n",
                '[package]\nboot_menu_theme = "fancy"\n',
            ):
                b_toml.write_text(
                    'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n' + bad_pkg,
                    encoding="utf-8",
                )
                with self.assertRaises(SchemaError, msg=f"Should reject {bad_pkg}"):
                    resolve_target(self.top, "uni_beta-os_v2-reference")

            # 3. End-to-end staging + forwarding via m package (source board.toml remains untouched!)
            self._setup_mock_legacy_fixture()
            ext_up = self.top / "external" / "upstream"
            ext_dev = self.top / "external" / "dev_overlay"
            src_board_path = ext_dev / "board.toml"
            src_board_path.write_text(
                sample_board + '[kernel]\ndefconfig = "beta_defconfig"\n',
                encoding="utf-8",
            )
            capture_json = self.top / "out" / "boot_menu_capture.json"
            capture_json.parent.mkdir(parents=True, exist_ok=True)
            (ext_up / "unixnu").write_text(
                f"""#!/usr/bin/env python3
import json, os, pathlib, sys, tomllib

args = sys.argv[1:]
dev_dir = pathlib.Path(args[args.index("-D") + 1])
out_root = pathlib.Path(args[args.index("--out") + 1])
if "payload" in args:
    bdata = tomllib.loads((dev_dir / "board.toml").read_text(encoding="utf-8"))
    rec = {{
        "env_theme": os.environ.get("UNIXNU_BOOT_MENU_THEME"),
        "cli_theme": args[args.index("--boot-menu-theme") + 1] if "--boot-menu-theme" in args else None,
        "payload_timeout": bdata.get("payload", {{}}).get("timeout"),
        "override_timeout": bdata.get("os_overrides", {{}}).get("os_v2", {{}}).get("payload", {{}}).get("timeout"),
    }}
    pathlib.Path({str(capture_json)!r}).write_text(json.dumps(rec) + "\\n", encoding="utf-8")
    pdir = out_root / "beta" / "os_v2" / "beta" / "payload"
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "payload.img").write_bytes(b"PAYLOAD")
elif "bootimg" in args:
    out_p = pathlib.Path(args[args.index("-o") + 1])
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_bytes(b"BOOTIMG")
sys.exit(0)
""",
                encoding="utf-8",
            )
            (ext_up / "unixnu").chmod(0o755)

            b_toml.write_text(
                """schema_version = 1
[board]
defconfig = "beta_defconfig"
[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []
[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
device_dir_rel = "external/dev_overlay"
raw_kernel_output = "build/obj/mach"
[package]
tool_entry = "build/bin/uni-legacy-package"
legacy_root = "external/upstream"
device_dir_rel = "external/dev_overlay"
os_arg = "os_v2"
os_profile_rel = "profiles/os/os_v2/profile.toml"
default_ram = "8gb"
allowed_ram_targets = ["8gb"]
skip_extract = true
boot_menu_timeout = 10
boot_menu_theme = "oc-like"
""",
                encoding="utf-8",
            )
            r_beta = resolve_target(self.top, "uni_beta-os_v2-reference")
            kobj = r_beta.out_dir_abs / "kernel" / "obj"
            kobj.mkdir(parents=True, exist_ok=True)
            (kobj / "kernel.macho").write_bytes(b"MACHO")
            (kobj / "kernel.json").write_text(
                json.dumps({"candidate_sha256": hashlib.sha256(b"MACHO").hexdigest()}) + "\n",
                encoding="utf-8",
            )

            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_ok = cli_main(
                    [
                        "--top", str(self.top), "--no-color", "-q",
                        "build", "--target", "uni_beta-os_v2-reference",
                        "package",
                    ]
                )
            self.assertEqual(rc_ok, 0)
            cap = json.loads(capture_json.read_text(encoding="utf-8"))
            self.assertEqual(cap["env_theme"], "oc-like")
            self.assertEqual(cap["cli_theme"], "oc-like")
            self.assertEqual(cap["payload_timeout"], 10)
            self.assertEqual(cap["override_timeout"], 10)
            # Source external/dev_overlay/board.toml must remain untouched!
            orig_parsed = tomllib.loads(src_board_path.read_text(encoding="utf-8"))
            self.assertEqual(orig_parsed["os_overrides"]["os_v2"]["payload"]["timeout"], 1)

            # GRUB must reach both the subprocess environment and payload args.
            from unittest.mock import patch
            for source in ("config", "env", "cli"):
                with self.subTest(source=source), patch.dict(os.environ):
                    os.environ.pop("UNIXNU_BOOT_MENU_THEME", None)
                    if source == "config":
                        b_toml.write_text(b_toml.read_text().replace('"oc-like"', '"grub"'))
                    else:
                        b_toml.write_text(b_toml.read_text().replace('"grub"', '"oc-like"'))
                    if source == "env":
                        os.environ["UNIXNU_BOOT_MENU_THEME"] = "grub"
                    extra = ["--boot-menu-theme", "grub"] if source == "cli" else []
                    capture_json.unlink(missing_ok=True)
                    rc = cli_main(["--top", str(self.top), "--no-color", "-q", "build",
                                   "--target", "uni_beta-os_v2-reference", *extra, "package"])
                    self.assertEqual(rc, 0)
                    captured = json.loads(capture_json.read_text())
                    self.assertEqual(captured["env_theme"], "grub")
                    self.assertEqual(captured["cli_theme"], "grub")

            # CLI overrides work and invalid CLI values fail cleanly
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_ov = cli_main(
                    [
                        "--top", str(self.top), "--no-color", "-q",
                        "build", "--target", "uni_beta-os_v2-reference",
                        "--boot-menu-timeout", "7", "--boot-menu-theme", "default",
                        "package",
                    ]
                )
            self.assertEqual(rc_ov, 0)
            cap_ov = json.loads(capture_json.read_text(encoding="utf-8"))
            self.assertEqual(cap_ov["env_theme"], "default")
            self.assertEqual(cap_ov["cli_theme"], "default")
            self.assertEqual(cap_ov["payload_timeout"], 7)
            self.assertEqual(cap_ov["override_timeout"], 7)

            pkg_bin = str(self.top / "build" / "bin" / "uni-legacy-package")
            for bad_cli in (["--boot-menu-timeout", "-1"], ["--boot-menu-timeout", "+5"]):
                p_bad = subprocess.run(
                    [sys.executable, "-B", pkg_bin, *bad_cli],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(p_bad.returncode, 0, msg=f"Should reject {bad_cli}")
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")
            (self.top / "external" / "upstream" / "unixnu").unlink(missing_ok=True)
            (self.top / "external" / "dev_overlay" / "board.toml").unlink(missing_ok=True)
            (self.top / "out" / "boot_menu_capture.json").unlink(missing_ok=True)

    def test_33_legacy_adapter_driver_patches_cow_isolation_and_invalidation(self) -> None:
        self._setup_mock_legacy_fixture()
        drv_src = self.top / "external" / "drivers" / "CoreDrv" / "CoreDrv.cpp"
        orig_drv_text = "// drv\nstatic const char *part = \"old\";\n"
        drv_src.write_text(orig_drv_text, encoding="utf-8")

        dev_dir = self.top / "device" / "acme" / "beta"
        pdir = dev_dir / "patches" / "coredrv"
        pdir.mkdir(parents=True, exist_ok=True)
        patch_v1 = pdir / "0001-tweak.patch"
        patch_v1.write_text(
            "--- a/CoreDrv.cpp\n"
            "+++ b/CoreDrv.cpp\n"
            "@@ -1,2 +1,2 @@\n"
            " // drv\n"
            '-static const char *part = "old";\n'
            '+static const char *part = "patched_v1";\n',
            encoding="utf-8",
        )

        b_toml = dev_dir / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        try:
            # 1. Escaping patch path rejected by schema
            b_toml.write_text(
                """schema_version = 1
[board]
defconfig = "beta_defconfig"
[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []
[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
raw_kernel_output = "build/xnu/mach.unstripped"
[kernel.legacy_adapter.driver_patches]
"drivers/CoreDrv" = ["../escape.patch"]
""",
                encoding="utf-8",
            )
            with self.assertRaises(SchemaError):
                resolve_target(self.top, "uni_beta-os_v2-reference")

            # 2. Non-CoW target (missing from cow_dir_entries) fails cleanly
            b_toml.write_text(
                """schema_version = 1
[board]
defconfig = "beta_defconfig"
[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []
[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
raw_kernel_output = "build/xnu/mach.unstripped"
prelink_enabled = false
[kernel.legacy_adapter.symlink_dir_contents]
drivers = ["external/drivers"]
[kernel.legacy_adapter.driver_patches]
"drivers/CoreDrv" = ["patches/coredrv/0001-tweak.patch"]
""",
                encoding="utf-8",
            )
            r_nocow = resolve_target(self.top, "uni_beta-os_v2-reference")
            run_kernel_prep(r_nocow)
            eff_nocow = self.top / run_nothing(r_nocow)["effective_config"]
            with self.assertRaises(BuildExecutionError) as cm_nocow:
                run_legacy_adapter(
                    top=self.top,
                    effective_config_path=eff_nocow,
                    kernel_src=r_nocow.out_dir_abs / "kernel" / "src",
                    kernel_obj=r_nocow.out_dir_abs / "kernel" / "obj",
                    kernel_logs=r_nocow.out_dir_abs / "kernel" / "logs",
                    dry_run=True,
                    no_color=True,
                    quiet=True,
                )
            self.assertIn("cow_dir_entries", str(cm_nocow.exception))
            self.assertEqual(drv_src.read_text(encoding="utf-8"), orig_drv_text)

            # 3. Valid CoW target applies patch v1 cleanly, leaves source untouched, and records fingerprint
            b_toml.write_text(
                """schema_version = 1
[board]
defconfig = "beta_defconfig"
[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []
[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
cow_dir_entries = ["external/drivers/CoreDrv"]
raw_kernel_output = "build/xnu/mach.unstripped"
prelink_enabled = false
[kernel.legacy_adapter.symlink_dir_contents]
drivers = ["external/drivers"]
[kernel.legacy_adapter.driver_patches]
"drivers/CoreDrv" = ["patches/coredrv/0001-tweak.patch"]
""",
                encoding="utf-8",
            )
            r_ok = resolve_target(self.top, "uni_beta-os_v2-reference")
            run_kernel_prep(r_ok)
            eff_ok = self.top / run_nothing(r_ok)["effective_config"]
            res_v1 = run_legacy_adapter(
                top=self.top,
                effective_config_path=eff_ok,
                kernel_src=r_ok.out_dir_abs / "kernel" / "src",
                kernel_obj=r_ok.out_dir_abs / "kernel" / "obj",
                kernel_logs=r_ok.out_dir_abs / "kernel" / "logs",
                dry_run=True,
                no_color=True,
                quiet=True,
            )
            cow_cpp = r_ok.out_dir_abs / "kernel" / "legacy-tree" / "drivers" / "CoreDrv" / "CoreDrv.cpp"
            self.assertTrue(cow_cpp.is_file() and not cow_cpp.parent.is_symlink())
            self.assertIn('patched_v1', cow_cpp.read_text(encoding="utf-8"))
            self.assertEqual(drv_src.read_text(encoding="utf-8"), orig_drv_text)
            fp_v1 = res_v1["legacy_build_fingerprint"]

            # 4. Modifying patch invalidates CoW stamp + build fingerprint and re-stages fresh patched_v2
            patch_v1.write_text(
                "--- a/CoreDrv.cpp\n"
                "+++ b/CoreDrv.cpp\n"
                "@@ -1,2 +1,2 @@\n"
                " // drv\n"
                '-static const char *part = "old";\n'
                '+static const char *part = "patched_v2";\n',
                encoding="utf-8",
            )
            res_v2 = run_legacy_adapter(
                top=self.top,
                effective_config_path=eff_ok,
                kernel_src=r_ok.out_dir_abs / "kernel" / "src",
                kernel_obj=r_ok.out_dir_abs / "kernel" / "obj",
                kernel_logs=r_ok.out_dir_abs / "kernel" / "logs",
                dry_run=True,
                no_color=True,
                quiet=True,
            )
            self.assertIn('patched_v2', cow_cpp.read_text(encoding="utf-8"))
            self.assertNotEqual(res_v2["legacy_build_fingerprint"], fp_v1)
            self.assertEqual(drv_src.read_text(encoding="utf-8"), orig_drv_text)

            # 5. Broken patch hunk fails cleanly and does not leave a corrupt CoW copy behind
            patch_v1.write_text(
                "--- a/CoreDrv.cpp\n"
                "+++ b/CoreDrv.cpp\n"
                "@@ -1,2 +1,2 @@\n"
                " // drv\n"
                '-static const char *part = "nonexistent";\n'
                '+static const char *part = "broken";\n',
                encoding="utf-8",
            )
            with self.assertRaises(BuildExecutionError):
                run_legacy_adapter(
                    top=self.top,
                    effective_config_path=eff_ok,
                    kernel_src=r_ok.out_dir_abs / "kernel" / "src",
                    kernel_obj=r_ok.out_dir_abs / "kernel" / "obj",
                    kernel_logs=r_ok.out_dir_abs / "kernel" / "logs",
                    dry_run=True,
                    no_color=True,
                    quiet=True,
                )
            self.assertFalse(cow_cpp.parent.exists())
            self.assertEqual(drv_src.read_text(encoding="utf-8"), orig_drv_text)
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")
            shutil.rmtree(dev_dir / "patches" / "coredrv", ignore_errors=True)
            drv_src.write_text("// drv\n", encoding="utf-8")

    def test_34_usb_debug_schema_kernel_hooks_and_package_boot_args(self) -> None:
        import tomllib

        self._setup_mock_legacy_fixture()
        dev_dir = self.top / "device" / "acme" / "beta"
        b_toml = dev_dir / "BoardConfig.toml"
        orig_b = b_toml.read_text(encoding="utf-8")
        defcfg_p = dev_dir / "configs" / "beta_defconfig"
        orig_defcfg = defcfg_p.read_text(encoding="utf-8")
        ext_up = self.top / "external" / "upstream"
        ext_dev = self.top / "external" / "dev_overlay"

        # 1. Schema rejects unknown keys, secret keys, non-positive max_cmdline_bytes, escaping paths
        try:
            for bad_ud in (
                '[usb_debug]\nunknown_key = 1\n',
                '[usb_debug]\nsecret_token = "x"\n',
                '[usb_debug]\nmax_cmdline_bytes = 0\n',
                '[usb_debug]\nsrc_rel = "../outside"\n',
                '[usb_debug]\npatches = ["../escape.patch"]\n',
            ):
                b_toml.write_text(
                    'schema_version = 1\n[board]\ndefconfig = "beta_defconfig"\n' + bad_ud,
                    encoding="utf-8",
                )
                with self.assertRaises(SchemaError, msg=f"Should reject {bad_ud}"):
                    resolve_target(self.top, "uni_beta-os_v2-reference")

            # 2. Direct _patch_board_toml_kernel_args tests: swap, conflict rejection, cmdline cap
            sample_board = (
                'schema_version = 2\n'
                '[board]\nname = "beta"\nos_profile = "os_v2"\n'
                '[kernel]\ndefconfig = "beta_defconfig"\n'
                '["os_overrides"."os_v2"."payload"]\n'
                '"timeout" = 10\n'
                '"kernel_args" = ["debug=0x14e", "usb=1", "log=1"]\n'
                '["os_overrides"."os_v2"."payload"."install"]\n'
                '"confirm_args" = ["data-reset=1"]\n'
            )
            patched_b, ksum = _patch_board_toml_kernel_args(
                sample_board,
                boot_arg_remove=["usb=1"],
                boot_arg_add=["qcom-usb-debug=1"],
                max_cmdline_bytes=1000,
            )
            parsed_b = tomllib.loads(patched_b)
            ov_args = parsed_b["os_overrides"]["os_v2"]["payload"]["kernel_args"]
            self.assertNotIn("usb=1", ov_args)
            self.assertIn("qcom-usb-debug=1", ov_args)
            self.assertIn("os_overrides.os_v2.payload", ksum)

            # Conflict rejection: remaining usb=2 when boot_arg_remove=['usb=1']
            conflict_board = sample_board.replace('"usb=1"', '"usb=1", "usb=2"')
            with self.assertRaises(BuildExecutionError) as cm_conf:
                _patch_board_toml_kernel_args(
                    conflict_board,
                    boot_arg_remove=["usb=1"],
                    boot_arg_add=["qcom-usb-debug=1"],
                )
            self.assertIn("Conflicting boot argument", str(cm_conf.exception))

            # Cmdline byte cap enforced including install.confirm_args
            with self.assertRaises(BuildExecutionError) as cm_cap:
                _patch_board_toml_kernel_args(
                    sample_board,
                    boot_arg_remove=["usb=1"],
                    boot_arg_add=["qcom-usb-debug=1"],
                    max_cmdline_bytes=40,
                )
            self.assertIn("cmdline cap", str(cm_cap.exception))

            # String-aware bracket scanning handles ']' inside quoted args, and inline-table form fails closed
            bracket_board = (
                'schema_version = 2\n'
                '[board]\nname = "beta"\nos_profile = "os_v2"\n'
                '["os_overrides"."os_v2"."payload"]\n'
                '"kernel_args" = [\n'
                '  "foo=[bar]",\n'
                '  "usb=1",\n'
                ']\n'
            )
            patched_br, _ = _patch_board_toml_kernel_args(
                bracket_board,
                boot_arg_remove=["usb=1"],
                boot_arg_add=["qcom-usb-debug=1"],
            )
            self.assertEqual(
                tomllib.loads(patched_br)["os_overrides"]["os_v2"]["payload"]["kernel_args"],
                ["foo=[bar]", "qcom-usb-debug=1"],
            )
            inline_board = 'schema_version = 2\npayload = { kernel_args = ["usb=1"] }\n'
            with self.assertRaises(BuildExecutionError):
                _patch_board_toml_kernel_args(
                    inline_board,
                    boot_arg_remove=["usb=1"],
                    boot_arg_add=["qcom-usb-debug=1"],
                )

            # 3. Full kernel + package test: default-OFF no-op, opt-in ON hooks + archive + LD preservation + ON->OFF clean revert
            usb_src = self.top / "external" / "drivers" / "UsbDebugSrc"
            (usb_src / "include").mkdir(parents=True, exist_ok=True)
            (usb_src / "include" / "usb_dbg.h").write_text("#define USB_DBG 1\n", encoding="utf-8")

            # Add symlink_maps target for tree_patches (simulating kits/<board>/UsbProbe.cpp)
            pkg_src_dir = self.top / "external" / "dev_pkg_dir"
            pkg_src_dir.mkdir(parents=True, exist_ok=True)
            probe_cpp = pkg_src_dir / "UsbProbe.cpp"
            orig_probe = "void probe() {\n    start();\n}\n"
            probe_cpp.write_text(orig_probe, encoding="utf-8")

            # Create XNU patch + tree patch + glue + archive_script under device dir
            updir = dev_dir / "patches" / "usb-debug"
            updir.mkdir(parents=True, exist_ok=True)
            xnu_patch = updir / "0001-xnu-usb-debug.patch"
            # Target an existing file in mock kernel_common (check README / Makefile)
            kcommon_file = self.top / "kernel" / "common" / "Makefile"
            orig_kmake = kcommon_file.read_text(encoding="utf-8") if kcommon_file.is_file() else "all:\n\t@true\n"
            if not kcommon_file.is_file():
                kcommon_file.write_text(orig_kmake, encoding="utf-8")
            klines = orig_kmake.splitlines()
            ctx_lines = "".join(f" {ln}\n" for ln in klines)
            xnu_patch.write_text(
                f"--- a/Makefile\n"
                f"+++ b/Makefile\n"
                f"@@ -1,{len(klines)} +1,{len(klines) + 1} @@\n"
                f"{ctx_lines}"
                f"+# USB_DEBUG_PATCHED\n",
                encoding="utf-8",
            )
            tree_patch = updir / "0001-probe-guard.patch"
            tree_patch.write_text(
                "--- a/UsbProbe.cpp\n"
                "+++ b/UsbProbe.cpp\n"
                "@@ -1,3 +1,4 @@\n"
                " void probe() {\n"
                "+    if (usb_debug_on) return;\n"
                "     start();\n"
                " }\n",
                encoding="utf-8",
            )
            glue_c = updir / "UsbDebugGlue.c"
            glue_c.write_text("int usb_debug_glue(void) { return 0; }\n", encoding="utf-8")

            archive_script = updir / "build-usb-debug.py"
            archive_script.write_text(
                """#!/usr/bin/env python3
import argparse, json, os, pathlib
p = argparse.ArgumentParser()
p.add_argument("--src", required=True)
p.add_argument("--compile-record")
p.add_argument("--output", required=True)
p.add_argument("--glue")
args = p.parse_args()
assert os.environ.get("UNI_USB_DEBUG") == "1"
assert pathlib.Path(args.src).is_dir()
if args.compile_record:
    assert pathlib.Path(args.compile_record).is_file()
if args.glue:
    assert pathlib.Path(args.glue).is_file()
out = pathlib.Path(args.output)
out.parent.mkdir(parents=True, exist_ok=True)
out.write_bytes(b"!<arch>\\nUSBDEBUGARCHIVE")
""",
                encoding="utf-8",
            )

            # Mock legacy link script with EXTRA_CFLAGS=${XNU_EXTRA_CFLAGS:-...} fallback and env recording
            link_capture = self.top / "out" / "usb_debug_link_capture.json"
            (ext_up / "scripts" / "mock-xnu-usb.sh").write_text(
                f"""#!/usr/bin/env bash
set -euo pipefail
EXTRA_CFLAGS=${{XNU_EXTRA_CFLAGS:--Wno-reserved-identifier -Wno-ms-bitfield-padding}}
mkdir -p build/xnu/ios-obj/pexpert build/obj
if [ "${{XNU_BOOTSTRAP:-0}}" = "1" ]; then
  printf '{{"cmd":"clang"}}' > build/xnu/ios-obj/pexpert/pe_kprintf.o.json
  exit 0
fi
python3 - "$EXTRA_CFLAGS" "${{XNU_EXTRA_LD_ARCHIVES:-}}" <<'PY'
import json, pathlib, sys
pathlib.Path({str(link_capture)!r}).write_text(
    json.dumps({{"extra_cflags": sys.argv[1], "ld_archives": sys.argv[2]}}) + "\\n",
    encoding="utf-8",
)
PY
printf 'MOCKKERNEL' > build/obj/mach.unstripped
""",
                encoding="utf-8",
            )
            (ext_up / "scripts" / "mock-xnu-usb.sh").chmod(0o755)

            defcfg_p.write_text(
                'CONFIG_XNU_EXTRA_LD_ARCHIVES="-Wl,-force_load,{tree}/build/base/libBaseStorage.a"\n'
                'CONFIG_XNU_BUILD_ARCHIVES=n\n',
                encoding="utf-8",
            )

            b_toml.write_text(
                """schema_version = 1
[board]
defconfig = "beta_defconfig"
[kernel]
build_entry = "build/bin/uni-legacy-kernel"
required_tools = []
[kernel.legacy_adapter]
legacy_scripts_root = "external/upstream/scripts"
bootstrap_command = ["bash", "scripts/mock-xnu-usb.sh"]
bootstrap_env = { XNU_BOOTSTRAP = "1" }
bootstrap_required_outputs = ["build/xnu/ios-obj/pexpert/pe_kprintf.o.json"]
link_command = ["bash", "scripts/mock-xnu-usb.sh"]
raw_kernel_output = "build/obj/mach.unstripped"
prelink_enabled = false
[kernel.legacy_adapter.symlink_maps]
"kits/board" = "external/dev_pkg_dir"
[usb_debug]
default_enabled = false
src_rel = "external/drivers/UsbDebugSrc"
include_rel = "include"
patches = ["patches/usb-debug/0001-xnu-usb-debug.patch"]
extra_cflags = ["-DXNU_QCOM_USB_DEBUG=1"]
archive_script = "patches/usb-debug/build-usb-debug.py"
glue_source = "patches/usb-debug/UsbDebugGlue.c"
compile_record_rel = "build/xnu/ios-obj/pexpert/pe_kprintf.o.json"
archive_output = "build/qcom-usb-debug/libQcomXnuUsbDebug.a"
boot_arg_remove = ["usb=1"]
boot_arg_add = ["qcom-usb-debug=1"]
max_cmdline_bytes = 1000
[usb_debug.tree_patches]
"kits/board" = ["patches/usb-debug/0001-probe-guard.patch"]
""",
                encoding="utf-8",
            )

            # 3a. Default OFF: zero patches, kits/board stays symlink, XNU_EXTRA_CFLAGS/LD_ARCHIVES unchanged
            r_u = resolve_target(self.top, "uni_beta-os_v2-reference")
            run_kernel_prep(r_u)
            eff_u = self.top / run_nothing(r_u)["effective_config"]
            res_off = run_legacy_adapter(
                top=self.top,
                effective_config_path=eff_u,
                kernel_src=r_u.out_dir_abs / "kernel" / "src",
                kernel_obj=r_u.out_dir_abs / "kernel" / "obj",
                kernel_logs=r_u.out_dir_abs / "kernel" / "logs",
                no_color=True,
                quiet=True,
            )
            self.assertFalse(res_off["usb_debug_enabled"])
            ltree = r_u.out_dir_abs / "kernel" / "legacy-tree"
            self.assertTrue((ltree / "kits" / "board").is_symlink())
            self.assertNotIn("USB_DEBUG_PATCHED", (ltree / ".cache" / "xnu-work" / "Makefile").read_text(encoding="utf-8"))
            cap_off = json.loads(link_capture.read_text(encoding="utf-8"))
            self.assertNotIn("XNU_QCOM_USB_DEBUG", cap_off["extra_cflags"])
            self.assertIn("libBaseStorage.a", cap_off["ld_archives"])
            self.assertNotIn("libQcomXnuUsbDebug.a", cap_off["ld_archives"])
            fp_off = res_off["legacy_build_fingerprint"]

            # 3b. Opt-in ON: patches xnu-work + CoW kits/board, preserves default CFLAGS + libBaseStorage.a, builds & force-loads archive
            res_on = run_legacy_adapter(
                top=self.top,
                effective_config_path=eff_u,
                kernel_src=r_u.out_dir_abs / "kernel" / "src",
                kernel_obj=r_u.out_dir_abs / "kernel" / "obj",
                kernel_logs=r_u.out_dir_abs / "kernel" / "logs",
                usb_debug=True,
                no_color=True,
                quiet=True,
            )
            self.assertTrue(res_on["usb_debug_enabled"])
            self.assertNotEqual(res_on["legacy_build_fingerprint"], fp_off)
            # Include include_rel and compile_record_rel in usb_debug fingerprint payload
            self.assertEqual(res_on["usb_debug"]["include_rel"], "include")
            self.assertEqual(
                res_on["usb_debug"]["compile_record_rel"],
                "build/xnu/ios-obj/pexpert/pe_kprintf.o.json",
            )
            self.assertFalse((ltree / "kits" / "board").is_symlink())
            self.assertIn("if (usb_debug_on) return;", (ltree / "kits" / "board" / "UsbProbe.cpp").read_text(encoding="utf-8"))
            self.assertIn("USB_DEBUG_PATCHED", (ltree / ".cache" / "xnu-work" / "Makefile").read_text(encoding="utf-8"))
            # Source repos untouched!
            self.assertEqual(probe_cpp.read_text(encoding="utf-8"), orig_probe)
            self.assertNotIn("USB_DEBUG_PATCHED", (r_u.out_dir_abs / "kernel" / "src" / "Makefile").read_text(encoding="utf-8"))
            cap_on = json.loads(link_capture.read_text(encoding="utf-8"))
            self.assertIn("-Wno-reserved-identifier", cap_on["extra_cflags"])
            self.assertIn("-DXNU_QCOM_USB_DEBUG=1", cap_on["extra_cflags"])
            self.assertIn(f"-I{usb_src / 'include'}", cap_on["extra_cflags"])
            self.assertIn("libBaseStorage.a", cap_on["ld_archives"])
            self.assertIn("-Wl,-force_load,", cap_on["ld_archives"])
            self.assertIn("libQcomXnuUsbDebug.a", cap_on["ld_archives"])

            # 3c. Toggling ON -> OFF restores clean unpatched xnu-work, restores symlink, and invalidates fingerprint
            res_off2 = run_legacy_adapter(
                top=self.top,
                effective_config_path=eff_u,
                kernel_src=r_u.out_dir_abs / "kernel" / "src",
                kernel_obj=r_u.out_dir_abs / "kernel" / "obj",
                kernel_logs=r_u.out_dir_abs / "kernel" / "logs",
                usb_debug=False,
                no_color=True,
                quiet=True,
            )
            self.assertEqual(res_off2["legacy_build_fingerprint"], fp_off)
            self.assertTrue((ltree / "kits" / "board").is_symlink())
            self.assertNotIn("USB_DEBUG_PATCHED", (ltree / ".cache" / "xnu-work" / "Makefile").read_text(encoding="utf-8"))

            # 3d. Symlink escape inside usb_debug.src_rel + symlinked archive_output / compile_record_rel rejected loudly
            escape_link = usb_src / "escape_link"
            escape_link.symlink_to("/etc/hosts")
            try:
                with self.assertRaises(UniError):
                    run_legacy_adapter(
                        top=self.top,
                        effective_config_path=eff_u,
                        kernel_src=r_u.out_dir_abs / "kernel" / "src",
                        kernel_obj=r_u.out_dir_abs / "kernel" / "obj",
                        kernel_logs=r_u.out_dir_abs / "kernel" / "logs",
                        usb_debug=True,
                        no_color=True,
                        quiet=True,
                    )
            finally:
                escape_link.unlink(missing_ok=True)

            arch_p = ltree / "build" / "qcom-usb-debug" / "libQcomXnuUsbDebug.a"
            arch_p.unlink(missing_ok=True)
            arch_p.symlink_to(self.top / "README_NONEXISTENT")
            try:
                with self.assertRaises(BuildExecutionError):
                    run_legacy_adapter(
                        top=self.top,
                        effective_config_path=eff_u,
                        kernel_src=r_u.out_dir_abs / "kernel" / "src",
                        kernel_obj=r_u.out_dir_abs / "kernel" / "obj",
                        kernel_logs=r_u.out_dir_abs / "kernel" / "logs",
                        usb_debug=True,
                        dry_run=True,
                        no_color=True,
                        quiet=True,
                    )
            finally:
                arch_p.unlink(missing_ok=True)

            crec_p = ltree / "build" / "xnu" / "ios-obj" / "pexpert" / "pe_kprintf.o.json"
            crec_p.parent.mkdir(parents=True, exist_ok=True)
            crec_p.unlink(missing_ok=True)
            crec_p.symlink_to("/etc/hosts")
            try:
                with self.assertRaises(BuildExecutionError):
                    run_legacy_adapter(
                        top=self.top,
                        effective_config_path=eff_u,
                        kernel_src=r_u.out_dir_abs / "kernel" / "src",
                        kernel_obj=r_u.out_dir_abs / "kernel" / "obj",
                        kernel_logs=r_u.out_dir_abs / "kernel" / "logs",
                        usb_debug=True,
                        dry_run=True,
                        no_color=True,
                        quiet=True,
                    )
            finally:
                crec_p.unlink(missing_ok=True)

            # 3e. Package dry_run validates usb_debug kernel_args conflicts read-only without staging writes
            (ext_dev / "board.toml").write_text(conflict_board, encoding="utf-8")
            b_toml.write_text(
                """schema_version = 1
[board]
defconfig = "beta_defconfig"
[package]
tool_entry = "build/bin/uni-legacy-package"
legacy_root = "external/upstream"
device_dir_rel = "external/dev_overlay"
os_arg = "os_v2"
[usb_debug]
default_enabled = false
boot_arg_remove = ["usb=1"]
boot_arg_add = ["qcom-usb-debug=1"]
""",
                encoding="utf-8",
            )
            try:
                r_pdry = resolve_target(self.top, "uni_beta-os_v2-reference")
                eff_pdry = self.top / run_nothing(r_pdry)["effective_config"]
                with self.assertRaises(BuildExecutionError) as cm_pdry:
                    run_legacy_package_build(
                        top=self.top,
                        out_dir=r_pdry.out_dir_abs,
                        effective_config_path=eff_pdry,
                        dry_run=True,
                        usb_debug=True,
                        logger=Logger(no_color=True, quiet=True),
                    )
                self.assertIn("Conflicting boot argument", str(cm_pdry.exception))
                self.assertFalse((r_pdry.out_dir_abs / "package" / "legacy-device" / "board.toml").exists())
            finally:
                (ext_dev / "board.toml").unlink(missing_ok=True)
        finally:
            b_toml.write_text(orig_b, encoding="utf-8")
            (dev_dir / "configs" / "beta_defconfig").write_text(orig_defcfg, encoding="utf-8")
            shutil.rmtree(dev_dir / "patches" / "usb-debug", ignore_errors=True)
            shutil.rmtree(self.top / "external" / "drivers" / "UsbDebugSrc", ignore_errors=True)
            shutil.rmtree(self.top / "external" / "dev_pkg_dir", ignore_errors=True)
            (ext_up / "scripts" / "mock-xnu-usb.sh").unlink(missing_ok=True)
            (self.top / "out" / "usb_debug_link_capture.json").unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
