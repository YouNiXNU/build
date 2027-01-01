# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Generic declarative subprocess adapter for legacy kernel build pipelines."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from typing import Any

from .discovery import (
    atomic_write_text,
    ensure_within_workspace,
    rel_posix,
    sha256_file,
)
from .errors import BuildExecutionError, SchemaError, UniError
from .legacy_builtin_patches import apply_builtin_unixnu_scripts_patches
from .git_info import (
    build_isolated_git_env,
    compute_worktree_content_fingerprint,
    get_subprocess_timeout,
)
from .log import Logger, extract_failure_block
from .patches import (
    _apply_patch_file,
    compute_source_tree_digest,
    copy_cow_tree,
    copy_isolated_tree,
    validate_tree_symlinks_within_workspace,
)
from .provenance import write_json_clean

_SUBPROCESS_IPSW_KC_RUNNER = """
import hashlib, json, os, sys
from pathlib import Path
from unixnu import ipsw

req = json.loads(sys.stdin.read())


class _MiniCtx:
    def __init__(self, board, out_root, ipsw_spec):
        self.board = board
        self.out_root = Path(out_root)
        self._ipsw_spec = ipsw_spec

    def option_text(self, flag, env=None):
        if flag == "ipsw" and self._ipsw_spec:
            return self._ipsw_spec
        return os.environ.get(env) if env else None


board = {
    "ipsw": req["ipsw"],
    "kernel": {"prelink": {"kernelcache_sha256": req.get("kernelcache_sha256")}},
}
ctx = _MiniCtx(board, req["out_root"], req.get("ipsw_override"))
source = ipsw.Ipsw(ctx, spec=req.get("ipsw_override") or req["ipsw"]["url"])
if req.get("cache_dir"):
    source.cache = Path(req["cache_dir"])
kc_path = ipsw.kernelcache(ctx, source)
h = hashlib.sha256()
with Path(kc_path).open("rb") as fh:
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk)
Path(req["result_file"]).write_text(
    json.dumps({"kernelcache": str(kc_path), "sha256": h.hexdigest()}, indent=2) + "\\n",
    encoding="utf-8",
)
"""

_SUBPROCESS_PRELINK_POLICY_RUNNER = """
import json, sys
from pathlib import Path
from unixnu import kernel as ukernel

req = json.loads(sys.stdin.read())
record = json.loads(Path(req["record_path"]).read_text(encoding="utf-8"))
policy = json.loads(Path(req["policy_path"]).read_text(encoding="utf-8"))
if policy.get("kernelcache_sha256") != req["kernelcache_sha256"]:
    raise SystemExit("Prelink regression policy kernelcache SHA-256 mismatch")
ukernel.check_prelink_regressions(record, policy)
"""

# Prepend ONLY Homebrew keg-only LLVM/LLD ahead of caller PATH (matching legacy toolchain_path).
_PREPEND_KEG_PATH_DIRS: tuple[str, ...] = (
    "/opt/homebrew/opt/llvm/bin",
    "/opt/homebrew/opt/lld/bin",
    "/usr/local/opt/llvm/bin",
    "/usr/local/opt/lld/bin",
)

# Append generic system/Homebrew dirs as fallbacks AFTER caller PATH so caller tools are never shadowed.
_APPEND_FALLBACK_PATH_DIRS: tuple[str, ...] = (
    "/opt/homebrew/opt/dtc/bin",
    "/usr/local/opt/dtc/bin",
    "/opt/homebrew/bin",
    "/usr/local/bin",
)

_DARWIN_CA_BUNDLE_CANDIDATES: tuple[str, ...] = (
    "/opt/homebrew/etc/ca-certificates/cert.pem",
    "/usr/local/etc/ca-certificates/cert.pem",
    "/etc/ssl/cert.pem",
)

_STRICT_INT_RE = re.compile(r"^-?(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_STRICT_POS_INT_RE = re.compile(r"^[1-9][0-9]*$")

# Fixed make variables embedded in legacy build-xnu-4k-baseline.sh
_FIXED_LEGACY_MAKE_VALUES: dict[str, str] = {
    "ARCH_CONFIGS": "ARM64",
    "MACHINE_CONFIGS": "BCM2837",
    "KERNEL_CONFIGS": "DEVELOPMENT",
    "BUILD_LTO": "0",
    "BOUND_CHECKS": "0",
}
_FIXED_LEGACY_KERNEL_ADDRS: dict[str, str] = {
    "arm64_link_addr": "0xfffffff007004000",
    "arm64_plkseg_addr": "0xfffffff004004000",
    "large_memory_define": "-UARM_LARGE_MEMORY",
}


def parse_strict_positive_int(raw: str, *, label: str) -> int:
    """Parse a strict base-10 positive integer (>= 1, digits only, no sign/whitespace/underscores)."""
    if not isinstance(raw, str) or not _STRICT_POS_INT_RE.fullmatch(raw):
        raise SchemaError(f"Invalid {label}='{raw}': must be a positive integer >= 1")
    return int(raw, 10)


def resolve_jobs(cli_jobs: int | None = None, *, env: dict[str, str] | None = None) -> int:
    """Validate and resolve build concurrency from CLI -j/--jobs or UNI_JOBS/JOBS env."""
    if cli_jobs is not None:
        if isinstance(cli_jobs, bool) or not isinstance(cli_jobs, int) or cli_jobs < 1:
            raise SchemaError(f"Invalid --jobs value '{cli_jobs}': must be an integer >= 1")
        return cli_jobs
    environ = os.environ if env is None else env
    for key in ("UNI_JOBS", "JOBS"):
        raw = environ.get(key)
        if raw is None or raw == "":
            continue
        return parse_strict_positive_int(raw, label=key)
    return os.cpu_count() or 4


def _is_valid_symbol_name(name: str) -> bool:
    return bool(name) and all(ch.isalnum() or ch == "_" for ch in name)


def parse_kconfig_file(path: Path) -> dict[str, Any]:
    """Read standard Kconfig assignments (CONFIG_KEY=y|n|int|\"str\" and unset comments)."""
    parsed: dict[str, Any] = {}
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            body = stripped[1:].strip()
            if body.startswith("CONFIG_") and body.endswith(" is not set"):
                sym = body[len("CONFIG_") : -len(" is not set")].strip()
                if _is_valid_symbol_name(sym):
                    parsed[sym] = False
            continue
        if not stripped.startswith("CONFIG_") or "=" not in stripped:
            raise BuildExecutionError(
                f"Invalid configuration entry at {path.name}:{line_no}: '{stripped}'"
            )
        lhs, rhs = stripped.split("=", 1)
        sym = lhs[len("CONFIG_") :]
        if not _is_valid_symbol_name(sym):
            raise BuildExecutionError(
                f"Invalid configuration symbol at {path.name}:{line_no}: '{lhs}'"
            )
        if rhs == "y":
            parsed[sym] = True
        elif rhs == "n":
            parsed[sym] = False
        elif len(rhs) >= 2 and rhs[0] == '"' and rhs[-1] == '"':
            parsed[sym] = rhs[1:-1]
        elif _STRICT_INT_RE.fullmatch(rhs):
            base = 16 if rhs.lstrip("-").lower().startswith("0x") else 10
            parsed[sym] = int(rhs, base)
        else:
            raise BuildExecutionError(
                f"Invalid configuration scalar at {path.name}:{line_no}: '{stripped}'"
            )
    return parsed


def _get_step_timeout() -> float | None:
    raw = os.environ.get("UNI_BUILD_TIMEOUT")
    if raw and raw.strip():
        try:
            val = float(raw.strip())
            if val > 0:
                return val
        except ValueError:
            pass
    return None


def resolve_usb_debug_enabled(
    cli_flag: bool | None, usb_debug_cfg: dict[str, Any] | None
) -> bool:
    """Resolve opt-in USB debug toggle with precedence: CLI > UNI_USB_DEBUG > default_enabled > False."""
    cfg = usb_debug_cfg or {}
    if cli_flag is not None:
        enabled = bool(cli_flag)
    else:
        raw_env = os.environ.get("UNI_USB_DEBUG")
        if raw_env is not None and raw_env != "":
            val = raw_env.strip().lower()
            if val in ("1", "true", "yes", "on"):
                enabled = True
            elif val in ("0", "false", "no", "off"):
                enabled = False
            else:
                raise SchemaError(
                    f"Invalid UNI_USB_DEBUG value '{raw_env}': expected 0 or 1"
                )
        else:
            enabled = bool(cfg.get("default_enabled", False))
    if enabled and not cfg:
        raise BuildExecutionError(
            "USB debug enabled (--usb-debug / UNI_USB_DEBUG=1) but target has no declarative [usb_debug] configuration"
        )
    return enabled


def _extract_default_xnu_extra_cflags(legacy_tree: Path, link_cmd: list[str] | None) -> str | None:
    """Read EXTRA_CFLAGS=${XNU_EXTRA_CFLAGS:-...} fallback from the configured link script if present."""
    if not link_cmd:
        return None
    for tok in link_cmd:
        if not tok.endswith(".sh") or tok.startswith("/") or ".." in Path(tok).parts:
            continue
        cand = legacy_tree / tok
        if cand.is_file():
            try:
                text = cand.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            m = re.search(r"EXTRA_CFLAGS=\$\{XNU_EXTRA_CFLAGS:-([^}]+)\}", text)
            if m:
                return m.group(1).strip()
    return None


def _resolve_usb_debug_inputs(
    *,
    top: Path,
    legacy_tree: Path,
    usb_debug_cfg: dict[str, Any],
    search_bases: list[Path],
) -> dict[str, Any]:
    """Validate and resolve all usb_debug source, header, patch, and script inputs."""
    src_rel = usb_debug_cfg.get("src_rel")
    if not src_rel:
        raise BuildExecutionError("usb_debug.src_rel is required when USB debug is enabled")
    src_abs = ensure_within_workspace(top / src_rel, top, "usb_debug.src_rel")
    if not src_abs.is_dir():
        raise BuildExecutionError(f"usb_debug.src_rel directory not found: '{src_rel}'")
    validate_tree_symlinks_within_workspace(src_abs, top, "usb_debug.src_rel")

    inc_rel = usb_debug_cfg.get("include_rel") or "include"
    inc_abs = _ensure_within_dir(src_abs / inc_rel, src_abs, "usb_debug.include_rel")
    if not inc_abs.is_dir():
        raise BuildExecutionError(
            f"usb_debug include directory not found: '{src_rel}/{inc_rel}'"
        )

    xnu_patches: list[tuple[str, Path, str]] = []
    for idx, p_rel in enumerate(usb_debug_cfg.get("patches") or []):
        label = f"usb_debug.patches[{idx}]"
        found: Path | None = None
        for base in search_bases:
            cand = base / p_rel
            if cand.exists() or cand.is_symlink():
                found = ensure_within_workspace(cand, top, label)
                break
        if found is None or not found.is_file():
            raise BuildExecutionError(f"Declared usb_debug patch '{p_rel}' not found")
        xnu_patches.append((rel_posix(found, top), found, sha256_file(found)))

    tree_patches = _resolve_driver_patches(
        top=top,
        driver_patches=usb_debug_cfg.get("tree_patches") or {},
        search_bases=search_bases,
    )

    script_rel = usb_debug_cfg.get("archive_script")
    if not script_rel:
        raise BuildExecutionError("usb_debug.archive_script is required when USB debug is enabled")
    script_abs: Path | None = None
    for base in search_bases:
        cand = base / script_rel
        if cand.exists() or cand.is_symlink():
            script_abs = ensure_within_workspace(cand, top, "usb_debug.archive_script")
            break
    if script_abs is None or not script_abs.is_file():
        raise BuildExecutionError(f"usb_debug.archive_script not found: '{script_rel}'")

    glue_abs: Path | None = None
    glue_rel = usb_debug_cfg.get("glue_source")
    if glue_rel:
        for base in search_bases:
            cand = base / glue_rel
            if cand.exists() or cand.is_symlink():
                glue_abs = ensure_within_workspace(cand, top, "usb_debug.glue_source")
                break
        if glue_abs is None or not glue_abs.is_file():
            raise BuildExecutionError(f"usb_debug.glue_source not found: '{glue_rel}'")

    archive_out_rel = usb_debug_cfg.get("archive_output")
    if not archive_out_rel:
        raise BuildExecutionError("usb_debug.archive_output is required when USB debug is enabled")
    archive_out_abs = _ensure_link_dest_within(
        legacy_tree, archive_out_rel, "usb_debug.archive_output"
    )
    if archive_out_abs.is_symlink():
        raise BuildExecutionError(
            f"Refusing to write usb_debug.archive_output to symlink '{archive_out_rel}'"
        )

    compile_record_rel = usb_debug_cfg.get("compile_record_rel")
    compile_record_abs = (
        _ensure_link_dest_within(legacy_tree, compile_record_rel, "usb_debug.compile_record_rel")
        if compile_record_rel
        else None
    )
    if compile_record_abs is not None and compile_record_abs.is_symlink():
        raise BuildExecutionError(
            f"Refusing to read symlinked usb_debug.compile_record_rel '{compile_record_rel}'"
        )

    extra_cflags = list(usb_debug_cfg.get("extra_cflags") or ["-DXNU_QCOM_USB_DEBUG=1"])

    return {
        "src_rel": rel_posix(src_abs, top),
        "src_abs": src_abs,
        "src_fingerprint": compute_worktree_content_fingerprint(src_abs),
        "include_rel": inc_rel,
        "include_abs": inc_abs,
        "xnu_patches": xnu_patches,
        "tree_patches": tree_patches,
        "extra_cflags": extra_cflags,
        "archive_script_rel": rel_posix(script_abs, top),
        "archive_script_abs": script_abs,
        "archive_script_sha256": sha256_file(script_abs),
        "glue_rel": rel_posix(glue_abs, top) if glue_abs is not None else None,
        "glue_abs": glue_abs,
        "glue_sha256": sha256_file(glue_abs) if glue_abs is not None else None,
        "compile_record_rel": compile_record_rel,
        "compile_record_abs": compile_record_abs,
        "archive_output_rel": archive_out_rel,
        "archive_output_abs": archive_out_abs,
    }


def _ensure_within_dir(path: Path, root: Path, label: str) -> Path:
    root_res = root.resolve()
    cand_res = path.resolve()
    try:
        cand_res.relative_to(root_res)
    except ValueError as exc:
        raise BuildExecutionError(
            f"Path '{label}' escapes target directory"
        ) from exc
    return cand_res


def _ensure_link_dest_within(root: Path, rel_str: str, label: str) -> Path:
    """Validate a relative link/output destination inside root WITHOUT resolving its final symlink leaf."""
    if not rel_str or rel_str.startswith("/") or "\\" in rel_str or any(
        part in ("", ".", "..") for part in rel_str.split("/")
    ):
        raise BuildExecutionError(f"Invalid relative destination '{label}': '{rel_str}'")
    root_res = root.resolve()
    dest = root / rel_str
    cur = dest.parent
    while not cur.exists() and not cur.is_symlink() and cur != root:
        cur = cur.parent
    try:
        cur.resolve().relative_to(root_res)
    except ValueError as exc:
        raise BuildExecutionError(
            f"Destination parent for '{label}' escapes target directory"
        ) from exc
    return dest


def _ensure_tree_input_within_workspace(
    legacy_tree: Path, rel_str: str, top: Path, label: str
) -> Path:
    """Validate an input path inside legacy-tree whose symlink target must stay within workspace."""
    if not rel_str or rel_str.startswith("/") or "\\" in rel_str or any(
        part in ("", ".", "..") for part in rel_str.split("/")
    ):
        raise BuildExecutionError(f"Invalid relative input '{label}': '{rel_str}'")
    cand = legacy_tree / rel_str
    ensure_within_workspace(cand, top, label)
    return cand


def _atomic_copy_file(src: Path, dst: Path) -> None:
    """Stream-copy src to dst atomically via temp file in dst.parent without loading into RAM."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".tmp", dir=str(dst.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        shutil.copyfile(src, tmp_path)
        os.replace(tmp_path, dst)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _safe_symlink(target: Path, link_path: Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    if link_path.is_symlink() or link_path.is_file():
        link_path.unlink()
    elif link_path.is_dir():
        raise BuildExecutionError(
            f"Refusing to overwrite non-symlink directory '{link_path.name}' with symlink"
        )
    link_path.symlink_to(target.resolve())


def _copy_scripts_overlay(
    src_dir: Path, dst_dir: Path, *, top: Path, owned_rel_files: set[str]
) -> int:
    """Copy script files from src_dir into dst_dir enforcing workspace containment on every entry."""
    copied = 0
    for root, dirnames, filenames in os.walk(src_dir, topdown=True, followlinks=False):
        cur = Path(root)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in (".git", "__pycache__"):
                continue
            dpath = cur / dname
            if dpath.is_symlink():
                ensure_within_workspace(dpath, top, f"script_overlay:{dname}")
                if not dpath.exists():
                    raise BuildExecutionError(f"Broken symlink in script overlay: '{dname}'")
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")):
                continue
            src_file = cur / fname
            rel = src_file.relative_to(src_dir)
            rel_str = rel.as_posix()
            ensure_within_workspace(src_file, top, f"script_overlay:{rel_str}")
            if src_file.is_symlink() and not src_file.exists():
                raise BuildExecutionError(
                    f"Broken symlink in script overlay: '{rel_str}'"
                )
            if not src_file.is_file():
                continue
            owned_rel_files.add(rel_str)
            dst_file = dst_dir / rel
            if dst_file.is_symlink():
                dst_file.unlink()
            src_bytes = src_file.read_bytes()
            if dst_file.is_file() and dst_file.read_bytes() == src_bytes:
                continue
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
            copied += 1
    return copied


def _compute_scripts_digest(scripts_dir: Path) -> str:
    hasher = hashlib.sha256()
    for root, dirnames, filenames in os.walk(scripts_dir, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in (".git", "__pycache__"))
        cur = Path(root)
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")):
                continue
            p = cur / fname
            rel = p.relative_to(scripts_dir).as_posix()
            if p.is_symlink():
                hasher.update(f"L\t{rel}\t{os.readlink(p)}\n".encode("utf-8"))
            elif p.is_file():
                hasher.update(f"F\t{rel}\t{sha256_file(p)}\n".encode("utf-8"))
    return hasher.hexdigest()


def _write_shims(shim_dir: Path, python_exec: str) -> dict[str, Path]:
    """Create shim-bin/brew and shim-bin/python3 wrappers inside legacy-tree/.cache/shim-bin."""
    shim_dir.mkdir(parents=True, exist_ok=True)

    brew_shim = shim_dir / "brew"
    brew_script = """#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Local non-locking Homebrew prefix shim for isolated builds.
if [ "$1" = "--prefix" ] && [ -n "$2" ]; then
    pkg="$2"
    for base in /opt/homebrew/opt /usr/local/opt; do
        if [ -d "${base}/${pkg}" ]; then
            printf '%s\\n' "${base}/${pkg}"
            exit 0
        fi
    done
    if [ "${pkg}" = "lld" ]; then
        for base in /opt/homebrew/opt /usr/local/opt; do
            if [ -d "${base}/llvm" ]; then
                printf '%s\\n' "${base}/llvm"
                exit 0
            fi
        done
    fi
fi
SHIM_DIR="$(cd "$(dirname "$0")" && pwd)"
CLEAN_PATH=""
OLD_IFS="${IFS}"
set -f
IFS=":"
for seg in ${PATH}; do
    if [ "${seg}" = "${SHIM_DIR}" ]; then
        continue
    fi
    if [ -n "${CLEAN_PATH}" ]; then
        CLEAN_PATH="${CLEAN_PATH}:${seg}"
    else
        CLEAN_PATH="${seg}"
    fi
done
IFS="${OLD_IFS}"
set +f
REAL_BREW="$(PATH="${CLEAN_PATH}" command -v brew 2>/dev/null || true)"
if [ -n "${REAL_BREW}" ] && [ -x "${REAL_BREW}" ]; then
    exec "${REAL_BREW}" "$@"
fi
exit 1
"""
    atomic_write_text(brew_shim, brew_script)
    brew_shim.chmod(brew_shim.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    py_shim = shim_dir / "python3"
    py_script = (
        "#!/bin/sh\n"
        f"exec {shlex.quote(python_exec)} -B \"$@\"\n"
    )
    atomic_write_text(py_shim, py_script)
    py_shim.chmod(py_shim.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return {"brew": brew_shim, "python3": py_shim}


def _load_components_catalog(legacy_tree: Path) -> dict[str, dict[str, Any]]:
    cat_path = legacy_tree / "components.toml"
    if not cat_path.is_file():
        return {}
    with cat_path.open("rb") as fh:
        data = tomllib.load(fh)
    out: dict[str, dict[str, Any]] = {}
    for entry in data.get("component", []):
        if isinstance(entry, dict) and isinstance(entry.get("id"), str):
            out[entry["id"]] = entry
    return out


def _sync_component_legacy_outputs(legacy_tree: Path, catalog: dict[str, dict[str, Any]]) -> None:
    """Create legacy_outputs symlinks strictly inside legacy-tree/build/."""
    for spec in catalog.values():
        legacy_outputs = spec.get("legacy_outputs")
        if not isinstance(legacy_outputs, dict):
            continue
        for alias_rel, canonical_rel in legacy_outputs.items():
            if not isinstance(alias_rel, str) or not isinstance(canonical_rel, str):
                continue
            can_path = _ensure_link_dest_within(legacy_tree, canonical_rel, canonical_rel)
            ali_path = _ensure_link_dest_within(legacy_tree, alias_rel, alias_rel)
            candidates = [p for p in (can_path, ali_path) if p.is_file() and not p.is_symlink()]
            if not candidates:
                continue
            target = max(candidates, key=lambda p: p.stat().st_mtime_ns)
            link = ali_path if target == can_path else can_path
            if link.is_dir() and not link.is_symlink():
                continue
            link.parent.mkdir(parents=True, exist_ok=True)
            if link.is_symlink() or link.exists():
                link.unlink()
            link.symlink_to(target)


def _substitute_placeholders(text: str, *, legacy_tree: Path, top: Path) -> str:
    return text.replace("{tree}", str(legacy_tree)).replace("{top}", str(top))


def _run_subprocess_pg(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    log_path: Path,
    stdin_text: str | None = None,
    timeout: float | None = None,
) -> int:
    """Run a subprocess in its own process group so timeouts cleanly terminate child trees."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("w", encoding="utf-8", errors="replace") as lf:
        lf.write(f"$ {shlex.join(cmd)}\n")
        lf.flush()
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.PIPE if stdin_text is not None else None,
            stdout=lf,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        try:
            proc.communicate(input=stdin_text, timeout=timeout)
            return int(proc.returncode)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except OSError:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    proc.kill()
                proc.wait()
            raise BuildExecutionError(
                f"Subprocess timed out after {timeout}s (see '{log_path.name}')"
            ) from exc


def _resolve_driver_patches(
    *,
    top: Path,
    driver_patches: dict[str, list[str]],
    search_bases: list[Path],
) -> dict[str, list[tuple[str, Path, str]]]:
    """Resolve declared driver_patches entries to validated workspace files + SHA-256 digests."""
    resolved: dict[str, list[tuple[str, Path, str]]] = {}
    for dest_rel, patch_rels in sorted((driver_patches or {}).items()):
        if not patch_rels:
            continue
        entries: list[tuple[str, Path, str]] = []
        for idx, patch_rel in enumerate(patch_rels):
            label = f"legacy_adapter.driver_patches.{dest_rel}[{idx}]"
            found: Path | None = None
            for base in search_bases:
                cand = base / patch_rel
                if cand.exists() or cand.is_symlink():
                    found = ensure_within_workspace(cand, top, label)
                    break
            if found is None or not found.is_file():
                raise BuildExecutionError(
                    f"Declared driver patch '{patch_rel}' for '{dest_rel}' not found"
                )
            entries.append((rel_posix(found, top), found, sha256_file(found)))
        resolved[dest_rel] = entries
    return resolved


def _apply_driver_patches_to_cow_dir(
    target_dir: Path,
    patches: list[tuple[str, Path, str]],
    dest_rel: str,
) -> None:
    """Apply ordered unified patches to a disposable CoW directory using isolated non-git git apply."""
    if not target_dir.is_dir() or target_dir.is_symlink():
        raise BuildExecutionError(
            f"driver_patches target '{dest_rel}' must be a disposable CoW directory (not a symlink)"
        )
    if (target_dir / ".git").exists() or (target_dir / ".git").is_symlink():
        raise BuildExecutionError(
            f"Refusing to apply driver_patches into a directory containing .git: '{dest_rel}'"
        )
    with tempfile.TemporaryDirectory(prefix="uni-drv-patch-") as empty_home:
        empty_home_p = Path(empty_home)
        for patch_ws_rel, patch_abs, _ in patches:
            rc, err = _apply_patch_file(target_dir, patch_abs, empty_home_p)
            if rc != 0:
                raise BuildExecutionError(
                    f"Failed to apply driver patch '{patch_ws_rel}' to CoW '{dest_rel}' "
                    f"(exit {rc}): {err}"
                )


def _populate_symlink_dir_contents(
    *,
    root_dir: Path,
    top: Path,
    mapping: dict[str, list[str]],
    field_name: str,
    cow_entries: set[str] | None = None,
    cow_stamps_path: Path | None = None,
    shared_cow_root: Path | None = None,
    driver_patches_resolved: dict[str, list[tuple[str, Path, str]]] | None = None,
) -> tuple[int, list[str]]:
    """Create real dirs under root_dir and symlink (or CoW-clone) validated workspace children."""
    cow_set = cow_entries or set()
    dp_map = driver_patches_resolved or {}
    cow_stamps: dict[str, Any] = {}
    if cow_stamps_path is not None and cow_stamps_path.is_file():
        try:
            loaded = json.loads(cow_stamps_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cow_stamps = loaded
        except (OSError, json.JSONDecodeError):
            cow_stamps = {}

    links_created = 0
    cow_cloned: list[str] = []
    updated_stamps = dict(cow_stamps)

    for dest_rel, src_dirs in sorted(mapping.items()):
        dest_dir = _ensure_link_dest_within(root_dir, dest_rel, f"{field_name}.{dest_rel}")
        if dest_dir.is_symlink():
            dest_dir.unlink()
        dest_dir.mkdir(parents=True, exist_ok=True)
        desired_cow_names: set[str] = set()
        for existing in list(dest_dir.iterdir()):
            if existing.is_symlink():
                existing.unlink()
        for src_dir_rel in src_dirs:
            src_dir = ensure_within_workspace(
                top / src_dir_rel, top, f"legacy_adapter.{field_name}:{src_dir_rel}"
            )
            if not src_dir.is_dir():
                raise BuildExecutionError(
                    f"legacy_adapter {field_name} source directory missing: '{src_dir_rel}'"
                )
            for child in sorted(src_dir.iterdir()):
                if child.name in (".git", "__pycache__"):
                    continue
                ensure_within_workspace(
                    child, top, f"legacy_adapter.{field_name}:{src_dir_rel}/{child.name}"
                )
                if not child.exists():
                    raise BuildExecutionError(
                        f"Broken symlink in {field_name} '{src_dir_rel}/{child.name}'"
                    )
                child_rel_ws = rel_posix(child, top)
                dest_entry = dest_dir / child.name

                if child_rel_ws in cow_set and child.is_dir():
                    desired_cow_names.add(child.name)
                    validate_tree_symlinks_within_workspace(
                        child, top, f"legacy_adapter.cow_dir_entries:{child_rel_ws}"
                    )
                    if shared_cow_root is not None:
                        shared_entry = shared_cow_root / dest_rel / child.name
                        if shared_entry.is_dir() and not shared_entry.is_symlink():
                            _safe_symlink(shared_entry, dest_entry)
                            links_created += 1
                            continue
                    src_fp = compute_worktree_content_fingerprint(child)
                    stamp_key = f"{dest_rel}/{child.name}"
                    entry_patches = dp_map.get(stamp_key, [])
                    if entry_patches:
                        stamp_payload = json.dumps(
                            {
                                "src": src_fp,
                                "patches": [[rel_p, sha_p] for rel_p, _, sha_p in entry_patches],
                            },
                            separators=(",", ":"),
                        ).encode("utf-8")
                        expected_stamp = hashlib.sha256(stamp_payload).hexdigest()
                    else:
                        expected_stamp = src_fp
                    if (
                        dest_entry.is_dir()
                        and not dest_entry.is_symlink()
                        and cow_stamps.get(stamp_key) == expected_stamp
                    ):
                        validate_tree_symlinks_within_workspace(
                            dest_entry, top, f"legacy_adapter.cow_dir_entries:{stamp_key}"
                        )
                        cow_cloned.append(stamp_key)
                        continue
                    copy_cow_tree(
                        child,
                        dest_entry,
                        workspace_top=top,
                        label=f"legacy_adapter.cow_dir_entries:{child_rel_ws}",
                    )
                    if entry_patches:
                        try:
                            _apply_driver_patches_to_cow_dir(dest_entry, entry_patches, stamp_key)
                        except BaseException:
                            shutil.rmtree(dest_entry, ignore_errors=True)
                            updated_stamps.pop(stamp_key, None)
                            if cow_stamps_path is not None:
                                write_json_clean(cow_stamps_path, updated_stamps, top)
                            raise
                    updated_stamps[stamp_key] = expected_stamp
                    cow_cloned.append(stamp_key)
                    continue

                if dest_entry.is_dir() and not dest_entry.is_symlink():
                    # Previously CoW-cloned entry removed from cow_dir_entries -> replace with symlink
                    shutil.rmtree(dest_entry)
                _safe_symlink(child, dest_entry)
                links_created += 1

        # Prune stale CoW directories no longer present in src_dirs
        for existing in list(dest_dir.iterdir()):
            if existing.is_dir() and not existing.is_symlink() and existing.name not in desired_cow_names:
                shutil.rmtree(existing)

    if shared_cow_root is None and dp_map:
        cow_cloned_set = set(cow_cloned)
        unmatched = [k for k in sorted(dp_map.keys()) if k not in cow_cloned_set]
        if unmatched:
            raise BuildExecutionError(
                "driver_patches target(s) must be listed in cow_dir_entries and staged as CoW directories: "
                + ", ".join(unmatched)
            )

    if cow_stamps_path is not None and (updated_stamps != cow_stamps or cow_cloned):
        write_json_clean(cow_stamps_path, updated_stamps, top)

    return links_created, sorted(set(cow_cloned))


def _apply_component_legacy_aliases(root_dir: Path, catalog: dict[str, dict[str, Any]]) -> int:
    """Create components.toml legacy_name symlinks inside real drivers/ and kits/ subdirs of root_dir."""
    alias_links_created = 0
    for spec in catalog.values():
        legacy_name = spec.get("legacy_name")
        kind = spec.get("kind")
        comp_id = spec.get("id")
        if not legacy_name or kind not in ("driver", "kit") or not comp_id:
            continue
        if any(sep in str(legacy_name) for sep in ("/", "\\")) or str(legacy_name) in (".", ".."):
            continue
        if any(sep in str(comp_id) for sep in ("/", "\\")) or str(comp_id) in (".", ".."):
            continue
        subdir_name = "drivers" if kind == "driver" else "kits"
        subdir = root_dir / subdir_name
        if not subdir.is_dir() or subdir.is_symlink():
            continue
        canonical_entry = subdir / comp_id
        alias_entry = subdir / legacy_name
        if canonical_entry.exists() and not alias_entry.exists() and not alias_entry.is_symlink():
            _safe_symlink(canonical_entry, alias_entry)
            alias_links_created += 1
    return alias_links_created


def _assemble_legacy_device(
    *,
    top: Path,
    legacy_device: Path,
    legacy_tree: Path,
    device_dir_abs: Path,
    overlay_map: dict[str, list[str]],
    cow_entries: set[str],
    catalog: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Stage isolated out/.../kernel/legacy-device/ combining device_dir_rel children and overlays."""
    if legacy_device.is_symlink():
        raise BuildExecutionError("Refusing to assemble into symlinked legacy-device directory")
    if not device_dir_abs.is_dir():
        raise BuildExecutionError("legacy_adapter device_dir_rel directory does not exist")
    legacy_device.mkdir(parents=True, exist_ok=True)
    for existing in list(legacy_device.iterdir()):
        if existing.is_symlink():
            existing.unlink()

    overridden_top_names = {k.split("/", 1)[0] for k in overlay_map}
    base_links = 0
    for child in sorted(device_dir_abs.iterdir()):
        if child.name in (".git", "__pycache__") or child.name in overridden_top_names:
            continue
        ensure_within_workspace(child, top, f"legacy_adapter.device_dir_rel:{child.name}")
        if not child.exists():
            raise BuildExecutionError(f"Broken symlink in device_dir_rel: '{child.name}'")
        _safe_symlink(child, legacy_device / child.name)
        base_links += 1

    overlay_links, _ = _populate_symlink_dir_contents(
        root_dir=legacy_device,
        top=top,
        mapping=overlay_map,
        field_name="device_symlink_dir_contents",
        cow_entries=cow_entries,
        shared_cow_root=legacy_tree,
    )
    alias_links = _apply_component_legacy_aliases(legacy_device, catalog)
    return {
        "legacy_device": rel_posix(legacy_device, top),
        "base_links_created": base_links,
        "overlay_links_created": overlay_links,
        "alias_links_created": alias_links,
    }


def _wipe_xnu_build_state(legacy_tree: Path) -> list[str]:
    """Remove stale XNU build objects and header/mount stamps when inputs or flags change."""
    wiped: list[str] = []
    ios_obj = legacy_tree / "build" / "xnu" / "ios-obj"
    if ios_obj.exists() and not ios_obj.is_symlink():
        shutil.rmtree(ios_obj)
        wiped.append("build/xnu/ios-obj")

    # Remove exported header stamps under .cache/fakeroot and build/xnu
    for search_root in (legacy_tree / ".cache" / "fakeroot", legacy_tree / "build" / "xnu"):
        if not search_root.is_dir():
            continue
        for marker in sorted(search_root.rglob(".xnu-*-headers")):
            if marker.is_file() or marker.is_symlink():
                marker.unlink()
                wiped.append(marker.relative_to(legacy_tree).as_posix())
        for marker in sorted(search_root.rglob(".owner-data-mount-mode")):
            if marker.is_file() or marker.is_symlink():
                marker.unlink()
                wiped.append(marker.relative_to(legacy_tree).as_posix())
    return wiped


def _prune_stale_owned_paths(
    legacy_tree: Path,
    owned_path: Path,
    *,
    current_scripts: set[str],
    current_symlink_maps: set[str],
    top: Path,
) -> int:
    """Prune stale copied scripts and removed symlink_maps entries tracked from previous runs."""
    prev_scripts: set[str] = set()
    prev_maps: set[str] = set()
    if owned_path.is_file():
        try:
            prev = json.loads(owned_path.read_text(encoding="utf-8"))
            if isinstance(prev, dict):
                prev_scripts = set(prev.get("scripts") or [])
                prev_maps = set(prev.get("symlink_maps") or [])
        except (OSError, json.JSONDecodeError):
            pass

    pruned = 0
    scripts_dir = legacy_tree / "scripts"
    for stale_rel in sorted(prev_scripts - current_scripts):
        try:
            stale_p = _ensure_link_dest_within(scripts_dir, stale_rel, f"prune_script:{stale_rel}")
        except BuildExecutionError:
            continue
        if stale_p.is_file() or stale_p.is_symlink():
            stale_p.unlink()
            pruned += 1

    for stale_map in sorted(prev_maps - current_symlink_maps):
        try:
            stale_link = _ensure_link_dest_within(legacy_tree, stale_map, f"prune_map:{stale_map}")
        except BuildExecutionError:
            continue
        if stale_link.is_symlink():
            stale_link.unlink()
            pruned += 1

    write_json_clean(
        owned_path,
        {
            "scripts": sorted(current_scripts),
            "symlink_maps": sorted(current_symlink_maps),
        },
        top,
    )
    return pruned


def _assemble_legacy_tree(
    *,
    top: Path,
    legacy_tree: Path,
    kernel_src: Path,
    adapter_cfg: dict[str, Any],
    empty_patches_path: Path,
    patch_search_bases: list[Path] | None = None,
    usb_debug_inputs: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Assemble isolated legacy-tree/ strictly under out/.../kernel/legacy-tree/."""
    if legacy_tree.is_symlink():
        raise BuildExecutionError("Refusing to assemble into symlinked legacy-tree directory")
    if empty_patches_path.is_symlink():
        raise BuildExecutionError("Refusing to write to symlinked empty-patches.list")

    legacy_tree.mkdir(parents=True, exist_ok=True)
    for sub in ("build", "build/generated", ".cache", ".cache/firmware", ".cache/shim-bin", "scripts"):
        sub_p = legacy_tree / sub
        if sub_p.is_symlink():
            raise BuildExecutionError(f"Refusing to use symlinked internal directory '{sub}'")
        sub_p.mkdir(parents=True, exist_ok=True)

    cow_entries = set(adapter_cfg.get("cow_dir_entries") or [])
    for cow_rel in sorted(cow_entries):
        cow_abs = ensure_within_workspace(top / cow_rel, top, f"legacy_adapter.cow_dir_entries:{cow_rel}")
        if not cow_abs.is_dir():
            raise BuildExecutionError(f"legacy_adapter.cow_dir_entries directory missing: '{cow_rel}'")

    # 1. symlink_dir_contents (with targeted CoW cloning for cow_dir_entries + optional driver_patches)
    resolved_driver_patches = _resolve_driver_patches(
        top=top,
        driver_patches=adapter_cfg.get("driver_patches") or {},
        search_bases=patch_search_bases or [top],
    )
    usb_tree_patches_all: dict[str, list[tuple[str, Path, str]]] = dict(
        (usb_debug_inputs or {}).get("tree_patches") or {}
    )
    symlink_maps_cfg = adapter_cfg.get("symlink_maps") or {}
    usb_cow_dir_patches: dict[str, list[tuple[str, Path, str]]] = {}
    usb_map_patches: dict[str, list[tuple[str, Path, str]]] = {}
    for tp_dest, tp_list in sorted(usb_tree_patches_all.items()):
        if tp_dest in symlink_maps_cfg:
            usb_map_patches[tp_dest] = tp_list
        else:
            usb_cow_dir_patches[tp_dest] = tp_list

    merged_dir_patches: dict[str, list[tuple[str, Path, str]]] = {
        k: list(v) for k, v in resolved_driver_patches.items()
    }
    for k, v in usb_cow_dir_patches.items():
        merged_dir_patches.setdefault(k, []).extend(v)

    cow_stamps_path = legacy_tree / ".cache" / ".cow-stamps.json"
    dir_links_created, cow_cloned = _populate_symlink_dir_contents(
        root_dir=legacy_tree,
        top=top,
        mapping=adapter_cfg.get("symlink_dir_contents") or {},
        field_name="symlink_dir_contents",
        cow_entries=cow_entries,
        cow_stamps_path=cow_stamps_path,
        driver_patches_resolved=merged_dir_patches,
    )

    # 2. symlink_maps: exact path symlinks inside legacy-tree (CoW-cloned + patched only if in usb_debug.tree_patches)
    map_links_created = 0
    current_symlink_maps: set[str] = set()
    map_cow_stamps: dict[str, Any] = {}
    if cow_stamps_path.is_file():
        try:
            loaded_stamps = json.loads(cow_stamps_path.read_text(encoding="utf-8"))
            if isinstance(loaded_stamps, dict):
                map_cow_stamps = loaded_stamps
        except (OSError, json.JSONDecodeError):
            map_cow_stamps = {}
    updated_map_stamps = dict(map_cow_stamps)

    for dest_rel, src_rel in sorted(symlink_maps_cfg.items()):
        src_path = ensure_within_workspace(
            top / src_rel, top, f"legacy_adapter.symlink_maps:{dest_rel}"
        )
        if not src_path.exists():
            raise BuildExecutionError(
                f"legacy_adapter symlink_maps source missing: '{src_rel}' (for '{dest_rel}')"
            )
        dest_path = _ensure_link_dest_within(legacy_tree, dest_rel, f"symlink_maps.{dest_rel}")
        map_stamp_key = f"map:{dest_rel}"
        if dest_rel in usb_map_patches:
            if not src_path.is_dir():
                raise BuildExecutionError(
                    f"usb_debug.tree_patches target '{dest_rel}' must map to a directory, got '{src_rel}'"
                )
            validate_tree_symlinks_within_workspace(
                src_path, top, f"usb_debug.tree_patches:{dest_rel}"
            )
            src_fp = compute_worktree_content_fingerprint(src_path)
            plist = usb_map_patches[dest_rel]
            expected_stamp = hashlib.sha256(
                json.dumps(
                    {"src": src_fp, "patches": [[r, s] for r, _, s in plist]},
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            if not (
                dest_path.is_dir()
                and not dest_path.is_symlink()
                and map_cow_stamps.get(map_stamp_key) == expected_stamp
            ):
                copy_cow_tree(
                    src_path,
                    dest_path,
                    workspace_top=top,
                    label=f"usb_debug.tree_patches:{dest_rel}",
                )
                try:
                    _apply_driver_patches_to_cow_dir(dest_path, plist, dest_rel)
                except BaseException:
                    shutil.rmtree(dest_path, ignore_errors=True)
                    updated_map_stamps.pop(map_stamp_key, None)
                    write_json_clean(cow_stamps_path, updated_map_stamps, top)
                    raise
                updated_map_stamps[map_stamp_key] = expected_stamp
            cow_cloned = sorted(set([*cow_cloned, dest_rel]))
            current_symlink_maps.add(dest_rel)
            continue

        # Not patched by usb_debug: if previously CoW-cloned for usb_debug, remove CoW dir before symlinking
        if dest_path.is_dir() and not dest_path.is_symlink() and map_stamp_key in map_cow_stamps:
            shutil.rmtree(dest_path)
            updated_map_stamps.pop(map_stamp_key, None)
        _safe_symlink(src_path, dest_path)
        current_symlink_maps.add(dest_rel)
        map_links_created += 1

    if updated_map_stamps != map_cow_stamps:
        write_json_clean(cow_stamps_path, updated_map_stamps, top)

    # 3. Auto-create components.toml legacy_name aliases inside real legacy-tree subdirs only
    catalog = _load_components_catalog(legacy_tree)
    alias_links_created = _apply_component_legacy_aliases(legacy_tree, catalog)

    # 4. Copy legacy_scripts_root + script_overlays into legacy-tree/scripts/ and prune stale files
    scripts_root_rel = adapter_cfg.get("legacy_scripts_root")
    if not scripts_root_rel:
        raise BuildExecutionError("kernel.legacy_adapter.legacy_scripts_root is required")
    scripts_root_abs = ensure_within_workspace(
        top / scripts_root_rel, top, "kernel.legacy_adapter.legacy_scripts_root"
    )
    if not scripts_root_abs.is_dir():
        raise BuildExecutionError(
            f"legacy_adapter.legacy_scripts_root not found: '{scripts_root_rel}'"
        )
    scripts_dst = legacy_tree / "scripts"
    owned_scripts: set[str] = set()
    scripts_copied = _copy_scripts_overlay(
        scripts_root_abs, scripts_dst, top=top, owned_rel_files=owned_scripts
    )
    apply_builtin_unixnu_scripts_patches(scripts_dst)
    for ov_rel in adapter_cfg.get("script_overlays", []):
        ov_abs = ensure_within_workspace(
            top / ov_rel, top, f"kernel.legacy_adapter.script_overlays:{ov_rel}"
        )
        if not ov_abs.is_dir():
            raise BuildExecutionError(f"legacy_adapter script overlay not found: '{ov_rel}'")
        scripts_copied += _copy_scripts_overlay(
            ov_abs, scripts_dst, top=top, owned_rel_files=owned_scripts
        )

    # Apply scripts/compatibility.toml aliases if present
    compat_path = scripts_dst / "compatibility.toml"
    if compat_path.is_file():
        with compat_path.open("rb") as fh:
            compat_data = tomllib.load(fh)
        for alias_name, canonical_name in (compat_data.get("scripts") or {}).items():
            if not isinstance(alias_name, str) or not isinstance(canonical_name, str):
                continue
            target_script = _ensure_within_dir(scripts_dst / canonical_name, scripts_dst, canonical_name)
            link_script = _ensure_link_dest_within(scripts_dst, alias_name, alias_name)
            if target_script.is_file() and (not link_script.exists() or link_script.is_symlink()):
                _safe_symlink(target_script, link_script)
                owned_scripts.add(alias_name)

    pruned_count = _prune_stale_owned_paths(
        legacy_tree,
        legacy_tree / ".cache" / ".owned-paths.json",
        current_scripts=owned_scripts,
        current_symlink_maps=current_symlink_maps,
        top=top,
    )

    # 5. Copy UNI_KERNEL_SRC -> legacy-tree/<xnu_work_rel> + git init -q (never mutate UNI_KERNEL_SRC!)
    xnu_work_rel = adapter_cfg.get("xnu_work_rel") or ".cache/xnu-work"
    xnu_work_dir = _ensure_link_dest_within(legacy_tree, xnu_work_rel, "xnu_work_rel")
    if xnu_work_dir.is_symlink():
        raise BuildExecutionError("Refusing to use symlinked xnu_work_rel directory")
    prep_stamp_path = kernel_src.parent / ".prep-fingerprint.json"
    src_tree_sha: str | None = None
    if prep_stamp_path.is_file():
        try:
            src_tree_sha = json.loads(prep_stamp_path.read_text(encoding="utf-8")).get("source_tree_sha256")
        except (OSError, json.JSONDecodeError):
            src_tree_sha = None
    if not src_tree_sha:
        src_tree_sha = compute_source_tree_digest(kernel_src)["sha256"]

    usb_xnu_patches: list[tuple[str, Path, str]] = list(
        (usb_debug_inputs or {}).get("xnu_patches") or []
    )
    usb_xnu_patch_stamps = [{"path": r, "sha256": s} for r, _, s in usb_xnu_patches]

    xnu_work_stamp = legacy_tree / ".cache" / ".xnu-work-stamp.json"
    xnu_copy_method = "reused"
    need_copy = True
    if xnu_work_dir.is_dir() and (xnu_work_dir / ".git").is_dir() and xnu_work_stamp.is_file():
        try:
            prev = json.loads(xnu_work_stamp.read_text(encoding="utf-8"))
            if (
                prev.get("source_tree_sha256") == src_tree_sha
                and (prev.get("usb_debug_patches") or []) == usb_xnu_patch_stamps
            ):
                need_copy = False
        except (OSError, json.JSONDecodeError):
            need_copy = True

    if need_copy:
        xnu_work_stamp.unlink(missing_ok=True)
        if xnu_work_dir.exists() or xnu_work_dir.is_symlink():
            if xnu_work_dir.is_symlink() or xnu_work_dir.is_file():
                xnu_work_dir.unlink()
            else:
                shutil.rmtree(xnu_work_dir)
        xnu_copy_method = copy_isolated_tree(kernel_src, xnu_work_dir)
        if usb_xnu_patches:
            with tempfile.TemporaryDirectory(prefix="uni-usb-xnu-patch-") as patch_home:
                patch_home_p = Path(patch_home)
                for patch_ws_rel, patch_abs, _ in usb_xnu_patches:
                    rc_p, err_p = _apply_patch_file(xnu_work_dir, patch_abs, patch_home_p)
                    if rc_p != 0:
                        shutil.rmtree(xnu_work_dir, ignore_errors=True)
                        raise BuildExecutionError(
                            f"Failed to apply usb_debug patch '{patch_ws_rel}' to xnu-work "
                            f"(exit {rc_p}): {err_p}"
                        )
        git_bin = shutil.which("git")
        if not git_bin:
            raise BuildExecutionError("git is required to initialize isolated legacy xnu-work directory")
        with tempfile.TemporaryDirectory(prefix="uni-xnu-git-") as empty_home:
            proc = subprocess.run(
                [git_bin, "-C", str(xnu_work_dir), "init", "-q"],
                env=build_isolated_git_env(Path(empty_home), ceiling_dir=xnu_work_dir.parent),
                capture_output=True,
                text=True,
                timeout=get_subprocess_timeout(),
                check=False,
            )
            if proc.returncode != 0:
                raise BuildExecutionError(
                    f"git init inside legacy xnu-work failed: {(proc.stderr or proc.stdout).strip()}"
                )
        stamp_payload: dict[str, Any] = {
            "source_tree_sha256": src_tree_sha,
            "copy_method": xnu_copy_method,
        }
        if usb_xnu_patch_stamps:
            stamp_payload["usb_debug_patches"] = usb_xnu_patch_stamps
        write_json_clean(xnu_work_stamp, stamp_payload, top)

    # 6. Empty patch list file so legacy scripts skip all patch loops (zero double patching!)
    atomic_write_text(empty_patches_path, "")

    # 7. Create shim-bin/brew and shim-bin/python3
    _write_shims(legacy_tree / ".cache" / "shim-bin", sys.executable)

    driver_patches_summary = [
        {
            "dest": dest_k,
            "patches": [{"path": r, "sha256": s} for r, _, s in plist],
        }
        for dest_k, plist in sorted(resolved_driver_patches.items())
    ]

    return (
        {
            "dir_links_created": dir_links_created,
            "cow_cloned": cow_cloned,
            "driver_patches": driver_patches_summary,
            "map_links_created": map_links_created,
            "alias_links_created": alias_links_created,
            "scripts_copied": scripts_copied,
            "stale_paths_pruned": pruned_count,
            "scripts_digest": _compute_scripts_digest(scripts_dst),
            "xnu_work_rel": xnu_work_rel,
            "xnu_copy_method": xnu_copy_method,
            "xnu_source_tree_sha256": src_tree_sha,
            "catalog_count": len(catalog),
        },
        need_copy,
    )


def _apply_and_verify_kernel_make_settings(
    kcfg: dict[str, Any], env: dict[str, str], adapter_env_keys: set[str]
) -> None:
    """Forward supported make_args/extra_cflags to legacy env and reject conflicting or unsupported overrides."""
    # Forward extra_cflags -> XNU_EXTRA_CFLAGS; fail on conflict with adapter_cfg.env
    extra_cflags = kcfg.get("extra_cflags") or []
    if extra_cflags:
        joined_cflags = " ".join(str(flag) for flag in extra_cflags)
        if "XNU_EXTRA_CFLAGS" in adapter_env_keys:
            if env.get("XNU_EXTRA_CFLAGS") != joined_cflags:
                raise BuildExecutionError(
                    f"kernel.extra_cflags ('{joined_cflags}') conflicts with "
                    f"legacy_adapter.env.XNU_EXTRA_CFLAGS ('{env.get('XNU_EXTRA_CFLAGS')}')"
                )
        else:
            env["XNU_EXTRA_CFLAGS"] = joined_cflags

    # Validate fixed link-addr / memory-define settings when declared
    for field_k, fixed_val in _FIXED_LEGACY_KERNEL_ADDRS.items():
        val = kcfg.get(field_k)
        if val is not None and str(val) != fixed_val:
            raise BuildExecutionError(
                f"legacy_adapter cannot override kernel.{field_k}='{val}' "
                f"(legacy script hardcodes '{fixed_val}')"
            )

    _forwarded_make_env = {
        "SDKROOT": "XNU_SDKROOT",
        "BUILD_WERROR": "XNU_BUILD_WERROR",
        "UBSAN_MINIMAL_RUNTIME": "XNU_UBSAN_MINIMAL_RUNTIME",
        "ZERO_AR_DATE": "ZERO_AR_DATE",
    }

    # Parse and forward/verify kernel.make_args
    for raw_arg in kcfg.get("make_args") or []:
        if "=" not in raw_arg:
            raise BuildExecutionError(
                f"legacy_adapter does not support non-assignment kernel.make_args entry '{raw_arg}'"
            )
        mk, mv = raw_arg.split("=", 1)
        if mk in _forwarded_make_env:
            env_k = _forwarded_make_env[mk]
            if env_k in adapter_env_keys:
                if env.get(env_k) != mv:
                    raise BuildExecutionError(
                        f"make_args '{mk}={mv}' conflicts with legacy_adapter.env.{env_k}='{env.get(env_k)}'"
                    )
            else:
                env[env_k] = mv
        elif mk in _FIXED_LEGACY_MAKE_VALUES:
            if mv != _FIXED_LEGACY_MAKE_VALUES[mk]:
                raise BuildExecutionError(
                    f"legacy_adapter cannot override make_args '{mk}={mv}' "
                    f"(legacy script hardcodes '{mk}={_FIXED_LEGACY_MAKE_VALUES[mk]}')"
                )
        elif mk == "ARCH_STRING_FOR_CURRENT_MACHINE_CONFIG":
            exp = env.get("UNIXNU_XNU_ARCH")
            if exp and mv != exp:
                raise BuildExecutionError(
                    f"make_args '{mk}={mv}' conflicts with UNIXNU_XNU_ARCH='{exp}'"
                )
        elif mk == "RC_DARWIN_KERNEL_VERSION":
            exp = env.get("UNIXNU_XNU_DARWIN")
            if exp and mv != exp:
                raise BuildExecutionError(
                    f"make_args '{mk}={mv}' conflicts with UNIXNU_XNU_DARWIN='{exp}'"
                )
        elif mk in ("RC_PROJECT_SOURCE_VERSION", "RC_ProjectSourceVersion"):
            exp = env.get("UNIXNU_XNU_VERSION")
            if exp and mv != exp:
                raise BuildExecutionError(
                    f"make_args '{mk}={mv}' conflicts with UNIXNU_XNU_VERSION='{exp}'"
                )
        elif mk in ("DEPLOYMENT_TARGET_FLAGS", "DEPLOYMENT_LINKER_FLAGS"):
            ios_ver = env.get("UNIXNU_IOS_VERSION")
            target_os = env.get("UNIXNU_XNU_TARGET")
            if mk == "DEPLOYMENT_LINKER_FLAGS":
                if not ios_ver:
                    raise BuildExecutionError(
                        f"make_args '{mk}={mv}' requires UNIXNU_IOS_VERSION in legacy_adapter.env"
                    )
                exp = f"-Wl,-ios_version_min,{ios_ver}"
                if mv != exp:
                    raise BuildExecutionError(
                        f"make_args '{mk}={mv}' conflicts with UNIXNU_IOS_VERSION='{ios_ver}'"
                    )
            elif mk == "DEPLOYMENT_TARGET_FLAGS":
                if not ios_ver or not target_os:
                    raise BuildExecutionError(
                        f"make_args '{mk}={mv}' requires UNIXNU_IOS_VERSION and UNIXNU_XNU_TARGET in legacy_adapter.env"
                    )
                tdef = "-DXNU_TARGET_OS_OSX" if target_os == "macosx" else "-DXNU_TARGET_OS_IOS"
                exp = f"-miphoneos-version-min={ios_ver} {tdef}"
                if mv != exp:
                    raise BuildExecutionError(
                        f"make_args '{mk}={mv}' conflicts with expected '{exp}'"
                    )
        else:
            raise BuildExecutionError(
                f"legacy_adapter does not support forwarding kernel.make_args entry '{raw_arg}'"
            )


def _build_legacy_env(
    *,
    top: Path,
    legacy_tree: Path,
    eff: dict[str, Any],
    adapter_cfg: dict[str, Any],
    empty_patches_path: Path,
    device_dir_override: Path | None = None,
    jobs: int | None = None,
) -> tuple[dict[str, str], dict[str, str], int]:
    """Assemble clean subprocess environment: scrub caller XNU_*, merge defconfig, enforce PATH order."""
    kcfg = eff["kernel"]
    dev_cfg = eff["device"]

    merged_kconfig: dict[str, Any] = {}
    defconfig_own_keys: set[str] = set()
    for frag in kcfg.get("config_fragments_resolved") or []:
        fpath = frag.get("path") if isinstance(frag, dict) else None
        if fpath:
            abs_frag = ensure_within_workspace(top / fpath, top, f"config_fragment:{fpath}")
            if not abs_frag.is_file():
                raise BuildExecutionError(f"Resolved config fragment missing: '{fpath}'")
            merged_kconfig.update(parse_kconfig_file(abs_frag))
    if kcfg.get("defconfig_path"):
        abs_def = ensure_within_workspace(
            top / kcfg["defconfig_path"], top, f"defconfig:{kcfg['defconfig_path']}"
        )
        if not abs_def.is_file():
            raise BuildExecutionError(f"Resolved defconfig missing: '{kcfg['defconfig_path']}'")
        def_vals = parse_kconfig_file(abs_def)
        defconfig_own_keys = set(def_vals.keys())
        merged_kconfig.update(def_vals)

    if "XNU_ARM64_16K_PAGES" in merged_kconfig:
        page_size = 16384 if merged_kconfig["XNU_ARM64_16K_PAGES"] else 4096
    elif dev_cfg.get("page_size") in (4096, 16384):
        page_size = int(dev_cfg["page_size"])
    else:
        page_size = 4096

    xnu_vars: dict[str, str] = {}
    for key, val in merged_kconfig.items():
        if not key.startswith("XNU_"):
            continue
        if isinstance(val, bool):
            xnu_vars[key] = "1" if val else "0"
        elif isinstance(val, str):
            xnu_vars[key] = _substitute_placeholders(val, legacy_tree=legacy_tree, top=top)
        else:
            xnu_vars[key] = str(val)
    xnu_vars.setdefault("XNU_ARM64_16K_PAGES", "1" if page_size == 16384 else "0")
    # Match legacy precedence: 16K pages default XNU_NATIVE_CS_HASH_CACHE=0 unless defconfig explicitly sets it
    if xnu_vars["XNU_ARM64_16K_PAGES"] == "1" and "XNU_NATIVE_CS_HASH_CACHE" not in defconfig_own_keys:
        xnu_vars["XNU_NATIVE_CS_HASH_CACHE"] = "0"

    # PATH discipline: prepend ONLY shim-bin + keg LLVM/LLD; append generic/Homebrew dirs as fallbacks
    shim_dir = legacy_tree / ".cache" / "shim-bin"
    prepend_dirs = [str(shim_dir)] + [d for d in _PREPEND_KEG_PATH_DIRS if Path(d).is_dir()]
    caller_segs = [s for s in os.environ.get("PATH", "").split(os.pathsep) if s]
    fallback_dirs = [d for d in _APPEND_FALLBACK_PATH_DIRS if Path(d).is_dir()]
    ordered_path: list[str] = []
    for seg in [*prepend_dirs, *caller_segs, *fallback_dirs]:
        if seg not in ordered_path:
            ordered_path.append(seg)
    new_path = os.pathsep.join(ordered_path)

    if device_dir_override is not None:
        device_dir_abs = device_dir_override
    else:
        device_dir_rel = adapter_cfg.get("device_dir_rel") or dev_cfg["device_dir"]
        device_dir_abs = ensure_within_workspace(
            top / device_dir_rel, top, "kernel.legacy_adapter.device_dir_rel"
        )

    eff_jobs = resolve_jobs(jobs)

    # Scrub inherited caller XNU_* vars so stray shell exports cannot silently corrupt kernel-link
    env = {k: v for k, v in os.environ.items() if not k.startswith("XNU_")}
    env["PATH"] = new_path
    env["LC_ALL"] = "C"
    env["PYTHONPATH"] = str(legacy_tree / "scripts")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["ZERO_AR_DATE"] = "1"
    env["JOBS"] = str(eff_jobs)
    env["UNI_JOBS"] = str(eff_jobs)
    env["UNIXNU_PATCH_LIST"] = str(empty_patches_path)
    env["UNIXNU_SKIP_PATCHES"] = "1"
    env["UNIXNU_GENERATED_DIR"] = str(legacy_tree / "build" / "generated")
    env["UNIXNU_DEVICE"] = str(device_dir_abs)
    env["UNIXNU_PAGE_SIZE"] = str(page_size)
    env["UNIXNU_XNU_ARCH"] = str(kcfg.get("target_arch") or dev_cfg.get("arch") or "arm64")
    # Pin bootstrap/boot-progress flags explicitly outside bootstrap_env
    env["XNU_BOOTSTRAP"] = "0"
    env["XNU_BOOT_PROGRESS"] = "0"

    if sys.platform == "darwin" and not env.get("SSL_CERT_FILE"):
        for ca_cand in _DARWIN_CA_BUNDLE_CANDIDATES:
            if Path(ca_cand).is_file():
                env["SSL_CERT_FILE"] = ca_cand
                break

    if kcfg.get("driverkit_tag"):
        env["UNIXNU_DRIVERKIT_TAG"] = str(kcfg["driverkit_tag"])
    if kcfg.get("trustcache_tag"):
        env["UNIXNU_TRUSTCACHE_TAG"] = str(kcfg["trustcache_tag"])
    if adapter_cfg.get("ipsw", {}).get("build"):
        env["UNIXNU_IPSW_BUILD"] = str(adapter_cfg["ipsw"]["build"])

    os_profile_rel = adapter_cfg.get("os_profile_rel")
    if os_profile_rel:
        cand_tree = legacy_tree / os_profile_rel
        if cand_tree.exists():
            os_prof_abs = _ensure_tree_input_within_workspace(
                legacy_tree, os_profile_rel, top, "os_profile_rel"
            )
        else:
            os_prof_abs = ensure_within_workspace(top / os_profile_rel, top, "os_profile_rel")
        env["UNIXNU_OS_PROFILE"] = str(os_prof_abs)

    env.update(xnu_vars)

    adapter_env = adapter_cfg.get("env") or {}
    for k, v in adapter_env.items():
        env[k] = _substitute_placeholders(str(v), legacy_tree=legacy_tree, top=top)

    _apply_and_verify_kernel_make_settings(kcfg, env, set(adapter_env.keys()))

    return env, xnu_vars, page_size


def _check_linux_toolchain_prereq(
    commands: list[list[str]], legacy_tree: Path, env: dict[str, str]
) -> None:
    """Fail cleanly on Linux if a legacy build script requires CLT_PREFIX without cross-toolchain env."""
    if not sys.platform.startswith("linux") or env.get("CLT_PREFIX"):
        return
    for cmd in commands:
        for arg in cmd:
            if arg.endswith(".sh"):
                arg_path = Path(arg)
                if arg_path.is_absolute():
                    continue
                try:
                    cand = _ensure_within_dir(legacy_tree / arg_path, legacy_tree, f"linux_prereq:{arg}")
                except BuildExecutionError:
                    continue
                if cand.is_file():
                    try:
                        text = cand.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    if "CLT_PREFIX" in text:
                        raise BuildExecutionError(
                            "Linux host requires cross-toolchain environment (CLT_PREFIX unset); "
                            "build on a macOS host or configure the Linux cross-toolchain before running m kernel"
                        )


def _run_logged_step(
    *,
    step_name: str,
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    log_path: Path,
    logger: Logger,
    timeout: float | None = None,
    allow_failure: bool = False,
) -> tuple[int, float]:
    logger.step(f"{step_name}")
    started = time.monotonic()
    eff_timeout = timeout if timeout is not None else _get_step_timeout()
    rc = _run_subprocess_pg(cmd, cwd=cwd, env=env, log_path=log_path, timeout=eff_timeout)
    elapsed = time.monotonic() - started
    if rc != 0 and not allow_failure:
        raw_text = ""
        try:
            raw_text = log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        block = extract_failure_block(raw_text)
        raise BuildExecutionError(
            f"legacy-adapter step '{step_name}' failed (exit {rc}); "
            f"see log '{log_path.name}':\n{block}"
        )
    return rc, elapsed


def _safe_shlex_split(entry: str, label: str) -> list[str]:
    try:
        parts = shlex.split(entry)
    except ValueError as exc:
        raise BuildExecutionError(f"Malformed command quoting in {label}: {exc}") from exc
    if not parts:
        raise BuildExecutionError(f"Empty command entry in {label}")
    return parts


def _resolve_script_command(
    parts: list[str], *, legacy_tree: Path, device_dir: Path, top: Path
) -> list[str]:
    if not parts:
        raise BuildExecutionError("Empty command in legacy_adapter")
    raw = parts[0]
    if raw.startswith("device:"):
        rel = raw[len("device:"):]
        script = _ensure_tree_input_within_workspace(device_dir, rel, top, raw)
        if not script.is_file():
            raise BuildExecutionError(f"Device build script missing: '{raw}'")
        if script.suffix == ".py":
            return [sys.executable, "-B", str(script), *parts[1:]]
        if script.suffix == ".sh":
            return ["bash", str(script), *parts[1:]]
        return [str(script), *parts[1:]]

    cmd_path = Path(raw)
    if cmd_path.suffix in (".py", ".sh"):
        if cmd_path.is_absolute():
            raise BuildExecutionError(f"Absolute script path forbidden in legacy_adapter: '{raw}'")
        rel_script = str(cmd_path) if cmd_path.parts[0] == "scripts" else str(Path("scripts") / cmd_path)
        script = _ensure_tree_input_within_workspace(legacy_tree, rel_script, top, raw)
        if not script.is_file():
            raise BuildExecutionError(f"Legacy script missing: '{raw}'")
        if script.suffix == ".py":
            return [sys.executable, "-B", str(script), *parts[1:]]
        return ["bash", str(script), *parts[1:]]
    return parts


def _expand_archive_commands(
    *,
    archives: list[str],
    legacy_tree: Path,
    device_dir: Path,
    top: Path,
    catalog: dict[str, dict[str, Any]],
) -> list[tuple[str, list[str]]]:
    plan: list[tuple[str, list[str]]] = []
    for idx, entry in enumerate(archives, 1):
        if entry.startswith("component:"):
            comp_id = entry[len("component:"):]
            if not comp_id or "/" in comp_id or "\\" in comp_id or comp_id in (".", ".."):
                raise BuildExecutionError(
                    f"Invalid component identifier in archives: '{entry}'"
                )
            spec = catalog.get(comp_id)
            if spec is None:
                raise BuildExecutionError(
                    f"Archive references 'component:{comp_id}' but it is not found in components.toml"
                )
            raw_build = spec.get("build") or []
            if not raw_build or spec.get("build_stage", "kernel") != "kernel":
                continue
            comp_sub = "drivers" if spec.get("kind") == "driver" else "kits"
            comp_dir = _ensure_link_dest_within(
                legacy_tree, f"{comp_sub}/{comp_id}", f"component:{comp_id}"
            )
            repl = {
                "tree": str(legacy_tree),
                "component": str(comp_dir),
                "out": str(legacy_tree / "build"),
            }
            try:
                parts = [str(p).format(**repl) for p in raw_build]
            except (KeyError, ValueError, IndexError) as exc:
                raise BuildExecutionError(
                    f"Invalid placeholder in components.toml build recipe for '{comp_id}': {exc}"
                ) from exc
            cmd = _resolve_script_command(parts, legacy_tree=legacy_tree, device_dir=device_dir, top=top)
            plan.append((f"archive-{idx:02d}-component-{comp_id}", cmd))
        else:
            parts = _safe_shlex_split(entry, f"archives[{idx - 1}]")
            stem = Path(parts[0].removeprefix("device:")).stem
            cmd = _resolve_script_command(parts, legacy_tree=legacy_tree, device_dir=device_dir, top=top)
            plan.append((f"archive-{idx:02d}-{stem}", cmd))
    return plan


def _check_bootstrap_outputs(
    legacy_tree: Path,
    required_all: list[str],
    required_any_of: list[list[str]],
) -> list[str]:
    missing: list[str] = []
    for rel in required_all:
        p = _ensure_within_dir(legacy_tree / rel, legacy_tree, f"bootstrap_required_outputs:{rel}")
        if not p.is_file():
            missing.append(rel)
    for grp in required_any_of:
        if not any(
            _ensure_within_dir(legacy_tree / rel, legacy_tree, f"bootstrap_required_any_of:{rel}").is_file()
            for rel in grp
        ):
            missing.append(" | ".join(grp))
    return missing


def _fetch_kernelcache_via_subprocess(
    *,
    top: Path,
    legacy_tree: Path,
    env: dict[str, str],
    ipsw_cfg: dict[str, Any],
    kernelcache_pin: str | None,
    log_path: Path,
    logger: Logger,
) -> Path:
    """Fetch and decode ONLY the IPSW KernelCache via partial HTTP Range reads in a subprocess."""
    kc_override = os.environ.get("UNI_KERNELCACHE") or os.environ.get("UNIXNU_KERNELCACHE")
    if kc_override:
        kc_path = Path(kc_override).expanduser().resolve()
        if not kc_path.is_file():
            raise BuildExecutionError(f"Configured kernelcache override not found: '{kc_override}'")
        if kernelcache_pin and sha256_file(kc_path) != kernelcache_pin:
            raise BuildExecutionError(
                f"Configured kernelcache SHA-256 mismatch (expected {kernelcache_pin})"
            )
        return kc_path

    required_ipsw_keys = ("url", "build", "product", "version", "device_class", "chip_id", "board_id")
    missing_k = [k for k in required_ipsw_keys if k not in ipsw_cfg]
    if missing_k:
        raise BuildExecutionError(
            f"kernel.legacy_adapter.ipsw missing required key(s): {', '.join(missing_k)}"
        )

    cache_override = os.environ.get("UNI_IPSW_CACHE_DIR")
    cache_dir = (
        Path(cache_override).expanduser().resolve()
        if cache_override
        else (top / "out" / "ipsw" / str(ipsw_cfg["build"]))
    )
    cached_kc = cache_dir / "kernelcache.decompressed"
    if cached_kc.is_file() and (kernelcache_pin is None or sha256_file(cached_kc) == kernelcache_pin):
        return cached_kc

    sub_env = dict(env)
    if ipsw_cfg.get("jobs") and "UNIXNU_IPSW_JOBS" not in sub_env:
        sub_env["UNIXNU_IPSW_JOBS"] = str(ipsw_cfg["jobs"])

    with tempfile.TemporaryDirectory(prefix="uni-ipsw-kc-") as td:
        result_file = Path(td) / "kc-result.json"
        req = {
            "ipsw": dict(ipsw_cfg),
            "kernelcache_sha256": kernelcache_pin,
            "out_root": str(top / "out"),
            "cache_dir": str(cache_dir),
            "ipsw_override": os.environ.get("UNI_IPSW") or os.environ.get("UNIXNU_IPSW"),
            "result_file": str(result_file),
        }
        logger.step("ipsw-kernelcache")
        rc = _run_subprocess_pg(
            [sys.executable, "-B", "-c", _SUBPROCESS_IPSW_KC_RUNNER],
            cwd=legacy_tree,
            env=sub_env,
            log_path=log_path,
            stdin_text=json.dumps(req, allow_nan=False),
            timeout=_get_step_timeout(),
        )
        if rc != 0 or not result_file.is_file():
            raw_text = ""
            try:
                raw_text = log_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
            raise BuildExecutionError(
                f"IPSW KernelCache fetch failed (exit {rc}):\n{extract_failure_block(raw_text)}"
            )
        res = json.loads(result_file.read_text(encoding="utf-8"))
        kc_out = _ensure_within_dir(Path(res["kernelcache"]), cache_dir, "ipsw.kernelcache")
        if not kc_out.is_file():
            raise BuildExecutionError("IPSW KernelCache helper did not emit kernelcache file")
        if kernelcache_pin and sha256_file(kc_out) != kernelcache_pin:
            raise BuildExecutionError(
                f"Fetched kernelcache SHA-256 mismatch (expected {kernelcache_pin})"
            )
        return kc_out


def _run_prelink_policy_check_subprocess(
    *,
    legacy_tree: Path,
    env: dict[str, str],
    record_path: Path,
    policy_path: Path,
    kernelcache_sha256: str,
    log_path: Path,
) -> None:
    """Delegate prelink regression policy checking across strict subprocess boundary."""
    req = {
        "record_path": str(record_path),
        "policy_path": str(policy_path),
        "kernelcache_sha256": kernelcache_sha256,
    }
    rc = _run_subprocess_pg(
        [sys.executable, "-B", "-c", _SUBPROCESS_PRELINK_POLICY_RUNNER],
        cwd=legacy_tree,
        env=env,
        log_path=log_path,
        stdin_text=json.dumps(req, allow_nan=False),
        timeout=get_subprocess_timeout(),
    )
    if rc != 0:
        raw_text = ""
        try:
            raw_text = log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        raise BuildExecutionError(
            f"Prelink regression policy check failed:\n{extract_failure_block(raw_text)}"
        )


def _compute_legacy_build_fingerprint(
    *,
    source_tree_sha256: str,
    xnu_vars: dict[str, str],
    adapter_env: dict[str, str],
    archive_steps: list[str],
    scripts_digest: str,
    prelink_cfg: dict[str, Any],
    active_page_size: int,
    extra_cflags: list[str],
    make_args: list[str],
    driver_patches: list[dict[str, Any]] | None = None,
    usb_debug_fp: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "source_tree_sha256": source_tree_sha256,
        "xnu_vars": {k: xnu_vars[k] for k in sorted(xnu_vars)},
        "adapter_env": {k: adapter_env[k] for k in sorted(adapter_env)},
        "archive_steps": list(archive_steps),
        "scripts_digest": scripts_digest,
        "prelink": {
            k: prelink_cfg.get(k)
            for k in ("tool", "kernel", "slide", "early_security_init", "roots", "extra_args", "kernelcache_sha256")
            if k in prelink_cfg
        },
        "active_page_size": active_page_size,
        "extra_cflags": list(extra_cflags),
        "make_args": list(make_args),
        "driver_patches": list(driver_patches or []),
    }
    if usb_debug_fp is not None:
        payload["usb_debug"] = usb_debug_fp
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return {
        "fingerprint_sha256": hashlib.sha256(raw).hexdigest(),
        "source_tree_sha256": source_tree_sha256,
        "scripts_digest": scripts_digest,
        "active_page_size": active_page_size,
    }


def run_legacy_adapter(
    *,
    top: Path,
    effective_config_path: Path,
    kernel_src: Path,
    kernel_obj: Path,
    kernel_logs: Path,
    dry_run: bool = False,
    jobs: int | None = None,
    usb_debug: bool | None = None,
    no_color: bool = False,
    quiet: bool = False,
) -> dict[str, Any]:
    """Execute the declarative legacy kernel build pipeline inside out/.../kernel/legacy-tree/."""
    logger = Logger(no_color=no_color, quiet=quiet)
    top = top.resolve()
    eff_path = ensure_within_workspace(effective_config_path, top, "UNI_EFFECTIVE_CONFIG")
    if not eff_path.is_file():
        raise BuildExecutionError(f"Effective config file not found: '{eff_path.name}'")
    eff = json.loads(eff_path.read_text(encoding="utf-8"))

    kcfg = eff.get("kernel") or {}
    adapter_cfg = kcfg.get("legacy_adapter") or {}
    if not isinstance(adapter_cfg, dict) or not adapter_cfg:
        raise BuildExecutionError(
            "kernel.legacy_adapter is not configured in effective-config.json"
        )
    if not adapter_cfg.get("raw_kernel_output"):
        raise BuildExecutionError("kernel.legacy_adapter.raw_kernel_output is required")

    for label, raw_p in (
        ("UNI_KERNEL_SRC", kernel_src),
        ("UNI_KERNEL_OBJ", kernel_obj),
        ("UNI_KERNEL_LOGS", kernel_logs),
    ):
        if raw_p.is_symlink():
            raise BuildExecutionError(f"Refusing to operate on symlinked path '{label}'")

    kernel_src_abs = ensure_within_workspace(kernel_src, top, "UNI_KERNEL_SRC")
    if not kernel_src_abs.is_dir():
        raise BuildExecutionError("UNI_KERNEL_SRC directory does not exist")
    kernel_obj_abs = ensure_within_workspace(kernel_obj, top, "UNI_KERNEL_OBJ")
    kernel_logs_abs = ensure_within_workspace(kernel_logs, top, "UNI_KERNEL_LOGS")
    kernel_obj_abs.mkdir(parents=True, exist_ok=True)
    kernel_logs_abs.mkdir(parents=True, exist_ok=True)

    legacy_tree = kernel_obj_abs.parent / "legacy-tree"
    empty_patches_path = kernel_obj_abs.parent / "empty-patches.list"
    if legacy_tree.is_symlink():
        raise BuildExecutionError("Refusing to operate on symlinked legacy-tree directory")
    if empty_patches_path.is_symlink():
        raise BuildExecutionError("Refusing to write to symlinked empty-patches.list")

    patch_search_bases: list[Path] = []
    prod_dev_rel = (eff.get("device") or {}).get("device_dir")
    if prod_dev_rel:
        patch_search_bases.append(ensure_within_workspace(top / prod_dev_rel, top, "device.device_dir"))
    if adapter_cfg.get("device_dir_rel"):
        la_dev_abs = ensure_within_workspace(
            top / adapter_cfg["device_dir_rel"], top, "kernel.legacy_adapter.device_dir_rel"
        )
        if la_dev_abs not in patch_search_bases:
            patch_search_bases.append(la_dev_abs)
    patch_search_bases.append(top)

    usb_debug_cfg = eff.get("usb_debug") or {}
    usb_debug_enabled = resolve_usb_debug_enabled(usb_debug, usb_debug_cfg)
    usb_debug_inputs: dict[str, Any] | None = None
    if usb_debug_enabled:
        usb_debug_inputs = _resolve_usb_debug_inputs(
            top=top,
            legacy_tree=legacy_tree,
            usb_debug_cfg=usb_debug_cfg,
            search_bases=patch_search_bases,
        )

    assembly, xnu_work_refreshed = _assemble_legacy_tree(
        top=top,
        legacy_tree=legacy_tree,
        kernel_src=kernel_src_abs,
        adapter_cfg=adapter_cfg,
        empty_patches_path=empty_patches_path,
        patch_search_bases=patch_search_bases,
        usb_debug_inputs=usb_debug_inputs,
    )
    catalog = _load_components_catalog(legacy_tree)
    cow_entries = set(adapter_cfg.get("cow_dir_entries") or [])
    device_overlay_map = adapter_cfg.get("device_symlink_dir_contents") or {}
    device_dir_override: Path | None = None
    if device_overlay_map:
        legacy_device = kernel_obj_abs.parent / "legacy-device"
        base_dev_rel = adapter_cfg.get("device_dir_rel") or (eff.get("device") or {}).get("device_dir")
        if not base_dev_rel:
            raise BuildExecutionError("Cannot stage legacy-device without device_dir_rel or device.device_dir")
        base_dev_abs = ensure_within_workspace(
            top / base_dev_rel, top, "kernel.legacy_adapter.device_dir_rel"
        )
        assembly["legacy_device"] = _assemble_legacy_device(
            top=top,
            legacy_device=legacy_device,
            legacy_tree=legacy_tree,
            device_dir_abs=base_dev_abs,
            overlay_map=device_overlay_map,
            cow_entries=cow_entries,
            catalog=catalog,
        )
        device_dir_override = legacy_device

    env, xnu_vars, active_page_size = _build_legacy_env(
        top=top,
        legacy_tree=legacy_tree,
        eff=eff,
        adapter_cfg=adapter_cfg,
        empty_patches_path=empty_patches_path,
        device_dir_override=device_dir_override,
        jobs=jobs,
    )
    device_dir = Path(env["UNIXNU_DEVICE"])

    usb_debug_fp: dict[str, Any] | None = None
    if usb_debug_inputs is not None:
        base_cflags = (env.get("XNU_EXTRA_CFLAGS") or "").strip()
        if not base_cflags:
            base_cflags = _extract_default_xnu_extra_cflags(
                legacy_tree, adapter_cfg.get("link_command")
            ) or ""
        injected_cflags = [
            *usb_debug_inputs["extra_cflags"],
            f"-I{usb_debug_inputs['include_abs']}",
        ]
        env["XNU_EXTRA_CFLAGS"] = " ".join(
            part for part in [base_cflags, *injected_cflags] if part
        )
        usb_debug_fp = {
            "enabled": True,
            "src_rel": usb_debug_inputs["src_rel"],
            "src_fingerprint": usb_debug_inputs["src_fingerprint"],
            "include_rel": usb_debug_inputs["include_rel"],
            "compile_record_rel": usb_debug_inputs["compile_record_rel"],
            "patches": [{"path": r, "sha256": s} for r, _, s in usb_debug_inputs["xnu_patches"]],
            "tree_patches": [
                {"dest": dk, "patches": [{"path": r, "sha256": s} for r, _, s in plist]}
                for dk, plist in sorted(usb_debug_inputs["tree_patches"].items())
            ],
            "extra_cflags": list(usb_debug_inputs["extra_cflags"]),
            "archive_script": {
                "path": usb_debug_inputs["archive_script_rel"],
                "sha256": usb_debug_inputs["archive_script_sha256"],
            },
            "glue_source": (
                {"path": usb_debug_inputs["glue_rel"], "sha256": usb_debug_inputs["glue_sha256"]}
                if usb_debug_inputs["glue_rel"]
                else None
            ),
            "archive_output": usb_debug_inputs["archive_output_rel"],
        }

    raw_archives = (
        list(adapter_cfg["archives"])
        if "archives" in adapter_cfg
        else list((eff.get("components") or {}).get("archive_order") or [])
    )
    build_archives_enabled = env.get("XNU_BUILD_ARCHIVES", "1") != "0"
    archive_plan = (
        _expand_archive_commands(
            archives=raw_archives,
            legacy_tree=legacy_tree,
            device_dir=device_dir,
            top=top,
            catalog=catalog,
        )
        if build_archives_enabled and raw_archives
        else []
    )
    pre_archive_cmds = []
    for idx, entry in enumerate(adapter_cfg.get("pre_archive_scripts") or [], 1):
        parts = _safe_shlex_split(entry, f"pre_archive_scripts[{idx - 1}]")
        pre_archive_cmds.append(
            (
                f"pre-archive-{idx:02d}-{Path(parts[0]).stem}",
                _resolve_script_command(parts, legacy_tree=legacy_tree, device_dir=device_dir, top=top),
            )
        )

    prelink_cfg = eff.get("prelink") or {}
    prelink_enabled = bool(adapter_cfg.get("prelink_enabled", bool(prelink_cfg.get("tool"))))
    if prelink_enabled and not prelink_cfg.get("tool"):
        raise BuildExecutionError("prelink_enabled=true but prelink.tool is not configured")

    # Compute & check .legacy-build-fingerprint.json (wipes stale ios-obj + header markers on ANY input/flag/patch change!)
    fp_obj = _compute_legacy_build_fingerprint(
        source_tree_sha256=assembly["xnu_source_tree_sha256"],
        xnu_vars=xnu_vars,
        adapter_env={k: str(v) for k, v in (adapter_cfg.get("env") or {}).items()},
        archive_steps=[name for name, _ in archive_plan],
        scripts_digest=assembly["scripts_digest"],
        prelink_cfg=prelink_cfg,
        active_page_size=active_page_size,
        extra_cflags=list(kcfg.get("extra_cflags") or []),
        make_args=list(kcfg.get("make_args") or []),
        driver_patches=assembly.get("driver_patches") or [],
        usb_debug_fp=usb_debug_fp,
    )
    fp_path = legacy_tree / ".cache" / ".legacy-build-fingerprint.json"
    prev_fp_sha: str | None = None
    if fp_path.is_file():
        try:
            prev_fp_sha = json.loads(fp_path.read_text(encoding="utf-8")).get("fingerprint_sha256")
        except (OSError, json.JSONDecodeError):
            prev_fp_sha = None
    wiped_state: list[str] = []
    if not dry_run and (xnu_work_refreshed or prev_fp_sha != fp_obj["fingerprint_sha256"]):
        wiped_state = _wipe_xnu_build_state(legacy_tree)
        if wiped_state:
            logger.info(f"invalidated stale build state ({len(wiped_state)} path(s))")
        write_json_clean(fp_path, fp_obj, top)

    plan_summary: dict[str, Any] = {
        "schema_version": 1,
        "dry_run": dry_run,
        "target": (eff.get("target") or {}).get("canonical"),
        "legacy_tree": rel_posix(legacy_tree, top),
        "empty_patches_list": rel_posix(empty_patches_path, top),
        "active_page_size": active_page_size,
        "jobs": int(env["JOBS"]),
        "legacy_build_fingerprint": fp_obj["fingerprint_sha256"],
        "invalidated_paths": wiped_state,
        "assembly": assembly,
        "xnu_env_keys": sorted(k for k in env if k.startswith(("XNU_", "UNIXNU_"))),
        "bootstrap_command": adapter_cfg.get("bootstrap_command"),
        "pre_archive_steps": [name for name, _ in pre_archive_cmds],
        "archive_steps": [name for name, _ in archive_plan],
        "link_command": adapter_cfg.get("link_command"),
        "raw_kernel_output": adapter_cfg["raw_kernel_output"],
        "prelink_enabled": prelink_enabled,
        "usb_debug_enabled": usb_debug_enabled,
        "usb_debug": usb_debug_fp,
    }

    if dry_run:
        plan_path = kernel_logs_abs / "legacy-adapter-plan.json"
        write_json_clean(plan_path, plan_summary, top)
        return plan_summary

    # Verify Linux toolchain prerequisite before invoking bash scripts that require CLT_PREFIX
    check_cmds: list[list[str]] = []
    if adapter_cfg.get("bootstrap_command"):
        check_cmds.append(list(adapter_cfg["bootstrap_command"]))
    if adapter_cfg.get("link_command"):
        check_cmds.append(list(adapter_cfg["link_command"]))
    _check_linux_toolchain_prereq(check_cmds, legacy_tree, env)

    steps_executed: list[dict[str, Any]] = []

    # Bootstrap pass
    boot_cmd = adapter_cfg.get("bootstrap_command")
    if boot_cmd:
        req_all = list(adapter_cfg.get("bootstrap_required_outputs") or [])
        req_any = list(adapter_cfg.get("bootstrap_required_any_of") or [])
        already_ready = bool(req_all or req_any) and not _check_bootstrap_outputs(
            legacy_tree, req_all, req_any
        )
        if already_ready:
            steps_executed.append({"step": "kernel-bootstrap", "status": "skipped_cached"})
        else:
            boot_env = dict(env)
            for k, v in (adapter_cfg.get("bootstrap_env") or {}).items():
                boot_env[k] = _substitute_placeholders(str(v), legacy_tree=legacy_tree, top=top)
            rc, elapsed = _run_logged_step(
                step_name="kernel-bootstrap",
                cmd=list(boot_cmd),
                cwd=legacy_tree,
                env=boot_env,
                log_path=kernel_logs_abs / "kernel-bootstrap.log",
                logger=logger,
                allow_failure=True,
            )
            missing_boot = _check_bootstrap_outputs(legacy_tree, req_all, req_any)
            if rc != 0 and (missing_boot or not (req_all or req_any)):
                raise BuildExecutionError(
                    f"Bootstrap pass exited {rc} and required outputs are missing: {missing_boot}"
                )
            steps_executed.append(
                {
                    "step": "kernel-bootstrap",
                    "status": "ok" if rc == 0 else "tolerated_outputs_present",
                    "returncode": rc,
                    "elapsed_s": round(elapsed, 2),
                }
            )

    # Pre-archive scripts
    for step_name, cmd in pre_archive_cmds:
        _, elapsed = _run_logged_step(
            step_name=step_name,
            cmd=cmd,
            cwd=legacy_tree,
            env=env,
            log_path=kernel_logs_abs / f"{step_name}.log",
            logger=logger,
        )
        steps_executed.append({"step": step_name, "status": "ok", "elapsed_s": round(elapsed, 2)})

    # Ordered archives and legacy_outputs sync
    for step_name, cmd in archive_plan:
        _, elapsed = _run_logged_step(
            step_name=step_name,
            cmd=cmd,
            cwd=legacy_tree,
            env=env,
            log_path=kernel_logs_abs / f"{step_name}.log",
            logger=logger,
        )
        _sync_component_legacy_outputs(legacy_tree, catalog)
        steps_executed.append({"step": step_name, "status": "ok", "elapsed_s": round(elapsed, 2)})

    # Optional opt-in USB debug archive build (between bootstrap/archives and final link)
    link_env = dict(env)
    usb_archive_stamp = legacy_tree / ".cache" / ".usb-debug-archive.sha256"
    usb_archive_sha: str | None = None
    if usb_debug_inputs is not None:
        script_abs = usb_debug_inputs["archive_script_abs"]
        archive_out_abs = usb_debug_inputs["archive_output_abs"]
        archive_out_abs.parent.mkdir(parents=True, exist_ok=True)
        usb_cmd: list[str] = (
            [sys.executable, "-B", str(script_abs)]
            if script_abs.suffix == ".py"
            else [str(script_abs)]
        )
        usb_cmd.extend(["--src", str(usb_debug_inputs["src_abs"])])
        if usb_debug_inputs["compile_record_abs"] is not None:
            usb_cmd.extend(["--compile-record", str(usb_debug_inputs["compile_record_abs"])])
        usb_cmd.extend(["--output", str(archive_out_abs)])
        if usb_debug_inputs["glue_abs"] is not None:
            usb_cmd.extend(["--glue", str(usb_debug_inputs["glue_abs"])])

        usb_env = dict(env)
        usb_env["UNI_USB_DEBUG"] = "1"
        usb_env["UNI_USB_DEBUG_SRC"] = str(usb_debug_inputs["src_abs"])
        usb_env["UNI_USB_DEBUG_ARCHIVE"] = str(archive_out_abs)
        if usb_debug_inputs["glue_abs"] is not None:
            usb_env["UNI_USB_DEBUG_GLUE"] = str(usb_debug_inputs["glue_abs"])

        _, elapsed = _run_logged_step(
            step_name="usb-debug-archive",
            cmd=usb_cmd,
            cwd=legacy_tree,
            env=usb_env,
            log_path=kernel_logs_abs / "usb-debug-archive.log",
            logger=logger,
        )
        if not archive_out_abs.is_file() or archive_out_abs.stat().st_size == 0:
            raise BuildExecutionError(
                f"usb-debug-archive exited 0 without producing non-empty '{usb_debug_inputs['archive_output_rel']}'"
            )
        usb_archive_sha = sha256_file(archive_out_abs)
        prev_usb_sha = (
            usb_archive_stamp.read_text(encoding="utf-8").strip()
            if usb_archive_stamp.is_file()
            else None
        )
        if prev_usb_sha != usb_archive_sha:
            raw_cand = legacy_tree / adapter_cfg["raw_kernel_output"]
            if raw_cand.is_file() and not raw_cand.is_symlink():
                raw_cand.unlink()
        existing_ld = (link_env.get("XNU_EXTRA_LD_ARCHIVES") or "").strip()
        force_load_flag = f"-Wl,-force_load,{archive_out_abs}"
        link_env["XNU_EXTRA_LD_ARCHIVES"] = (
            f"{existing_ld} {force_load_flag}" if existing_ld else force_load_flag
        )
        steps_executed.append(
            {"step": "usb-debug-archive", "status": "ok", "elapsed_s": round(elapsed, 2)}
        )

    # Final kernel link
    link_cmd = adapter_cfg.get("link_command")
    if link_cmd:
        _, elapsed = _run_logged_step(
            step_name="kernel-link",
            cmd=list(link_cmd),
            cwd=legacy_tree,
            env=link_env,
            log_path=kernel_logs_abs / "kernel-link.log",
            logger=logger,
        )
        if usb_archive_sha is not None:
            atomic_write_text(usb_archive_stamp, usb_archive_sha + "\n")
        steps_executed.append({"step": "kernel-link", "status": "ok", "elapsed_s": round(elapsed, 2)})

    raw_kernel_path = _ensure_within_dir(
        legacy_tree / adapter_cfg["raw_kernel_output"],
        legacy_tree,
        "kernel.legacy_adapter.raw_kernel_output",
    )
    if not raw_kernel_path.is_file():
        raise BuildExecutionError(
            f"Expected raw kernel output missing after link: '{adapter_cfg['raw_kernel_output']}'"
        )

    staged_files: dict[str, dict[str, Any]] = {}
    raw_dst = kernel_obj_abs / raw_kernel_path.name
    _atomic_copy_file(raw_kernel_path, raw_dst)
    staged_files["raw_kernel"] = {
        "path": rel_posix(raw_dst, top),
        "sha256": sha256_file(raw_dst),
        "bytes": raw_dst.stat().st_size,
    }

    # Partial IPSW KernelCache fetch and prelink (with try/finally diagnostic preservation)
    if prelink_enabled:
        ipsw_cfg = adapter_cfg.get("ipsw") or {}
        kc_pin = prelink_cfg.get("kernelcache_sha256") or ipsw_cfg.get("kernelcache_sha256")
        kc_path = _fetch_kernelcache_via_subprocess(
            top=top,
            legacy_tree=legacy_tree,
            env=env,
            ipsw_cfg=ipsw_cfg,
            kernelcache_pin=kc_pin,
            log_path=kernel_logs_abs / "ipsw-kernelcache.log",
            logger=logger,
        )
        steps_executed.append({"step": "ipsw-kernelcache", "status": "ok"})

        prelink_tool = _ensure_tree_input_within_workspace(
            legacy_tree, prelink_cfg["tool"], top, "prelink.tool"
        )
        if not prelink_tool.is_file():
            raise BuildExecutionError(f"Prelink tool not found in legacy-tree: '{prelink_cfg['tool']}'")

        prelink_kernel_rel = prelink_cfg.get("kernel") or adapter_cfg["raw_kernel_output"]
        prelink_kernel = _ensure_within_dir(
            legacy_tree / prelink_kernel_rel, legacy_tree, "prelink.kernel"
        )
        if not prelink_kernel.is_file():
            raise BuildExecutionError(f"Prelink input kernel missing: '{prelink_kernel_rel}'")

        prelink_cmd = [
            sys.executable,
            "-B",
            str(prelink_tool),
            "--kernel",
            str(prelink_kernel),
            "--prelinked",
            str(kc_path),
            f"--slide={prelink_cfg.get('slide', '0')}",
        ]
        for root_id in prelink_cfg.get("roots") or []:
            prelink_cmd.extend(["--root", str(root_id)])
        if prelink_cfg.get("early_security_init"):
            prelink_cmd.extend(["--early-security-init", str(prelink_cfg["early_security_init"])])

        extra_args = list(prelink_cfg.get("extra_args") or [])
        if not any(a == "--page-size" or str(a).startswith("--page-size=") for a in extra_args):
            extra_args.extend(["--page-size", str(active_page_size)])
        prelink_cmd.extend(extra_args)

        out_macho = kernel_obj_abs / "kernel.macho"
        saved_map = kernel_obj_abs / "kernel.map.json"
        out_json = kernel_obj_abs / "kernel.json"
        failed_json = kernel_obj_abs / "kernel.failed.json"

        # Preserve prior ABI digest if previous kernel.json matches the same raw kernel binary
        preserved_abi: str | None = None
        if out_json.is_file():
            try:
                prev_rec = json.loads(out_json.read_text(encoding="utf-8"))
                prev_native_sha = (prev_rec.get("inputs") or {}).get("native_sha256") or prev_rec.get("native_sha256")
                if prev_rec.get("adreno_abi_sha256") and prev_native_sha == staged_files["raw_kernel"]["sha256"]:
                    preserved_abi = str(prev_rec["adreno_abi_sha256"])
            except (OSError, json.JSONDecodeError):
                pass

        with tempfile.TemporaryDirectory(dir=str(kernel_obj_abs), prefix=".prelink-") as tmp_dir:
            cand_macho = Path(tmp_dir) / "kernel.macho"
            cand_json = Path(tmp_dir) / "kernel.json"
            cand_map = Path(tmp_dir) / "kernel.map.json"
            if saved_map.is_file():
                shutil.copyfile(saved_map, cand_map)

            prelink_ok = False
            prelink_elapsed = 0.0
            try:
                _, prelink_elapsed = _run_logged_step(
                    step_name="prelink",
                    cmd=[*prelink_cmd, "--output", str(cand_macho)],
                    cwd=legacy_tree,
                    env=env,
                    log_path=kernel_logs_abs / "prelink.log",
                    logger=logger,
                )
                if not cand_macho.is_file():
                    raise BuildExecutionError("Prelink exited 0 without producing kernel.macho")

                reg_pol_rel = prelink_cfg.get("regression_policy")
                if reg_pol_rel:
                    if reg_pol_rel.startswith("device:"):
                        pol_path = _ensure_tree_input_within_workspace(
                            device_dir, reg_pol_rel[len("device:"):], top, "prelink.regression_policy"
                        )
                    else:
                        pol_path = _ensure_tree_input_within_workspace(
                            legacy_tree, reg_pol_rel, top, "prelink.regression_policy"
                        )
                    if not pol_path.is_file():
                        raise BuildExecutionError(f"Prelink regression policy not found: '{reg_pol_rel}'")
                    if not cand_json.is_file():
                        raise BuildExecutionError("Prelink did not emit kernel.json for regression check")
                    _run_prelink_policy_check_subprocess(
                        legacy_tree=legacy_tree,
                        env=env,
                        record_path=cand_json,
                        policy_path=pol_path,
                        kernelcache_sha256=sha256_file(kc_path),
                        log_path=kernel_logs_abs / "prelink-policy.log",
                    )
                prelink_ok = True
            finally:
                if cand_map.is_file():
                    os.replace(cand_map, saved_map)
                if cand_json.is_file():
                    try:
                        rec = json.loads(cand_json.read_text(encoding="utf-8"))
                        if isinstance(rec, dict):
                            rec["output"] = str(out_macho.resolve())
                            if rec.get("map") in (str(cand_map), str(cand_map.resolve())):
                                rec["map"] = str(saved_map.resolve())
                            if preserved_abi and not rec.get("adreno_abi_sha256"):
                                rec["adreno_abi_sha256"] = preserved_abi
                            cand_json.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
                    except (OSError, json.JSONDecodeError):
                        pass
                    dest_rec = out_json if prelink_ok else failed_json
                    os.replace(cand_json, dest_rec)
                    if not prelink_ok:
                        logger.warn(f"prelink failed; diagnostic record saved to {rel_posix(dest_rec, top)}")

            os.replace(cand_macho, out_macho)
            staged_files["kernel_macho"] = {
                "path": rel_posix(out_macho, top),
                "sha256": sha256_file(out_macho),
                "bytes": out_macho.stat().st_size,
            }
            if out_json.is_file():
                staged_files["kernel_json"] = {
                    "path": rel_posix(out_json, top),
                    "sha256": sha256_file(out_json),
                    "bytes": out_json.stat().st_size,
                }
            if saved_map.is_file():
                staged_files["kernel_map_json"] = {
                    "path": rel_posix(saved_map, top),
                    "sha256": sha256_file(saved_map),
                    "bytes": saved_map.stat().st_size,
                }
        steps_executed.append({"step": "prelink", "status": "ok", "elapsed_s": round(prelink_elapsed, 2)})

    summary = {
        **plan_summary,
        "steps_executed": steps_executed,
        "staged_outputs": staged_files,
    }
    write_json_clean(kernel_obj_abs / "legacy-adapter-summary.json", summary, top)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="uni-legacy-kernel",
        description="Declarative subprocess adapter for legacy kernel build trees",
    )
    parser.add_argument("--top", default=os.environ.get("UNI_TOP"), help="Workspace root directory")
    parser.add_argument(
        "--effective-config",
        default=os.environ.get("UNI_EFFECTIVE_CONFIG"),
        help="Path to effective-config.json",
    )
    parser.add_argument(
        "--kernel-src",
        default=os.environ.get("UNI_KERNEL_SRC"),
        help="Path to isolated patched kernel source (read-only input)",
    )
    parser.add_argument(
        "--kernel-obj",
        default=os.environ.get("UNI_KERNEL_OBJ") or os.environ.get("UNI_KERNEL_OUT"),
        help="Output directory for kernel artifacts",
    )
    parser.add_argument(
        "--kernel-logs",
        default=os.environ.get("UNI_KERNEL_LOGS"),
        help="Directory for per-step build logs",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=None,
        help="Parallel build jobs (>= 1)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        default=(os.environ.get("UNI_NO_COLOR") == "1"),
        help="Disable ANSI color output",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=(os.environ.get("UNI_QUIET") == "1"),
        help="Suppress non-essential step output",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=(os.environ.get("UNI_LEGACY_ADAPTER_DRY_RUN") == "1"),
        help="Assemble legacy-tree, validate config/scripts, and write adapter plan without compiling",
    )
    parser.add_argument(
        "--usb-debug",
        action="store_true",
        default=False,
        help="Enable opt-in USB debug console build hooks",
    )
    parser.add_argument(
        "--no-usb-debug",
        action="store_true",
        default=False,
        help="Disable opt-in USB debug console build hooks",
    )
    args = parser.parse_args(argv)
    logger = Logger(no_color=args.no_color, quiet=args.quiet)

    try:
        if args.usb_debug and args.no_usb_debug:
            raise SchemaError("--usb-debug and --no-usb-debug cannot be combined")
        usb_debug_flag = True if args.usb_debug else (False if args.no_usb_debug else None)
        missing = [
            name
            for name, val in (
                ("--top / UNI_TOP", args.top),
                ("--effective-config / UNI_EFFECTIVE_CONFIG", args.effective_config),
                ("--kernel-src / UNI_KERNEL_SRC", args.kernel_src),
                ("--kernel-obj / UNI_KERNEL_OBJ", args.kernel_obj),
            )
            if not val
        ]
        if missing:
            raise SchemaError("Missing required arguments/env: " + ", ".join(missing))

        kernel_obj = Path(args.kernel_obj)
        kernel_logs = Path(args.kernel_logs) if args.kernel_logs else (kernel_obj.parent / "logs")
        res = run_legacy_adapter(
            top=Path(args.top),
            effective_config_path=Path(args.effective_config),
            kernel_src=Path(args.kernel_src),
            kernel_obj=kernel_obj,
            kernel_logs=kernel_logs,
            dry_run=bool(args.dry_run),
            jobs=args.jobs,
            usb_debug=usb_debug_flag,
            no_color=args.no_color,
            quiet=args.quiet,
        )
        mode = "dry-run" if res["dry_run"] else "built"
        logger.pass_(f"uni-legacy-kernel: {res['target']} ({mode})")
        return 0
    except UniError as exc:
        logger.error(f"uni-legacy-kernel: {exc}")
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
