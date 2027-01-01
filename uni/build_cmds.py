# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Build subcommands: nothing, dtb, kernel-prep, kernel, clean, printconfig, get_build_var."""

from __future__ import annotations

import codecs
import contextlib
import fcntl
import json
import os
import selectors
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .adt import collect_adt_summary, normalize_adt
from .discovery import (
    atomic_write_bytes,
    ensure_within_workspace,
    rel_posix,
    sha256_file,
)
import tempfile

from .errors import BuildExecutionError, SchemaError, UniError
from .legacy_builtin_patches import prepare_patched_adt_pipeline
from .git_info import get_subprocess_timeout
from .legacy_kernel import resolve_jobs
from .legacy_package import extract_secret_variants, redact_secrets
from .log import Logger, colorize_subprocess_line, extract_failure_block, rotate_logs, strip_ansi
from .patches import prepare_isolated_kernel_source
from .provenance import write_artifact_manifest, write_resolution_manifests
from .resolver import ResolvedTarget
from .schema import HEX_RE, load_toml_file, validate_adt_config

# Subprocess runner script for legacy devicetree.generate (strict GPL/APSL process boundary)
_SUBPROCESS_ADT_RUNNER = """
import json, os, sys, tempfile
from pathlib import Path
from unixnu import devicetree

req = json.loads(sys.stdin.read())
blob = devicetree.generate(
    req["dtb"],
    req["config"],
    unique_chip_id=req["unique_chip_id"],
    data=bool(req["flags"].get("data", False)),
    trust=bool(req["flags"].get("trust", False)),
    addon=bool(req["flags"].get("addon", False)),
    root_policies=bool(req["flags"].get("root_policies", False)),
)
out_path = Path(req["output"])
fd, tmp = tempfile.mkstemp(prefix=".adt.", suffix=".tmp", dir=str(out_path.parent))
try:
    with os.fdopen(fd, "wb") as fh:
        fh.write(blob)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, out_path)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
"""


@contextlib.contextmanager
def target_lock(resolved: ResolvedTarget) -> Iterator[None]:
    """Serialize write and verify operations for the same target using a per-target lockfile."""
    out_root_raw = resolved.top / "out"
    if out_root_raw.is_symlink():
        raise BuildExecutionError("Refusing to lock: workspace 'out/' is a symlink")
    lock_dir = out_root_raw / ".locks"
    if lock_dir.is_symlink():
        raise BuildExecutionError("Refusing to lock: 'out/.locks' is a symlink")
    lock_dir.mkdir(parents=True, exist_ok=True)
    lock_name = f"{resolved.product_name}-{resolved.release_id}-{resolved.variant_namespace}__{resolved.variant_name}.lock"
    lock_path = lock_dir / lock_name
    with lock_path.open("a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def run_nothing(resolved: ResolvedTarget) -> dict[str, Any]:
    """Validate full config & patches, write provenance + effective-config + artifact manifests."""
    with target_lock(resolved):
        refs = write_resolution_manifests(resolved)
        art_ref = write_artifact_manifest(
            resolved,
            manifest_refs=refs,
            task="nothing",
            status="ok",
            artifacts=[],
            details={"patch_count": len(resolved.patches)},
        )
        return {
            "provenance": refs["provenance"]["path"],
            "effective_config": refs["effective_config"]["path"],
            "artifact_manifest": art_ref["path"],
        }


def _resolve_workspace_or_device_path(
    top: Path, device_dir: Path, rel_str: str, label: str
) -> Path:
    dev_cand = device_dir / rel_str
    if dev_cand.exists() or dev_cand.is_symlink():
        return ensure_within_workspace(dev_cand, top, label)
    top_cand = top / rel_str
    if top_cand.exists() or top_cand.is_symlink():
        return ensure_within_workspace(top_cand, top, label)
    return top_cand


HOMEBREW_KEG_BIN_DIRS: tuple[str, ...] = (
    "/opt/homebrew/opt/llvm/bin",
    "/opt/homebrew/opt/lld/bin",
    "/opt/homebrew/opt/dtc/bin",
    "/usr/local/opt/llvm/bin",
    "/usr/local/opt/lld/bin",
    "/usr/local/opt/dtc/bin",
)


def _check_tool_in_path(tool_name: str) -> str | None:
    """Resolve a tool name on PATH (checking ld.lld for lld, and Homebrew keg-only dirs on macOS)."""
    names = [tool_name, "ld.lld"] if tool_name == "lld" else [tool_name]
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    if sys.platform == "darwin":
        extra_dirs = [d for d in HOMEBREW_KEG_BIN_DIRS if Path(d).is_dir()]
        if extra_dirs:
            search_path = os.pathsep.join(extra_dirs)
            for name in names:
                found = shutil.which(name, path=search_path)
                if found:
                    return found
    return None


def _validate_chip_id_hex(val: str, source: str) -> str:
    cleaned = val.strip()
    if not cleaned or not HEX_RE.match(cleaned):
        raise SchemaError(f"{source}: unique_chip_id must be hexadecimal, got '{val}'")
    num = int(cleaned, 16)
    if not 0 < num < (1 << 64):
        raise SchemaError(f"{source}: unique_chip_id must be a nonzero 64-bit hex integer")
    return cleaned


def run_dtb(
    resolved: ResolvedTarget, *, unique_chip_id: str | None = None
) -> dict[str, Any]:
    """Compile DTS -> hardware.dtb and generate + normalize ADT via subprocess boundary."""
    with target_lock(resolved):
        env_chip_id = os.environ.get("UNI_ADT_UNIQUE_CHIP_ID")
        explicit_chip_id: str | None = None
        if unique_chip_id is not None:
            explicit_chip_id = _validate_chip_id_hex(unique_chip_id, "--unique-chip-id")
        elif env_chip_id is not None and env_chip_id.strip():
            explicit_chip_id = _validate_chip_id_hex(env_chip_id, "UNI_ADT_UNIQUE_CHIP_ID")

        refs = write_resolution_manifests(
            resolved, unique_chip_id_override=explicit_chip_id
        )
        dtb_cfg = resolved.effective_config["dtb"]
        missing: list[str] = []

        dts_rel = dtb_cfg.get("dts")
        dts_abs: Path | None = None
        adt_pipeline_rel = dtb_cfg.get("adt_pipeline")
        adt_config_rel = dtb_cfg.get("adt_config")
        adt_tool_spec = dtb_cfg.get("adt_tool")

        pipeline_dir: Path | None = None
        adt_cfg_data: dict[str, Any] | None = None
        adt_tool_exec: str | None = None
        resolved_inc_dirs: list[Path] = []

        try:
            if not dts_rel:
                missing.append("config: dtb.dts is not configured")
            else:
                dts_abs = _resolve_workspace_or_device_path(
                    resolved.top, resolved.device.device_dir, dts_rel, "dtb.dts"
                )
                if not dts_abs.is_file():
                    missing.append(f"file: DTS source '{dts_rel}' not found")

            dtc_bin = _check_tool_in_path("dtc")
            if dtc_bin is None:
                missing.append("tool: 'dtc' not found in PATH")

            for inc in dtb_cfg.get("include_dirs", []):
                inc_path = _resolve_workspace_or_device_path(
                    resolved.top, resolved.device.device_dir, inc, f"dtb.include_dirs:{inc}"
                )
                if not inc_path.is_dir():
                    missing.append(f"dir: DTS include directory '{inc}' not found")
                else:
                    resolved_inc_dirs.append(inc_path)

            if adt_pipeline_rel:
                pipeline_dir = _resolve_workspace_or_device_path(
                    resolved.top, resolved.device.device_dir, adt_pipeline_rel, "dtb.adt_pipeline"
                )
                if not (pipeline_dir / "unixnu" / "devicetree.py").is_file():
                    missing.append(
                        f"dir: ADT pipeline '{adt_pipeline_rel}/unixnu/devicetree.py' not found"
                    )
                if not adt_config_rel:
                    missing.append("config: dtb.adt_config is required when using dtb.adt_pipeline")
                else:
                    adt_cfg_abs = _resolve_workspace_or_device_path(
                        resolved.top, resolved.device.device_dir, adt_config_rel, "dtb.adt_config"
                    )
                    if not adt_cfg_abs.is_file():
                        missing.append(f"file: ADT config '{adt_config_rel}' not found")
                    else:
                        adt_cfg_data = validate_adt_config(
                            load_toml_file(adt_cfg_abs, rel_posix(adt_cfg_abs, resolved.top)),
                            rel_posix(adt_cfg_abs, resolved.top),
                        )
            elif adt_tool_spec:
                if "/" in adt_tool_spec or (resolved.device.device_dir / adt_tool_spec).exists() or (resolved.top / adt_tool_spec).exists():
                    cand = _resolve_workspace_or_device_path(
                        resolved.top, resolved.device.device_dir, adt_tool_spec, "dtb.adt_tool"
                    )
                    if cand.is_file():
                        adt_tool_exec = str(cand)
                    else:
                        missing.append(f"tool: ADT generator '{adt_tool_spec}' not found")
                else:
                    found = shutil.which(adt_tool_spec)
                    if found:
                        adt_tool_exec = found
                    else:
                        missing.append(f"tool: ADT generator '{adt_tool_spec}' not found")
            else:
                missing.append("config: neither dtb.adt_pipeline nor dtb.adt_tool is configured")

            for req_input in dtb_cfg.get("required_inputs", []):
                cand = _resolve_workspace_or_device_path(
                    resolved.top, resolved.device.device_dir, req_input, f"dtb.required_inputs:{req_input}"
                )
                if not cand.exists():
                    missing.append(f"input: required ADT input '{req_input}' not found")
        except UniError as exc:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="dtb",
                status="failed",
                artifacts=[],
                details={"step": "validate_inputs", "error": str(exc)},
            )
            raise

        if missing:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="dtb",
                status="failed",
                artifacts=[],
                missing_prerequisites=missing,
            )
            raise BuildExecutionError(
                "m dtb failed: missing prerequisites:\n  - " + "\n  - ".join(missing)
            )

        assert dts_abs is not None and dtc_bin is not None
        out_dtb_dir = resolved.out_dir_abs / "dtb"
        out_dtb_dir.mkdir(parents=True, exist_ok=True)
        dtb_out = out_dtb_dir / "hardware.dtb"
        adt_raw_out = out_dtb_dir / "device-tree.adt"
        adt_norm_out = out_dtb_dir / "device-tree.normalized.adt"

        # Remove stale artifacts and mark in_progress immediately so failures never leave stale ok status
        for old in (dtb_out, adt_raw_out, adt_norm_out):
            if old.exists() or old.is_symlink():
                old.unlink()
        write_artifact_manifest(
            resolved,
            manifest_refs=refs,
            task="dtb",
            status="in_progress",
            artifacts=[],
            details={"step": "started"},
        )

        timeout = get_subprocess_timeout()
        try:
            dtc_cmd = [dtc_bin, "-I", "dts", "-O", "dtb"]
            for inc_path in resolved_inc_dirs:
                dtc_cmd.extend(["-i", str(inc_path)])
            dtc_cmd.extend(["-o", str(dtb_out), str(dts_abs)])

            try:
                proc = subprocess.run(
                    dtc_cmd, capture_output=True, text=True, timeout=timeout, check=False
                )
            except subprocess.TimeoutExpired as exc:
                raise BuildExecutionError(f"m dtb failed: dtc timed out after {timeout}s") from exc

            if proc.returncode != 0 or not dtb_out.is_file():
                raise BuildExecutionError(
                    f"m dtb failed during dtc compilation: {(proc.stderr or proc.stdout).strip()}"
                )

            dtb_sha = sha256_file(dtb_out)
            dtb_bytes = dtb_out.stat().st_size

            normalizations: list[str] = list(dtb_cfg.get("normalizations", []))
            gen_flags: dict[str, bool] = {}
            eff_chip_id: str | None = explicit_chip_id

            if pipeline_dir is not None and adt_cfg_data is not None:
                gen_sec = adt_cfg_data["generation"]
                for norm in gen_sec.get("normalizations", []):
                    if norm not in normalizations:
                        normalizations.append(norm)
                gen_flags = {
                    "data": bool(gen_sec.get("data", False)),
                    "trust": bool(gen_sec.get("trust", False)),
                    "addon": bool(gen_sec.get("addon", False)),
                    "root_policies": bool(gen_sec.get("root_policies", False)),
                }
                if eff_chip_id is None:
                    eff_chip_id = gen_sec.get("default_test_unique_chip_id")

                merged_payload = dict(adt_cfg_data.get("payload", {}))
                eff_fixups = list(merged_payload.get("text_fixups", []))
                for fx in resolved.effective_config["kernel"].get("text_fixups", []):
                    if fx not in eff_fixups:
                        eff_fixups.append(fx)
                if eff_fixups:
                    merged_payload["text_fixups"] = eff_fixups

                req_payload = {
                    "dtb": str(dtb_out),
                    "output": str(adt_raw_out),
                    "unique_chip_id": eff_chip_id,
                    "flags": gen_flags,
                    "config": {
                        "payload": merged_payload,
                        "adt": adt_cfg_data.get("adt", {}),
                    },
                }
                sub_env = os.environ.copy()
                sub_env["PYTHONDONTWRITEBYTECODE"] = "1"
                try:
                    with tempfile.TemporaryDirectory(prefix="uni-adt-pipe-") as tmp_pipe:
                        sub_env["PYTHONPATH"] = str(
                            prepare_patched_adt_pipeline(pipeline_dir, Path(tmp_pipe))
                        )
                        proc_adt = subprocess.run(
                            [sys.executable, "-B", "-c", _SUBPROCESS_ADT_RUNNER],
                            input=json.dumps(req_payload, allow_nan=False),
                            env=sub_env,
                            capture_output=True,
                            text=True,
                            timeout=timeout,
                            check=False,
                        )
                except subprocess.TimeoutExpired as exc:
                    raise BuildExecutionError(
                        f"m dtb failed: ADT generation timed out after {timeout}s"
                    ) from exc
            else:
                assert adt_tool_exec is not None
                adt_cmd = [adt_tool_exec, *dtb_cfg.get("adt_args", []), str(dtb_out), str(adt_raw_out)]
                try:
                    proc_adt = subprocess.run(
                        adt_cmd, capture_output=True, text=True, timeout=timeout, check=False
                    )
                except subprocess.TimeoutExpired as exc:
                    raise BuildExecutionError(
                        f"m dtb failed: ADT tool timed out after {timeout}s"
                    ) from exc

            if proc_adt.returncode != 0 or not adt_raw_out.is_file():
                err_msg = (proc_adt.stderr or proc_adt.stdout or "").strip()
                # Extract final error line cleanly rather than raw traceback noise
                last_line = err_msg.splitlines()[-1] if err_msg else f"exit code {proc_adt.returncode}"
                raise BuildExecutionError(f"m dtb failed during ADT generation: {last_line}")

            raw_blob = adt_raw_out.read_bytes()
            raw_sha = sha256_file(adt_raw_out)
            summary = collect_adt_summary(raw_blob)
            norm_blob, applied_norms = normalize_adt(raw_blob, normalizations)
            atomic_write_bytes(adt_norm_out, norm_blob)
            norm_sha = sha256_file(adt_norm_out)

        except UniError as exc:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="dtb",
                status="failed",
                artifacts=[],
                details={"step": "dtb_pipeline", "error": str(exc)},
            )
            raise

        artifacts = [
            {
                "kind": "hardware_dtb",
                "path": rel_posix(dtb_out, resolved.top),
                "sha256": dtb_sha,
                "bytes": dtb_bytes,
            },
            {
                "kind": "adt_raw",
                "path": rel_posix(adt_raw_out, resolved.top),
                "sha256": raw_sha,
                "bytes": len(raw_blob),
            },
            {
                "kind": "adt_normalized",
                "path": rel_posix(adt_norm_out, resolved.top),
                "sha256": norm_sha,
                "bytes": len(norm_blob),
            },
        ]
        details: dict[str, Any] = {
            "hardware_dtb_sha256": dtb_sha,
            "hardware_dtb_bytes": dtb_bytes,
            "adt_raw_sha256": raw_sha,
            "adt_normalized_sha256": norm_sha,
            "adt_bytes": summary["adt_bytes"],
            "adt_node_count": summary["adt_node_count"],
            "adt_node_paths": summary["adt_node_paths"],
            "adt_chosen_properties": summary["adt_chosen_properties"],
            "adt_total_properties": summary["adt_total_properties"],
            "normalizations_applied": applied_norms,
            "generation_flags": gen_flags,
            "unique_chip_id_used": bool(eff_chip_id),
        }
        write_artifact_manifest(
            resolved,
            manifest_refs=refs,
            task="dtb",
            status="ok",
            artifacts=artifacts,
            details=details,
        )
        return {"artifacts": artifacts, "details": details}


def _run_kernel_prep_locked(
    resolved: ResolvedTarget, refs: dict[str, dict[str, str]]
) -> dict[str, Any]:
    kcfg = resolved.effective_config["kernel"]
    src_abs = resolved.top / kcfg["source_path"]
    if not src_abs.is_dir():
        missing = [f"dir: kernel source '{kcfg['source_path']}' not found"]
        write_artifact_manifest(
            resolved,
            manifest_refs=refs,
            task="kernel-prep",
            status="failed",
            artifacts=[],
            missing_prerequisites=missing,
        )
        raise BuildExecutionError(
            "m kernel-prep failed: missing prerequisites:\n  - " + "\n  - ".join(missing)
        )

    kernel_src_dest = resolved.out_dir_abs / "kernel" / "src"
    kernel_obj_dir = resolved.out_dir_abs / "kernel" / "obj"
    try:
        prep = prepare_isolated_kernel_source(
            top=resolved.top,
            source_dir=src_abs,
            dest_dir=kernel_src_dest,
            patches=resolved.patches,
            target_name=resolved.canonical_target,
            effective_config=resolved.effective_config,
            obj_dir=kernel_obj_dir,
        )
    except UniError as exc:
        write_artifact_manifest(
            resolved,
            manifest_refs=refs,
            task="kernel-prep",
            status="failed",
            artifacts=[],
            details={"step": "prepare_source", "error": str(exc)},
        )
        raise

    write_artifact_manifest(
        resolved,
        manifest_refs=refs,
        task="kernel-prep",
        status="ok",
        artifacts=[],
        details={"source_prep": prep},
    )
    return prep


def run_kernel_prep(resolved: ResolvedTarget) -> dict[str, Any]:
    """Prepare isolated target kernel source copy, apply downstream patches, and record L2 digest."""
    with target_lock(resolved):
        refs = write_resolution_manifests(resolved)
        prep = _run_kernel_prep_locked(resolved, refs)
        return {"source_prep": prep}


def run_kernel(
    resolved: ResolvedTarget,
    *,
    jobs: int | None = None,
    usb_debug: bool | None = None,
    logger: Logger | None = None,
) -> dict[str, Any]:
    """Run kernel-prep, verify cross-compile toolchain & build entry, and invoke build subprocess."""
    with target_lock(resolved):
        eff_jobs = resolve_jobs(jobs)
        refs = write_resolution_manifests(resolved)
        kcfg = resolved.effective_config["kernel"]

        try:
            prep = _run_kernel_prep_locked(resolved, refs)
        except UniError as exc:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="kernel",
                status="failed",
                artifacts=[],
                details={"step": "kernel-prep", "error": str(exc)},
            )
            raise

        kernel_src_dest = resolved.out_dir_abs / "kernel" / "src"
        missing: list[str] = []

        for tool_name in kcfg.get("required_tools", []):
            if _check_tool_in_path(tool_name) is None:
                missing.append(f"tool: '{tool_name}' not found in PATH")

        build_entry_rel = kcfg.get("build_entry")
        build_entry_abs: Path | None = None
        if build_entry_rel:
            build_entry_abs = _resolve_workspace_or_device_path(
                resolved.top, resolved.device.device_dir, build_entry_rel, "kernel.build_entry"
            )
            if not build_entry_abs.is_file():
                missing.append(f"file: kernel.build_entry '{build_entry_rel}' not found")
        else:
            if not (kernel_src_dest / "Makefile").is_file():
                missing.append(
                    f"file: no 'kernel.build_entry' configured and '{kcfg['source_path']}/Makefile' not found"
                )
            if _check_tool_in_path("make") is None and "tool: 'make' not found in PATH" not in missing:
                missing.append("tool: 'make' not found in PATH")

        if missing:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="kernel",
                status="failed",
                artifacts=[],
                missing_prerequisites=missing,
                details={"step": "check_toolchain", "source_prep": prep},
            )
            raise BuildExecutionError(
                "m kernel failed: missing build prerequisites:\n  - "
                + "\n  - ".join(missing)
            )

        kernel_out_dir = resolved.out_dir_abs / "kernel" / "obj"
        kernel_logs_dir = resolved.out_dir_abs / "kernel" / "logs"
        kernel_out_dir.mkdir(parents=True, exist_ok=True)
        kernel_logs_dir.mkdir(parents=True, exist_ok=True)

        if build_entry_abs is not None:
            if not os.access(build_entry_abs, os.X_OK):
                write_artifact_manifest(
                    resolved,
                    manifest_refs=refs,
                    task="kernel",
                    status="failed",
                    artifacts=[],
                    details={
                        "step": "check_toolchain",
                        "error": f"kernel.build_entry '{build_entry_rel}' is not executable",
                        "source_prep": prep,
                    },
                )
                raise BuildExecutionError(
                    f"m kernel failed: kernel.build_entry '{build_entry_rel}' is not executable"
                )
            cmd = [str(build_entry_abs)]
        else:
            cmd = ["make", f"-j{eff_jobs}", "-C", str(kernel_src_dest), *kcfg.get("make_args", [])]

        run_env = os.environ.copy()
        run_env.update(
            {
                "UNI_TOP": str(resolved.top),
                "UNI_TARGET": resolved.canonical_target,
                "UNI_KERNEL_SRC": str(kernel_src_dest),
                "UNI_KERNEL_OUT": str(kernel_out_dir),
                "UNI_KERNEL_OBJ": str(kernel_out_dir),
                "UNI_KERNEL_LOGS": str(kernel_logs_dir),
                "UNI_KERNEL_CONFIGURATION": kcfg["configuration"],
                "UNI_EFFECTIVE_CONFIG": str(resolved.out_dir_abs / "manifests" / "effective-config.json"),
                "UNI_ARTIFACT_MANIFEST": str(resolved.out_dir_abs / "manifests" / "artifact-manifest.json"),
                "UNI_PYTHON": sys.executable,
                "UNI_JOBS": str(eff_jobs),
                "JOBS": str(eff_jobs),
                "PYTHONDONTWRITEBYTECODE": "1",
                "UNIXNU_SKIP_PATCHES": "1",
            }
        )
        if usb_debug is True:
            run_env["UNI_USB_DEBUG"] = "1"
        elif usb_debug is False:
            run_env["UNI_USB_DEBUG"] = "0"
        if logger is not None:
            if not logger.out_color and not logger.err_color:
                run_env["UNI_NO_COLOR"] = "1"
            if logger.quiet:
                run_env["UNI_QUIET"] = "1"

        raw_bt = os.environ.get("UNI_BUILD_TIMEOUT")
        build_timeout: float | None = None
        if raw_bt and raw_bt.strip():
            try:
                v = float(raw_bt.strip())
                if v > 0:
                    build_timeout = v
            except ValueError:
                pass

        # Save plain uncolored log under out/.../logs/ (rotating to keep 8) and stream progress when logger is active
        out_logs_dir = resolved.out_dir_abs / "logs"
        if out_logs_dir.is_symlink():
            raise BuildExecutionError(
                f"Refusing to write build logs into symlinked directory '{rel_posix(out_logs_dir, resolved.top)}'"
            )
        out_logs_dir.mkdir(parents=True, exist_ok=True)
        ts_stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        run_log_path = out_logs_dir / f"uni-output_{ts_stamp}.{os.getpid()}.log"
        if run_log_path.is_symlink():
            raise BuildExecutionError(
                f"Refusing to write symlinked build log '{rel_posix(run_log_path, resolved.top)}'"
            )
        stream_live = (
            os.environ.get("UNI_STREAM_BUILD_OUTPUT") == "1"
            or (logger is not None and not logger.quiet)
        )
        collected_lines: list[str] = []

        def _terminate_pg(proc: subprocess.Popen[bytes]) -> None:
            pgid: int | None = None
            try:
                pgid = os.getpgid(proc.pid)
            except ProcessLookupError:
                return
            except OSError:
                pgid = None
            try:
                if pgid is not None:
                    os.killpg(pgid, signal.SIGTERM)
                else:
                    proc.terminate()
            except (ProcessLookupError, OSError):
                return
            try:
                proc.wait(timeout=0.3)
                return
            except subprocess.TimeoutExpired:
                pass
            try:
                if pgid is not None:
                    os.killpg(pgid, signal.SIGKILL)
                else:
                    proc.kill()
            except (ProcessLookupError, OSError):
                pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

        try:
            with run_log_path.open("w", encoding="utf-8", errors="replace") as log_fh:
                def _emit_line(raw_line: str) -> None:
                    plain = strip_ansi(raw_line.rstrip("\r\n"))
                    log_fh.write(plain + "\n")
                    collected_lines.append(plain)
                    if stream_live:
                        if logger is not None:
                            styled = colorize_subprocess_line(
                                plain, use_color=logger.out_color, use_256=logger.use_256
                            )
                            logger.stdout.write(styled + "\n")
                            logger.stdout.flush()
                        else:
                            sys.stdout.write(plain + "\n")
                            sys.stdout.flush()

                deadline = (time.monotonic() + build_timeout) if build_timeout is not None else None
                with subprocess.Popen(
                    cmd,
                    env=run_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    bufsize=0,
                    start_new_session=True,
                ) as proc:
                    try:
                        assert proc.stdout is not None
                        fd = proc.stdout.fileno()
                        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                        pending = ""
                        with selectors.DefaultSelector() as sel:
                            sel.register(fd, selectors.EVENT_READ)
                            while True:
                                if deadline is not None:
                                    remaining = deadline - time.monotonic()
                                    if remaining <= 0:
                                        raise subprocess.TimeoutExpired(cmd, build_timeout or 0.0)
                                    wait_slice: float | None = min(remaining, 0.2)
                                else:
                                    wait_slice = 0.2
                                events = sel.select(timeout=wait_slice)
                                if events:
                                    chunk = os.read(fd, 4096)
                                    if not chunk:
                                        break
                                    pending += decoder.decode(chunk, final=False)
                                    while "\n" in pending:
                                        line, pending = pending.split("\n", 1)
                                        _emit_line(line)
                        pending += decoder.decode(b"", final=True)
                        if pending:
                            _emit_line(pending)
                        if deadline is not None:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0 and proc.poll() is None:
                                raise subprocess.TimeoutExpired(cmd, build_timeout or 0.0)
                            proc.wait(timeout=max(0.0, remaining))
                        else:
                            proc.wait()
                        rc = int(proc.returncode)
                    except (subprocess.TimeoutExpired, KeyboardInterrupt):
                        _terminate_pg(proc)
                        raise
        except subprocess.TimeoutExpired as exc:
            rotate_logs(out_logs_dir, prefix="uni-output_", keep=8)
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="kernel",
                status="failed",
                artifacts=[],
                details={"step": "compile", "error": f"timed out after {build_timeout}s", "source_prep": prep},
            )
            raise BuildExecutionError(f"m kernel timed out after {build_timeout}s") from exc

        rotate_logs(out_logs_dir, prefix="uni-output_", keep=8)

        if rc != 0:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="kernel",
                status="failed",
                artifacts=[],
                details={"step": "compile", "returncode": rc, "source_prep": prep},
            )
            extracted = extract_failure_block("\n".join(collected_lines))
            if len(extracted) > 4000:
                extracted = extracted[-4000:]
            raise BuildExecutionError(
                f"m kernel failed (exit {rc}): {extracted}"
            )

        if os.environ.get("UNI_LEGACY_ADAPTER_DRY_RUN") == "1":
            plan_file = kernel_logs_dir / "legacy-adapter-plan.json"
            dry_details: dict[str, Any] = {
                "dry_run": True,
                "source_prep": prep,
            }
            if plan_file.is_file():
                dry_details["plan_path"] = rel_posix(plan_file, resolved.top)
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="kernel",
                status="dry_run",
                artifacts=[],
                details=dry_details,
            )
            return {
                "artifacts": [],
                "dry_run": True,
                "source_prep": prep,
                "details": dry_details,
                "output_log": rel_posix(run_log_path, resolved.top),
            }

        artifacts: list[dict[str, Any]] = []
        for produced in sorted(kernel_out_dir.rglob("*")):
            if produced.is_file():
                artifacts.append(
                    {
                        "kind": "kernel_output",
                        "path": rel_posix(produced, resolved.top),
                        "sha256": sha256_file(produced),
                        "bytes": produced.stat().st_size,
                    }
                )
        if not artifacts:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="kernel",
                status="failed",
                artifacts=[],
                details={"step": "verify_outputs", "source_prep": prep},
            )
            raise BuildExecutionError(
                "m kernel build command exited 0 but produced no artifacts under kernel/obj"
            )

        write_artifact_manifest(
            resolved,
            manifest_refs=refs,
            task="kernel",
            status="ok",
            artifacts=artifacts,
            details={"source_prep": prep, "output_log": rel_posix(run_log_path, resolved.top)},
        )
        return {
            "artifacts": artifacts,
            "source_prep": prep,
            "output_log": rel_posix(run_log_path, resolved.top),
        }


def run_package(
    resolved: ResolvedTarget,
    *,
    jobs: int | None = None,
    ram: str | None = None,
    data_gib: int | None = None,
    gpu_backend: str | None = None,
    unique_chip_id: str | None = None,
    init_data: bool = False,
    data_ramdisk: str | None = None,
    skip_extract: bool | None = None,
    skip_setup: bool | None = None,
    auto_login: bool | None = None,
    boot_menu_timeout: int | None = None,
    boot_menu_theme: str | None = None,
    usb_debug: bool | None = None,
    user_stdin_json: str | None = None,
    dry_run: bool = False,
    logger: Logger | None = None,
) -> dict[str, Any]:
    """Run declarative packaging (`m package` / `m bootimage`) via subprocess boundary."""
    eff_jobs = resolve_jobs(jobs)
    with target_lock(resolved):
        refs = write_resolution_manifests(resolved)
        pkg_cfg = resolved.effective_config.get("package") or {}
        if not pkg_cfg:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="package",
                status="failed",
                artifacts=[],
                missing_prerequisites=["config: [package] / [product.releases.<rel>.package] is not configured"],
            )
            raise BuildExecutionError(
                "m package failed: target has no declarative [package] configuration"
            )

        missing: list[str] = []
        for t in pkg_cfg.get("required_tools") or []:
            if _check_tool_in_path(t) is None:
                missing.append(f"tool: '{t}' not found in PATH")

        tool_entry_rel = pkg_cfg.get("tool_entry") or "build/bin/uni-legacy-package"
        try:
            tool_entry_abs = _resolve_workspace_or_device_path(
                resolved.top, resolved.device.device_dir, tool_entry_rel, "package.tool_entry"
            )
        except UniError as exc:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="package",
                status="failed",
                artifacts=[],
                details={"step": "validate_tool_entry", "error": str(exc)},
            )
            raise

        if not tool_entry_abs.is_file():
            missing.append(f"file: package.tool_entry '{tool_entry_rel}' not found")

        if missing:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="package",
                status="failed",
                artifacts=[],
                missing_prerequisites=missing,
            )
            raise BuildExecutionError(
                "m package failed: missing prerequisites:\n  - " + "\n  - ".join(missing)
            )

        out_logs_dir = resolved.out_dir_abs / "logs"
        if out_logs_dir.is_symlink():
            raise BuildExecutionError(
                f"Refusing to write build logs into symlinked directory '{rel_posix(out_logs_dir, resolved.top)}'"
            )
        out_logs_dir.mkdir(parents=True, exist_ok=True)
        ts_stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        run_log_path = out_logs_dir / f"uni-output_{ts_stamp}.{os.getpid()}.log"
        if run_log_path.is_symlink():
            raise BuildExecutionError(
                f"Refusing to write symlinked build log '{rel_posix(run_log_path, resolved.top)}'"
            )

        pkg_root = resolved.out_dir_abs / "package"
        if pkg_root.is_symlink():
            raise BuildExecutionError(
                f"Refusing to write package outputs into symlinked directory '{rel_posix(pkg_root, resolved.top)}'"
            )
        pkg_root.mkdir(parents=True, exist_ok=True)

        run_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("UNIXNU_LAB_USER", "UNIXNU_LAB_PASSWORD", "UNI_PKG_USER_STDIN")
        }
        run_env.update(
            {
                "UNI_TOP": str(resolved.top),
                "UNI_TARGET": resolved.canonical_target,
                "UNI_OUT_DIR": str(resolved.out_dir_abs),
                "UNI_EFFECTIVE_CONFIG": str(resolved.top / refs["effective_config"]["path"]),
                "JOBS": str(eff_jobs),
                "UNI_JOBS": str(eff_jobs),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        )
        eff_dry_run = bool(dry_run or os.environ.get("UNI_LEGACY_PACKAGE_DRY_RUN") == "1")

        cmd = [str(tool_entry_abs), "-j", str(eff_jobs)]
        if eff_dry_run:
            cmd.append("--dry-run")
        if ram:
            cmd.extend(["--ram", str(ram)])
        if data_gib is not None:
            cmd.extend(["--data-gib", str(data_gib)])
        if gpu_backend:
            cmd.extend(["--gpu-backend", str(gpu_backend)])
        if unique_chip_id:
            cmd.extend(["--unique-chip-id", str(unique_chip_id)])
        if init_data:
            cmd.append("--init-data")
        if data_ramdisk:
            cmd.extend(["--data-ramdisk", str(data_ramdisk)])
        if skip_extract is True:
            cmd.append("--skip-extract")
        elif skip_extract is False:
            cmd.append("--no-skip-extract")
        if skip_setup is True:
            cmd.append("--skip-setup")
        elif skip_setup is False:
            cmd.append("--no-skip-setup")
        if auto_login is True:
            cmd.append("--auto-login")
        elif auto_login is False:
            cmd.append("--no-auto-login")
        if boot_menu_timeout is not None:
            cmd.extend(["--boot-menu-timeout", str(boot_menu_timeout)])
        if boot_menu_theme:
            cmd.extend(["--boot-menu-theme", str(boot_menu_theme)])
        if usb_debug is True:
            cmd.append("--usb-debug")
            run_env["UNI_USB_DEBUG"] = "1"
        elif usb_debug is False:
            cmd.append("--no-usb-debug")
            run_env["UNI_USB_DEBUG"] = "0"
        if user_stdin_json is not None:
            cmd.append("--user-stdin")
        if logger is not None and not logger.out_color:
            cmd.append("--no-color")

        build_timeout: float | None = None
        raw_bt = os.environ.get("UNI_BUILD_TIMEOUT")
        if raw_bt and raw_bt.strip():
            try:
                v = float(raw_bt.strip())
                if v > 0:
                    build_timeout = v
            except ValueError:
                pass

        stream_live = (
            os.environ.get("UNI_STREAM_BUILD_OUTPUT") == "1"
            or (logger is not None and not logger.quiet)
        )
        collected_lines: list[str] = []

        def _terminate_pg(proc: subprocess.Popen[bytes]) -> None:
            pgid: int | None = None
            try:
                pgid = os.getpgid(proc.pid)
            except ProcessLookupError:
                return
            except OSError:
                pgid = None
            try:
                if pgid is not None:
                    os.killpg(pgid, signal.SIGTERM)
                else:
                    proc.terminate()
            except (ProcessLookupError, OSError):
                return
            try:
                proc.wait(timeout=0.3)
                return
            except subprocess.TimeoutExpired:
                pass
            try:
                if pgid is not None:
                    os.killpg(pgid, signal.SIGKILL)
                else:
                    proc.kill()
            except (ProcessLookupError, OSError):
                pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

        secret_tokens = extract_secret_variants(user_stdin_json)

        try:
            with run_log_path.open("w", encoding="utf-8", errors="replace") as log_fh:
                def _emit_line(raw_line: str) -> None:
                    plain = redact_secrets(strip_ansi(raw_line.rstrip("\r\n")), secret_tokens)
                    log_fh.write(plain + "\n")
                    collected_lines.append(plain)
                    if stream_live:
                        if logger is not None:
                            styled = colorize_subprocess_line(
                                plain, use_color=logger.out_color, use_256=logger.use_256
                            )
                            logger.stdout.write(styled + "\n")
                            logger.stdout.flush()
                        else:
                            sys.stdout.write(plain + "\n")
                            sys.stdout.flush()

                deadline = (time.monotonic() + build_timeout) if build_timeout is not None else None
                with subprocess.Popen(
                    cmd,
                    env=run_env,
                    stdin=subprocess.PIPE if user_stdin_json is not None else subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    bufsize=0,
                    process_group=0,
                ) as proc:
                    try:
                        if user_stdin_json is not None and proc.stdin is not None:
                            try:
                                proc.stdin.write(user_stdin_json.encode("utf-8"))
                                proc.stdin.flush()
                            except BrokenPipeError:
                                pass
                            finally:
                                proc.stdin.close()
                        assert proc.stdout is not None
                        fd = proc.stdout.fileno()
                        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                        pending = ""
                        with selectors.DefaultSelector() as sel:
                            sel.register(fd, selectors.EVENT_READ)
                            while True:
                                if deadline is not None:
                                    remaining = deadline - time.monotonic()
                                    if remaining <= 0:
                                        raise subprocess.TimeoutExpired(cmd, build_timeout or 0.0)
                                    wait_slice: float | None = min(remaining, 0.2)
                                else:
                                    wait_slice = 0.2
                                events = sel.select(timeout=wait_slice)
                                if events:
                                    chunk = os.read(fd, 4096)
                                    if not chunk:
                                        break
                                    pending += decoder.decode(chunk, final=False)
                                    while "\n" in pending:
                                        line, pending = pending.split("\n", 1)
                                        _emit_line(line)
                        pending += decoder.decode(b"", final=True)
                        if pending:
                            _emit_line(pending)
                        if deadline is not None:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0 and proc.poll() is None:
                                raise subprocess.TimeoutExpired(cmd, build_timeout or 0.0)
                            proc.wait(timeout=max(0.0, remaining))
                        else:
                            proc.wait()
                        rc = int(proc.returncode)
                    except (subprocess.TimeoutExpired, KeyboardInterrupt):
                        _terminate_pg(proc)
                        raise
        except subprocess.TimeoutExpired as exc:
            rotate_logs(out_logs_dir, prefix="uni-output_", keep=8)
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="package",
                status="failed",
                artifacts=[],
                details={"step": "package", "error": f"timed out after {build_timeout}s"},
            )
            raise BuildExecutionError(f"m package timed out after {build_timeout}s") from exc

        rotate_logs(out_logs_dir, prefix="uni-output_", keep=8)

        if rc != 0:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="package",
                status="failed",
                artifacts=[],
                details={"step": "package", "returncode": rc},
            )
            extracted = redact_secrets(extract_failure_block("\n".join(collected_lines)), secret_tokens)
            if len(extracted) > 4000:
                extracted = extracted[-4000:]
            raise BuildExecutionError(f"m package failed (exit {rc}): {extracted}")

        if eff_dry_run:
            plan_file = pkg_root / "logs" / "package-plan.json"
            dry_details: dict[str, Any] = {
                "dry_run": True,
                "output_log": rel_posix(run_log_path, resolved.top),
            }
            if plan_file.is_file():
                dry_details["plan_path"] = rel_posix(plan_file, resolved.top)
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="package",
                status="dry_run",
                artifacts=[],
                details=dry_details,
            )
            return {
                "artifacts": [],
                "dry_run": True,
                "details": dry_details,
                "output_log": rel_posix(run_log_path, resolved.top),
            }

        artifacts: list[dict[str, Any]] = []
        pkg_manifest = pkg_root / "package.manifest.json"
        if pkg_manifest.is_file():
            try:
                mdata = json.loads(pkg_manifest.read_text(encoding="utf-8"))
                for name, info in sorted((mdata.get("outputs") or {}).items()):
                    rel_p = info.get("path")
                    if not rel_p:
                        continue
                    abs_p = ensure_within_workspace(resolved.top / rel_p, resolved.top, f"package.output:{name}")
                    if abs_p.is_file():
                        artifacts.append(
                            {
                                "kind": "package_output",
                                "name": name,
                                "path": rel_posix(abs_p, resolved.top),
                                "sha256": sha256_file(abs_p),
                                "bytes": abs_p.stat().st_size,
                            }
                        )
            except (OSError, json.JSONDecodeError):
                pass
            artifacts.append(
                {
                    "kind": "package_manifest",
                    "name": "package.manifest.json",
                    "path": rel_posix(pkg_manifest, resolved.top),
                    "sha256": sha256_file(pkg_manifest),
                    "bytes": pkg_manifest.stat().st_size,
                }
            )
        else:
            for produced in sorted(pkg_root.iterdir()):
                if produced.is_file() and not produced.is_symlink():
                    artifacts.append(
                        {
                            "kind": "package_output",
                            "name": produced.name,
                            "path": rel_posix(produced, resolved.top),
                            "sha256": sha256_file(produced),
                            "bytes": produced.stat().st_size,
                        }
                    )

        if not artifacts:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="package",
                status="failed",
                artifacts=[],
                details={"step": "verify_outputs"},
            )
            raise BuildExecutionError(
                "m package command exited 0 but produced no artifacts under package/"
            )

        write_artifact_manifest(
            resolved,
            manifest_refs=refs,
            task="package",
            status="ok",
            artifacts=artifacts,
            details={"output_log": rel_posix(run_log_path, resolved.top)},
        )
        return {
            "artifacts": artifacts,
            "output_log": rel_posix(run_log_path, resolved.top),
        }


def run_userdata(
    resolved: ResolvedTarget,
    *,
    jobs: int | None = None,
    partition_gib: int | None = None,
    compress: bool | None = None,
    delete_aea_after: bool = False,
    delete_decrypted_after: bool = False,
    dry_run: bool = False,
    logger: Logger | None = None,
) -> dict[str, Any]:
    """Run declarative userdata image build (`m userdata`) via subprocess boundary."""
    eff_jobs = resolve_jobs(jobs)
    with target_lock(resolved):
        refs = write_resolution_manifests(resolved)
        ud_cfg = resolved.effective_config.get("userdata") or {}
        if not ud_cfg:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="userdata",
                status="failed",
                artifacts=[],
                missing_prerequisites=[
                    "config: [userdata] / [product.releases.<rel>.userdata] is not configured"
                ],
            )
            raise BuildExecutionError(
                "m userdata failed: target has no declarative [userdata] configuration"
            )

        missing: list[str] = []
        for t in ud_cfg.get("required_tools") or []:
            if _check_tool_in_path(t) is None:
                missing.append(f"tool: '{t}' not found in PATH")

        eff_dry_run = bool(dry_run or os.environ.get("UNI_LEGACY_USERDATA_DRY_RUN") == "1")
        eff_compress = bool(ud_cfg.get("compress", False)) if compress is None else bool(compress)
        if eff_compress and not eff_dry_run and _check_tool_in_path("zstd") is None:
            missing.append("tool: 'zstd' not found in PATH (required for --compress)")

        tool_entry_rel = ud_cfg.get("tool_entry") or "build/bin/uni-legacy-userdata"
        try:
            tool_entry_abs = _resolve_workspace_or_device_path(
                resolved.top, resolved.device.device_dir, tool_entry_rel, "userdata.tool_entry"
            )
        except UniError as exc:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="userdata",
                status="failed",
                artifacts=[],
                details={"step": "validate_tool_entry", "error": str(exc)},
            )
            raise

        if not tool_entry_abs.is_file():
            missing.append(f"file: userdata.tool_entry '{tool_entry_rel}' not found")

        if missing:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="userdata",
                status="failed",
                artifacts=[],
                missing_prerequisites=missing,
            )
            raise BuildExecutionError(
                "m userdata failed: missing prerequisites:\n  - " + "\n  - ".join(missing)
            )

        out_logs_dir = resolved.out_dir_abs / "logs"
        if out_logs_dir.is_symlink():
            raise BuildExecutionError(
                f"Refusing to write build logs into symlinked directory '{rel_posix(out_logs_dir, resolved.top)}'"
            )
        out_logs_dir.mkdir(parents=True, exist_ok=True)
        ts_stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        run_log_path = out_logs_dir / f"uni-output_{ts_stamp}.{os.getpid()}.log"
        if run_log_path.is_symlink():
            raise BuildExecutionError(
                f"Refusing to write symlinked build log '{rel_posix(run_log_path, resolved.top)}'"
            )

        ud_root = resolved.out_dir_abs / "userdata"
        if ud_root.is_symlink():
            raise BuildExecutionError(
                f"Refusing to write userdata outputs into symlinked directory '{rel_posix(ud_root, resolved.top)}'"
            )
        ud_root.mkdir(parents=True, exist_ok=True)

        run_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("UNIXNU_LAB_USER", "UNIXNU_LAB_PASSWORD", "UNI_PKG_USER_STDIN")
        }
        run_env.update(
            {
                "UNI_TOP": str(resolved.top),
                "UNI_TARGET": resolved.canonical_target,
                "UNI_OUT_DIR": str(resolved.out_dir_abs),
                "UNI_EFFECTIVE_CONFIG": str(resolved.top / refs["effective_config"]["path"]),
                "JOBS": str(eff_jobs),
                "UNI_JOBS": str(eff_jobs),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        )

        cmd = [str(tool_entry_abs), "-j", str(eff_jobs)]
        if eff_dry_run:
            cmd.append("--dry-run")
        if partition_gib is not None:
            cmd.extend(["--partition-gib", str(partition_gib)])
        if compress is True:
            cmd.append("--compress")
        elif compress is False:
            cmd.append("--no-compress")
        if delete_aea_after:
            cmd.append("--delete-aea-after")
        if delete_decrypted_after:
            cmd.append("--delete-decrypted-after")
        if logger is not None and not logger.out_color:
            cmd.append("--no-color")

        build_timeout: float | None = None
        raw_bt = os.environ.get("UNI_BUILD_TIMEOUT")
        if raw_bt and raw_bt.strip():
            try:
                v = float(raw_bt.strip())
                if v > 0:
                    build_timeout = v
            except ValueError:
                pass

        stream_live = (
            os.environ.get("UNI_STREAM_BUILD_OUTPUT") == "1"
            or (logger is not None and not logger.quiet)
        )
        collected_lines: list[str] = []

        def _terminate_pg(proc: subprocess.Popen[bytes]) -> None:
            pgid: int | None = None
            try:
                pgid = os.getpgid(proc.pid)
            except ProcessLookupError:
                return
            except OSError:
                pgid = None
            try:
                if pgid is not None:
                    os.killpg(pgid, signal.SIGTERM)
                else:
                    proc.terminate()
            except (ProcessLookupError, OSError):
                return
            try:
                proc.wait(timeout=0.3)
                return
            except subprocess.TimeoutExpired:
                pass
            try:
                if pgid is not None:
                    os.killpg(pgid, signal.SIGKILL)
                else:
                    proc.kill()
            except (ProcessLookupError, OSError):
                pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

        try:
            with run_log_path.open("w", encoding="utf-8", errors="replace") as log_fh:
                def _emit_line(raw_line: str) -> None:
                    plain = strip_ansi(raw_line.rstrip("\r\n"))
                    log_fh.write(plain + "\n")
                    collected_lines.append(plain)
                    if stream_live:
                        if logger is not None:
                            styled = colorize_subprocess_line(
                                plain, use_color=logger.out_color, use_256=logger.use_256
                            )
                            logger.stdout.write(styled + "\n")
                            logger.stdout.flush()
                        else:
                            sys.stdout.write(plain + "\n")
                            sys.stdout.flush()

                deadline = (time.monotonic() + build_timeout) if build_timeout is not None else None
                with subprocess.Popen(
                    cmd,
                    env=run_env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    bufsize=0,
                    process_group=0,
                ) as proc:
                    try:
                        assert proc.stdout is not None
                        fd = proc.stdout.fileno()
                        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                        pending = ""
                        with selectors.DefaultSelector() as sel:
                            sel.register(fd, selectors.EVENT_READ)
                            while True:
                                if deadline is not None:
                                    remaining = deadline - time.monotonic()
                                    if remaining <= 0:
                                        raise subprocess.TimeoutExpired(cmd, build_timeout or 0.0)
                                    wait_slice: float | None = min(remaining, 0.2)
                                else:
                                    wait_slice = 0.2
                                events = sel.select(timeout=wait_slice)
                                if events:
                                    chunk = os.read(fd, 4096)
                                    if not chunk:
                                        break
                                    pending += decoder.decode(chunk, final=False)
                                    while "\n" in pending:
                                        line, pending = pending.split("\n", 1)
                                        _emit_line(line)
                        pending += decoder.decode(b"", final=True)
                        if pending:
                            _emit_line(pending)
                        if deadline is not None:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0 and proc.poll() is None:
                                raise subprocess.TimeoutExpired(cmd, build_timeout or 0.0)
                            proc.wait(timeout=max(0.0, remaining))
                        else:
                            proc.wait()
                        rc = int(proc.returncode)
                    except (subprocess.TimeoutExpired, KeyboardInterrupt):
                        _terminate_pg(proc)
                        raise
        except subprocess.TimeoutExpired as exc:
            rotate_logs(out_logs_dir, prefix="uni-output_", keep=8)
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="userdata",
                status="failed",
                artifacts=[],
                details={"step": "userdata", "error": f"timed out after {build_timeout}s"},
            )
            raise BuildExecutionError(f"m userdata timed out after {build_timeout}s") from exc

        rotate_logs(out_logs_dir, prefix="uni-output_", keep=8)

        if rc != 0:
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="userdata",
                status="failed",
                artifacts=[],
                details={"step": "userdata", "returncode": rc},
            )
            extracted = extract_failure_block("\n".join(collected_lines))
            if len(extracted) > 4000:
                extracted = extracted[-4000:]
            raise BuildExecutionError(f"m userdata failed (exit {rc}): {extracted}")

        plan_file = ud_root / "logs" / "userdata-plan.json"
        plan_data: dict[str, Any] = {}
        if plan_file.is_file():
            try:
                plan_data = json.loads(plan_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                plan_data = {}

        if eff_dry_run:
            dry_details: dict[str, Any] = {
                "dry_run": True,
                "output_log": rel_posix(run_log_path, resolved.top),
            }
            if plan_file.is_file():
                dry_details["plan_path"] = rel_posix(plan_file, resolved.top)
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="userdata",
                status="dry_run",
                artifacts=[],
                details=dry_details,
            )
            return {
                "artifacts": [],
                "dry_run": True,
                "details": dry_details,
                "output_log": rel_posix(run_log_path, resolved.top),
            }

        artifacts: list[dict[str, Any]] = []
        ud_json = ud_root / "userdata-root.json"
        ud_sums = ud_root / "SHA256SUMS"
        for name, kind in (
            ("userdata-root.img", "userdata_image"),
            ("userdata-root.img.zst", "userdata_compressed_image"),
            ("userdata-root.json", "userdata_report"),
            ("SHA256SUMS", "userdata_checksums"),
        ):
            cand = ud_root / name
            if cand.is_file() and not cand.is_symlink():
                artifacts.append(
                    {
                        "kind": kind,
                        "name": name,
                        "path": rel_posix(cand, resolved.top),
                        "sha256": sha256_file(cand),
                        "bytes": cand.stat().st_size,
                    }
                )

        if not any(a["kind"] == "userdata_image" for a in artifacts):
            write_artifact_manifest(
                resolved,
                manifest_refs=refs,
                task="userdata",
                status="failed",
                artifacts=[],
                details={"step": "verify_outputs"},
            )
            raise BuildExecutionError(
                "m userdata command exited 0 but produced no userdata-root.img under userdata/"
            )

        ud_details: dict[str, Any] = {
            "output_log": rel_posix(run_log_path, resolved.top),
        }
        if plan_file.is_file():
            ud_details["plan_path"] = rel_posix(plan_file, resolved.top)
        if plan_data.get("max_data_gib") is not None:
            ud_details["max_data_gib"] = plan_data["max_data_gib"]
        if plan_data.get("partition_budget") is not None:
            ud_details["partition_budget"] = plan_data["partition_budget"]
        elif ud_json.is_file():
            try:
                jdata = json.loads(ud_json.read_text(encoding="utf-8"))
                if jdata.get("max_data_gib") is not None:
                    ud_details["max_data_gib"] = jdata["max_data_gib"]
                if jdata.get("partition_budget") is not None:
                    ud_details["partition_budget"] = jdata["partition_budget"]
            except (OSError, json.JSONDecodeError):
                pass
        if ud_sums.is_file():
            ud_details["checksums_path"] = rel_posix(ud_sums, resolved.top)

        write_artifact_manifest(
            resolved,
            manifest_refs=refs,
            task="userdata",
            status="ok",
            artifacts=artifacts,
            details=ud_details,
        )
        return {
            "artifacts": artifacts,
            "details": ud_details,
            "output_log": rel_posix(run_log_path, resolved.top),
        }


def _validate_clean_target_path(resolved: ResolvedTarget) -> Path:
    """Validate out/ and target output paths BEFORE creating any locks or deleting anything."""
    out_root_raw = resolved.top / "out"
    if out_root_raw.is_symlink():
        raise BuildExecutionError("Refusing to clean: workspace 'out/' is a symlink")
    out_root = out_root_raw.resolve()

    parent_raw = resolved.out_dir_abs.parent
    target_raw = resolved.out_dir_abs
    if parent_raw.is_symlink() or target_raw.is_symlink():
        raise BuildExecutionError(
            f"Refusing to clean symlinked output path '{resolved.out_dir_rel}'"
        )

    expected_exact = (
        out_root
        / f"{resolved.product_name}-{resolved.release_id}"
        / f"{resolved.variant_namespace}__{resolved.variant_name}"
    )
    target_out = target_raw.resolve()
    if target_out == out_root or target_out != expected_exact:
        raise BuildExecutionError(
            f"Refusing to clean unexpected output path '{resolved.out_dir_rel}'"
        )
    return target_raw


def run_clean(resolved: ResolvedTarget) -> dict[str, Any]:
    """Remove ONLY the selected target's regenerable output directory under out/ (symlink-safe)."""
    _validate_clean_target_path(resolved)
    with target_lock(resolved):
        target_raw = _validate_clean_target_path(resolved)
        if target_raw.exists():
            if not target_raw.is_dir():
                raise BuildExecutionError(
                    f"Refusing to clean non-directory output path '{resolved.out_dir_rel}'"
                )
            shutil.rmtree(target_raw)
            return {"cleaned": resolved.out_dir_rel, "existed": True}
        return {"cleaned": resolved.out_dir_rel, "existed": False}


def format_printconfig(resolved: ResolvedTarget) -> str:
    k = resolved.effective_config["kernel"]
    d = resolved.effective_config["device"]
    o = resolved.effective_config["os"]
    lines = [
        "============================================",
        f"TARGET_PRODUCT={resolved.product_name}",
        f"TARGET_RELEASE={resolved.release_id}",
        f"TARGET_VARIANT={resolved.canonical_variant}",
        f"TARGET_DEVICE={d['codename']}",
        f"TARGET_VENDOR={d['vendor']}",
        f"TARGET_SOC={d['soc']}",
        f"TARGET_ARCH={k['target_arch']}",
        f"TARGET_OS={o['id']} ({o['family']} {o['version']})",
        f"TARGET_XNU_GENERATION={o['xnu_generation']}",
        f"TARGET_KERNEL_CONFIGURATION={k['configuration']}",
        f"TARGET_DEFCONFIG={k['defconfig'] or ''}",
        f"OUT_DIR={resolved.out_dir_rel}",
        f"RELEASE_ELIGIBLE={'true' if resolved.release_eligible else 'false'}",
        f"PATCH_COUNT={len(resolved.patches)}",
        "============================================",
    ]
    return "\n".join(lines)


def get_build_var(resolved: ResolvedTarget, var_name: str) -> str:
    if var_name not in resolved.build_vars:
        raise UniError(
            f"Unknown build variable '{var_name}' "
            f"(available: {', '.join(sorted(resolved.build_vars.keys()))})"
        )
    return resolved.build_vars[var_name]
