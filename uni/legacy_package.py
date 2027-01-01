# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Declarative packaging adapter for `m package` / `uni build package`.

Orchestrates legacy packaging entrypoints strictly across a subprocess boundary
with zero hardcoded device/OS/host names, credentials, or UUIDs. All writable
operations (firmware extraction, UEFI/EDK II builds, GPU/runtime builds, Data
seed creation, payload FAT packing, and boot image assembly) stay isolated under
`out/<product>-<release>/<ns>__<name>/package/` using CoW copies without `.git`
metadata so workspace source repositories remain spotless under
`git status --ignored`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

from .discovery import (
    atomic_write_text,
    ensure_within_workspace,
    rel_posix,
    sha256_file,
)
from .errors import BuildExecutionError, SchemaError, UniError
from .legacy_builtin_patches import (
    apply_builtin_unixnu_package_patches,
    apply_builtin_unixnu_scripts_patches,
)
from .git_info import (
    build_isolated_git_env,
    compute_worktree_content_fingerprint,
    get_subprocess_timeout,
)
from .legacy_kernel import (
    _APPEND_FALLBACK_PATH_DIRS,
    _DARWIN_CA_BUNDLE_CANDIDATES,
    _PREPEND_KEG_PATH_DIRS,
    _atomic_copy_file,
    _copy_scripts_overlay,
    _ensure_link_dest_within,
    _ensure_tree_input_within_workspace,
    _ensure_within_dir,
    _populate_symlink_dir_contents,
    _resolve_driver_patches,
    _run_logged_step,
    _safe_shlex_split,
    _safe_symlink,
    _substitute_placeholders,
    parse_kconfig_file,
    parse_strict_positive_int,
    resolve_jobs,
    resolve_usb_debug_enabled,
)
from .log import Logger, extract_failure_block
from .patches import copy_cow_tree, validate_tree_symlinks_within_workspace
from .provenance import write_json_clean
from .schema import HEX_RE

_SHORT_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
_FORBIDDEN_SHORT_USERS = frozenset({"root", "daemon", "nobody"})
_RAM_ARG_RE = re.compile(r"^([1-9][0-9]*)(?:gb)?$", re.IGNORECASE)

# Subprocess probe for Adreno ABI digest (strict GPL/APSL process boundary)
_SUBPROCESS_ABI_PROBE = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from unixnu import kernel as legacy_kernel

class _MiniCtx:
    def __init__(self, tree):
        self.tree = Path(tree)

abi = legacy_kernel.adreno_abi_sha256(_MiniCtx(sys.argv[2]))
print(json.dumps({"adreno_abi_sha256": abi}))
"""

# Subprocess runner for AEA disk-image decryption (strict GPL/APSL process boundary)
_SUBPROCESS_AEA_DECRYPT = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from unixnu import ipsw as legacy_ipsw

decrypted = legacy_ipsw.decrypt_aea(Path(sys.argv[2]))
print(json.dumps({"decrypted": str(decrypted)}))
"""


def _refuse_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise BuildExecutionError(f"Refusing to use symlinked path for {label}")


def extract_secret_variants(user_stdin_json: str | None) -> list[str]:
    """Return longest-first password variants to redact from logs and error messages.

    Covers raw password, JSON-escaped password, Python repr body, and every non-empty
    line of a multi-line password. Short account names are intentionally excluded so
    ordinary log words are never corrupted.
    """
    if user_stdin_json is None:
        return []
    try:
        parsed = json.loads(user_stdin_json)
    except (json.JSONDecodeError, ValueError, TypeError):
        return []
    if not isinstance(parsed, dict):
        return []
    pw = parsed.get("password")
    if not isinstance(pw, str) or not pw:
        return []
    variants: set[str] = {pw}
    json_escaped = json.dumps(pw)[1:-1]
    if json_escaped:
        variants.add(json_escaped)
    repr_body = repr(pw)[1:-1]
    if repr_body:
        variants.add(repr_body)
    for part in pw.splitlines():
        if part:
            variants.add(part)
            part_json = json.dumps(part)[1:-1]
            if part_json:
                variants.add(part_json)
            part_repr = repr(part)[1:-1]
            if part_repr:
                variants.add(part_repr)
    return sorted(variants, key=len, reverse=True)


def redact_secrets(text: str, secret_variants: list[str]) -> str:
    """Replace all password variants in text with '<redacted>'."""
    if not text or not secret_variants:
        return text
    out = text
    for tok in secret_variants:
        out = out.replace(tok, "<redacted>")
    return out


def validate_user_stdin_json(raw_text: str) -> str:
    """Validate --user-stdin JSON payload without ever echoing secrets in error messages."""
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise SchemaError(
            "Invalid --user-stdin JSON payload (expected object with string 'name' and 'password')"
        ) from exc
    if not isinstance(parsed, dict):
        raise SchemaError("Invalid --user-stdin JSON payload: expected a JSON object")
    extra_keys = set(parsed.keys()) - {"name", "password", "real_name"}
    if extra_keys:
        raise SchemaError(
            f"Invalid --user-stdin JSON payload: unexpected keys {sorted(extra_keys)}"
        )
    name = parsed.get("name")
    password = parsed.get("password")
    if not isinstance(name, str) or not isinstance(password, str):
        raise SchemaError(
            "Invalid --user-stdin JSON payload: 'name' and 'password' must be strings"
        )
    if ":" in name or not _SHORT_USER_RE.fullmatch(name) or name.lower() in _FORBIDDEN_SHORT_USERS:
        raise SchemaError(
            "Invalid --user-stdin account 'name': must match [A-Za-z_][A-Za-z0-9_.-]{0,31} "
            "and cannot be root, daemon, or nobody"
        )
    if not password or "\x00" in password:
        raise SchemaError(
            "Invalid --user-stdin account 'password': must be non-empty without NUL bytes"
        )
    clean_obj: dict[str, str] = {"name": name, "password": password}
    if "real_name" in parsed and parsed["real_name"] is not None:
        real_name = parsed["real_name"]
        if not isinstance(real_name, str) or not real_name.strip() or any(ord(c) < 32 for c in real_name):
            raise SchemaError(
                "Invalid --user-stdin account 'real_name': must be non-empty without control characters"
            )
        clean_obj["real_name"] = real_name
    return json.dumps(clean_obj) + "\n"


def parse_ram_targets(raw_ram: str | None, pkg_cfg: dict[str, Any]) -> tuple[str, list[tuple[str, int]]]:
    """Resolve RAM label(s) (e.g. '8gb' -> [('8gb', 8)], 'all' -> allowed targets)."""
    allowed_raw = pkg_cfg.get("allowed_ram_targets") or []
    allowed_map: dict[int, str] = {}
    allowed_ordered: list[tuple[str, int]] = []
    for entry in allowed_raw:
        m = _RAM_ARG_RE.fullmatch(str(entry).strip())
        if not m:
            raise SchemaError(f"Invalid package.allowed_ram_targets entry '{entry}'")
        gb = int(m.group(1), 10)
        label = f"{gb}gb"
        if gb not in allowed_map:
            allowed_map[gb] = label
            allowed_ordered.append((label, gb))

    selected_raw = (raw_ram or pkg_cfg.get("default_ram") or "").strip().lower()
    if not selected_raw:
        return ("default", [])

    if selected_raw == "all":
        if not allowed_ordered:
            raise SchemaError("--ram all requires package.allowed_ram_targets in target config")
        return ("all", allowed_ordered)

    m = _RAM_ARG_RE.fullmatch(selected_raw)
    if not m:
        raise SchemaError(
            f"Invalid --ram value '{raw_ram}': expected '<N>gb', '<N>', or 'all'"
        )
    gb = int(m.group(1), 10)
    label = f"{gb}gb"
    if allowed_map and gb not in allowed_map:
        allowed_labels = ", ".join(lbl for lbl, _ in allowed_ordered)
        raise SchemaError(
            f"Unsupported --ram '{label}' for this target (allowed: {allowed_labels}, or 'all')"
        )
    return (label, [(label, gb)])


def _resolve_volume_uuid(
    *,
    top: Path,
    eff: dict[str, Any],
    pkg_cfg: dict[str, Any],
    adapter_cfg: dict[str, Any],
) -> str | None:
    """Resolve Data volume UUID from merged defconfig/fragments or adapter env."""
    uuid_var = pkg_cfg.get("volume_uuid_var")
    if not uuid_var:
        return None
    adapter_env = adapter_cfg.get("env") or {}
    raw_val: str | None = None
    if uuid_var in adapter_env and str(adapter_env[uuid_var]).strip():
        raw_val = str(adapter_env[uuid_var]).strip()
    else:
        kcfg = eff.get("kernel") or {}
        merged_kconfig: dict[str, Any] = {}
        for frag in kcfg.get("config_fragments_resolved") or []:
            fpath = frag.get("path")
            if fpath:
                abs_p = ensure_within_workspace(top / fpath, top, f"config_fragment:{fpath}")
                if abs_p.is_file():
                    merged_kconfig.update(parse_kconfig_file(abs_p))
        def_rel = kcfg.get("defconfig_path")
        if def_rel:
            def_abs = ensure_within_workspace(top / def_rel, top, f"defconfig:{def_rel}")
            if def_abs.is_file():
                merged_kconfig.update(parse_kconfig_file(def_abs))
        candidate = merged_kconfig.get(uuid_var)
        if isinstance(candidate, str) and candidate.strip():
            raw_val = candidate.strip()

    if raw_val is None:
        return None
    try:
        return str(uuid.UUID(raw_val)).upper()
    except ValueError as exc:
        raise SchemaError(
            f"Resolved {uuid_var}='{raw_val}' is not a valid UUID"
        ) from exc


def _check_sudo_primed() -> bool:
    """Return True if already root or sudo -n credential cache is primed."""
    if os.geteuid() == 0:
        return True
    sudo_bin = shutil.which("sudo")
    if not sudo_bin:
        return False
    proc = subprocess.run(
        [sudo_bin, "-n", "true"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=10,
    )
    return proc.returncode == 0


def _read_repo_commit_epoch(repo_dir: Path) -> str:
    """Read commit Unix timestamp from source git repo for deterministic UEFI builds."""
    git_bin = shutil.which("git")
    if not git_bin or not (repo_dir / ".git").exists():
        return "1700000000"
    proc = subprocess.run(
        [git_bin, "-C", str(repo_dir), "log", "-1", "--format=%ct"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    val = proc.stdout.strip()
    return val if proc.returncode == 0 and val.isdigit() else "1700000000"


def _init_synthetic_uefi_git(uefi_dir: Path, epoch: str, empty_home: Path) -> None:
    """Seed an isolated 1-commit local .git inside disposable CoW uefi/ for SOURCE_DATE_EPOCH."""
    git_bin = shutil.which("git")
    if not git_bin:
        return
    dot_git = uefi_dir / ".git"
    if dot_git.is_dir() and (dot_git / "HEAD").is_file():
        return
    if dot_git.is_symlink() or dot_git.is_file():
        dot_git.unlink()
    env = build_isolated_git_env(empty_home, ceiling_dir=uefi_dir.parent)
    env["GIT_AUTHOR_NAME"] = "YouNiXNU"
    env["GIT_AUTHOR_EMAIL"] = "build@local"
    env["GIT_COMMITTER_NAME"] = "YouNiXNU"
    env["GIT_COMMITTER_EMAIL"] = "build@local"
    env["GIT_AUTHOR_DATE"] = f"@{epoch} +0000"
    env["GIT_COMMITTER_DATE"] = f"@{epoch} +0000"
    subprocess.run(
        [git_bin, "init", "-q", "-b", "main", str(uefi_dir)],
        env=env,
        capture_output=True,
        timeout=30,
        check=True,
    )
    subprocess.run(
        [git_bin, "-C", str(uefi_dir), "commit", "-q", "--allow-empty", "-m", "synthetic-stamp"],
        env=env,
        capture_output=True,
        timeout=30,
        check=True,
    )


def _strip_firmware_submodules_in_board_toml(text: str) -> str:
    """Neutralize `[firmware]` `submodules = [...]` in staged disposable board.toml.

    Keeps the staged device repo offline-safe so legacy firmware.py never runs
    `git submodule update` over the network after submodules are already staged.
    """
    lines = text.splitlines(keepends=True)
    in_firmware = False
    out: list[str] = []
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()
        if stripped.startswith("[") and not stripped.startswith("[["):
            header = stripped.split("#", 1)[0].strip()
            section = header.strip("[] \t").replace('"', "").replace("'", "")
            in_firmware = section == "firmware"
        if in_firmware and re.match(r'^\s*"?submodules"?\s*=', line):
            # Skip multi-line array if needed
            if "[" in line and "]" not in line:
                idx += 1
                while idx < len(lines) and "]" not in lines[idx]:
                    idx += 1
            out.append('"submodules" = []\n')
            idx += 1
            continue
        out.append(line)
        idx += 1
    return "".join(out)


def _parse_toml_section_parts(line: str) -> list[str] | None:
    """Return dotted section path parts for a TOML [section] header line, or None."""
    stripped = line.strip()
    if not stripped.startswith("[") or stripped.startswith("[["):
        return None
    header = stripped.split("#", 1)[0].strip()
    if not (header.startswith("[") and header.endswith("]")):
        return None
    body = header[1:-1].strip()
    if not body:
        return None
    parts: list[str] = []
    cur: list[str] = []
    in_quote: str | None = None
    for ch in body:
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
            else:
                cur.append(ch)
        elif ch in ('"', "'"):
            in_quote = ch
        elif ch == ".":
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur).strip())
    return [p for p in parts if p]


def _patch_board_toml_payload_timeout(text: str, timeout_s: int) -> str:
    """Patch timeout inside [payload] and [os_overrides.<profile>.payload] of staged board.toml."""
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) or timeout_s < 0:
        raise SchemaError(f"Invalid boot_menu_timeout '{timeout_s}': must be an integer >= 0")

    lines = text.splitlines(keepends=True)
    out: list[str] = []
    in_target_payload = False
    replaced_in_section = False
    saw_any_payload_section = False

    def _is_payload_section(parts: list[str] | None) -> bool:
        if not parts:
            return False
        return parts == ["payload"] or (
            len(parts) == 3 and parts[0] == "os_overrides" and parts[2] == "payload"
        )

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("["):
            if in_target_payload and not replaced_in_section:
                out.append(f'"timeout" = {timeout_s}\n')
            parts = _parse_toml_section_parts(line)
            in_target_payload = _is_payload_section(parts)
            replaced_in_section = False
            if in_target_payload:
                saw_any_payload_section = True
            out.append(line)
            continue
        if in_target_payload and re.match(r'^\s*"?timeout"?\s*=', line):
            out.append(f'"timeout" = {timeout_s}\n')
            replaced_in_section = True
            continue
        out.append(line)

    if in_target_payload and not replaced_in_section:
        out.append(f'"timeout" = {timeout_s}\n')
    if not saw_any_payload_section:
        if out and not out[-1].endswith("\n"):
            out[-1] = out[-1] + "\n"
        out.append(f'\n[payload]\n"timeout" = {timeout_s}\n')

    patched = "".join(out)
    import tomllib
    try:
        tomllib.loads(patched)
    except tomllib.TOMLDecodeError as exc:
        raise BuildExecutionError(f"Failed to patch staged board.toml timeout cleanly: {exc}") from exc
    return patched


def _patch_board_toml_kernel_args(
    text: str,
    *,
    boot_arg_remove: list[str],
    boot_arg_add: list[str],
    max_cmdline_bytes: int = 1000,
) -> tuple[str, dict[str, list[str]]]:
    """Swap boot_arg_remove -> boot_arg_add inside staged board.toml payload kernel_args.

    Enforces strict cmdline byte limit (< max_cmdline_bytes, including install.confirm_args)
    and rejects any remaining boot argument whose key conflicts with boot_arg_remove.
    """
    import tomllib

    data = tomllib.loads(text)
    remove_exact = set(boot_arg_remove)
    remove_bare_keys = {tok for tok in boot_arg_remove if "=" not in tok}
    remove_keys = {tok.split("=", 1)[0] for tok in boot_arg_remove}
    add_keys = {tok.split("=", 1)[0] for tok in boot_arg_add}

    for tok in boot_arg_add:
        if tok in remove_exact:
            raise BuildExecutionError(
                f"usb_debug boot_arg_add '{tok}' conflicts with boot_arg_remove"
            )

    def _transform_args(
        orig_args: list[Any], confirm_args: list[Any], section_label: str
    ) -> list[str]:
        updated: list[str] = []
        for raw_item in orig_args:
            item = str(raw_item)
            key = item.split("=", 1)[0]
            if item in remove_exact or key in remove_bare_keys:
                continue
            updated.append(item)

        for item in updated:
            key = item.split("=", 1)[0]
            if key in remove_keys and key not in add_keys:
                raise BuildExecutionError(
                    f"Conflicting boot argument '{item}' remains in {section_label}.kernel_args "
                    f"after usb_debug boot_arg_remove"
                )

        for add_tok in boot_arg_add:
            ak = add_tok.split("=", 1)[0]
            updated = [x for x in updated if x.split("=", 1)[0] != ak]
            updated.append(add_tok)

        base_line = " ".join(updated)
        if len(base_line.encode("utf-8")) >= max_cmdline_bytes:
            raise BuildExecutionError(
                f"usb_debug {section_label}.kernel_args exceeds cmdline cap: "
                f"{len(base_line.encode('utf-8'))} B >= {max_cmdline_bytes} B"
            )
        for extra_c in confirm_args:
            full_line = f"{base_line} {extra_c}".strip()
            if len(full_line.encode("utf-8")) >= max_cmdline_bytes:
                raise BuildExecutionError(
                    f"usb_debug {section_label}.kernel_args + install.confirm_args exceeds cmdline cap: "
                    f"{len(full_line.encode('utf-8'))} B >= {max_cmdline_bytes} B"
                )
        return updated

    section_replacements: dict[tuple[str, ...], list[str]] = {}
    base_payload = data.get("payload")
    if isinstance(base_payload, dict) and isinstance(base_payload.get("kernel_args"), list):
        cargs = (base_payload.get("install") or {}).get("confirm_args") or []
        section_replacements[("payload",)] = _transform_args(
            base_payload["kernel_args"], cargs, "[payload]"
        )
    os_ov = data.get("os_overrides")
    if isinstance(os_ov, dict):
        for prof_name, prof_tbl in sorted(os_ov.items()):
            if not isinstance(prof_tbl, dict):
                continue
            ov_payload = prof_tbl.get("payload")
            if isinstance(ov_payload, dict) and isinstance(ov_payload.get("kernel_args"), list):
                cargs = (ov_payload.get("install") or {}).get("confirm_args") or []
                section_replacements[("os_overrides", prof_name, "payload")] = _transform_args(
                    ov_payload["kernel_args"], cargs, f"[os_overrides.{prof_name}.payload]"
                )

    if not section_replacements:
        return text, {}

    def _toml_bracket_delta(fragment: str) -> int:
        delta = 0
        in_str: str | None = None
        escaped = False
        for ch in fragment:
            if in_str is not None:
                if in_str == '"' and escaped:
                    escaped = False
                    continue
                if in_str == '"' and ch == "\\":
                    escaped = True
                    continue
                if ch == in_str:
                    in_str = None
                continue
            if ch == "#":
                break
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "[":
                delta += 1
            elif ch == "]":
                delta -= 1
        return delta

    lines = text.splitlines(keepends=True)
    out: list[str] = []
    cur_section: tuple[str, ...] | None = None
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        stripped = line.strip()
        if stripped.startswith("["):
            parts = _parse_toml_section_parts(line)
            cur_section = tuple(parts) if parts else None
            out.append(line)
            idx += 1
            continue
        if cur_section in section_replacements and re.match(r'^\s*"?kernel_args"?\s*=', line):
            # Consume single-line or multi-line array using string- and comment-aware bracket scan
            rhs = line.split("=", 1)[1]
            bracket_depth = _toml_bracket_delta(rhs)
            idx += 1
            while bracket_depth > 0 and idx < len(lines):
                bracket_depth += _toml_bracket_delta(lines[idx])
                idx += 1
            out.append(f'"kernel_args" = {json.dumps(section_replacements[cur_section])}\n')
            continue
        out.append(line)
        idx += 1

    patched = "".join(out)
    try:
        re_parsed = tomllib.loads(patched)
    except tomllib.TOMLDecodeError as exc:
        raise BuildExecutionError(f"Failed to patch staged board.toml kernel_args cleanly: {exc}") from exc

    # Fail closed if any targeted section was not rewritten (e.g., inline/dotted table form)
    for sec_tuple, expected_args in section_replacements.items():
        node: Any = re_parsed
        for part in sec_tuple:
            if not isinstance(node, dict) or part not in node:
                node = None
                break
            node = node[part]
        actual_args = node.get("kernel_args") if isinstance(node, dict) else None
        if actual_args != expected_args:
            sec_label = ".".join(sec_tuple)
            raise BuildExecutionError(
                f"Failed to rewrite [{sec_label}].kernel_args in staged board.toml "
                f"(unsupported inline or dotted TOML syntax)"
            )

    summary = {".".join(k): v for k, v in sorted(section_replacements.items())}
    return patched, summary


def _stage_cow_tree_with_submodules(
    *,
    top: Path,
    src_rel: str,
    submodules: dict[str, str],
    dest_dir: Path,
    stamps_path: Path,
    stamp_prefix: str,
    dry_run: bool,
) -> dict[str, Any]:
    """CoW-clone a repo (without .git) and mount flat workspace submodule repos inside it."""
    src_abs = ensure_within_workspace(top / src_rel, top, f"package.{stamp_prefix}")
    if not src_abs.is_dir():
        raise BuildExecutionError(f"Package repo directory missing: '{src_rel}'")
    validate_tree_symlinks_within_workspace(src_abs, top, f"package.{stamp_prefix}")

    sub_resolved: list[tuple[str, str, Path]] = []
    for sub_dest, sub_src_rel in sorted(submodules.items()):
        sub_abs = ensure_within_workspace(
            top / sub_src_rel, top, f"package.{stamp_prefix}.submodules:{sub_dest}"
        )
        if not sub_abs.is_dir():
            raise BuildExecutionError(
                f"Package submodule directory missing: '{sub_src_rel}' (for '{sub_dest}')"
            )
        validate_tree_symlinks_within_workspace(
            sub_abs, top, f"package.{stamp_prefix}.submodules:{sub_dest}"
        )
        sub_resolved.append((sub_dest, sub_src_rel, sub_abs))

    if dry_run:
        return {
            "source": src_rel,
            "dest": rel_posix(dest_dir, top),
            "submodules": {d: s for d, s, _ in sub_resolved},
            "reused_cache": False,
        }

    _refuse_symlink(dest_dir, stamp_prefix)
    stamps: dict[str, str] = {}
    if stamps_path.is_file():
        try:
            stamps = json.loads(stamps_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            stamps = {}

    # Compute combined worktree fingerprint of parent repo + all submodules
    fp_parts = [f"root={compute_worktree_content_fingerprint(src_abs)}"]
    for sub_dest, _, sub_abs in sub_resolved:
        fp_parts.append(f"sub:{sub_dest}={compute_worktree_content_fingerprint(sub_abs)}")
    combined_fp = hashlib.sha256("\n".join(fp_parts).encode("utf-8")).hexdigest()

    reused = False
    if dest_dir.is_dir() and not dest_dir.is_symlink() and stamps.get(stamp_prefix) == combined_fp:
        validate_tree_symlinks_within_workspace(dest_dir, top, f"package.{stamp_prefix}")
        reused = True
    else:
        copy_cow_tree(src_abs, dest_dir, workspace_top=top, label=f"package.{stamp_prefix}")
        for sub_dest, _, sub_abs in sub_resolved:
            sub_target = _ensure_link_dest_within(
                dest_dir, sub_dest, f"package.{stamp_prefix}.submodules:{sub_dest}"
            )
            copy_cow_tree(
                sub_abs,
                sub_target,
                workspace_top=top,
                label=f"package.{stamp_prefix}.submodules:{sub_dest}",
            )
        stamps[stamp_prefix] = combined_fp
        write_json_clean(stamps_path, stamps, top)

    return {
        "source": src_rel,
        "dest": rel_posix(dest_dir, top),
        "submodules": {d: s for d, s, _ in sub_resolved},
        "reused_cache": reused,
    }


def _assemble_package_legacy_tree(
    *,
    top: Path,
    legacy_tree: Path,
    firmware_cache: Path,
    adapter_cfg: dict[str, Any],
    pkg_cfg: dict[str, Any],
    patch_search_bases: list[Path] | None = None,
) -> dict[str, Any]:
    """Assemble isolated legacy-tree/ under out/.../package/legacy-tree/ (spotless external/*)."""
    _refuse_symlink(legacy_tree, "package.legacy-tree")
    legacy_tree.mkdir(parents=True, exist_ok=True)
    for sub in ("build", "build/generated", ".cache", ".cache/shim-bin", "scripts"):
        sub_p = legacy_tree / sub
        _refuse_symlink(sub_p, f"package.legacy-tree/{sub}")
        sub_p.mkdir(parents=True, exist_ok=True)

    # Isolate .cache/firmware strictly inside package/firmware-cache
    _safe_symlink(firmware_cache, legacy_tree / ".cache" / "firmware")

    # Combine CoW entries from legacy_adapter.cow_dir_entries + package.cow_dirs + nativemetal_repo
    cow_entries: set[str] = set(adapter_cfg.get("cow_dir_entries") or [])
    cow_entries.update(pkg_cfg.get("cow_dirs") or [])
    if pkg_cfg.get("nativemetal_repo"):
        cow_entries.add(pkg_cfg["nativemetal_repo"])

    for cow_rel in sorted(cow_entries):
        cow_abs = ensure_within_workspace(top / cow_rel, top, f"package.cow_dirs:{cow_rel}")
        if not cow_abs.is_dir():
            raise BuildExecutionError(f"Package CoW directory missing: '{cow_rel}'")
        validate_tree_symlinks_within_workspace(cow_abs, top, f"package.cow_dirs:{cow_rel}")

    # Populate symlink_dir_contents with CoW for all cow_entries (and apply any declared driver_patches)
    resolved_driver_patches = _resolve_driver_patches(
        top=top,
        driver_patches=adapter_cfg.get("driver_patches") or {},
        search_bases=patch_search_bases or [top],
    )
    dir_links, cow_cloned = _populate_symlink_dir_contents(
        root_dir=legacy_tree,
        top=top,
        mapping=adapter_cfg.get("symlink_dir_contents") or {},
        field_name="symlink_dir_contents",
        cow_entries=cow_entries,
        cow_stamps_path=legacy_tree / ".cache" / ".cow-stamps.json",
        driver_patches_resolved=resolved_driver_patches,
    )

    # Also ensure any package.cow_dirs / nativemetal_repo NOT already placed by symlink_dir_contents
    # is CoW-cloned under drivers/<name> if its parent is external/drivers, else ignored here
    stamps_p = legacy_tree / ".cache" / ".cow-stamps.json"
    stamps: dict[str, str] = {}
    if stamps_p.is_file():
        try:
            stamps = json.loads(stamps_p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            stamps = {}

    if pkg_cfg.get("nativemetal_repo"):
        nm_rel = pkg_cfg["nativemetal_repo"]
        nm_abs = ensure_within_workspace(top / nm_rel, top, "package.nativemetal_repo")
        nm_dest = _ensure_link_dest_within(legacy_tree, f"drivers/{nm_abs.name}", "nativemetal_repo")
        stamp_key = f"drivers/{nm_abs.name}"
        if stamp_key not in cow_cloned:
            nm_fp = compute_worktree_content_fingerprint(nm_abs)
            if not (nm_dest.is_dir() and not nm_dest.is_symlink() and stamps.get(stamp_key) == nm_fp):
                copy_cow_tree(nm_abs, nm_dest, workspace_top=top, label="package.nativemetal_repo")
                stamps[stamp_key] = nm_fp
                write_json_clean(stamps_p, stamps, top)
            cow_cloned.append(stamp_key)

    # Merge symlink_maps from legacy_adapter + package (excluding .gitmodules so feeds never runs submodule update)
    merged_maps = dict(adapter_cfg.get("symlink_maps") or {})
    merged_maps.update(pkg_cfg.get("symlink_maps") or {})
    map_links = 0
    for dest_rel, src_rel in sorted(merged_maps.items()):
        if Path(dest_rel).name == ".gitmodules":
            continue
        src_p = ensure_within_workspace(top / src_rel, top, f"package.symlink_maps:{dest_rel}")
        if not src_p.exists():
            raise BuildExecutionError(f"Package symlink_maps source missing: '{src_rel}' (for '{dest_rel}')")
        dest_p = _ensure_link_dest_within(legacy_tree, dest_rel, f"package.symlink_maps.{dest_rel}")
        if dest_rel == "package" and (src_p / "UniXNUPkg" / "Library" / "UniXNULib" / "Ui.c").is_file():
            pkg_fp = compute_worktree_content_fingerprint(src_p)
            if not (dest_p.is_dir() and not dest_p.is_symlink() and stamps.get("package") == pkg_fp):
                copy_cow_tree(src_p, dest_p, workspace_top=top, label="package.symlink_maps:package")
                stamps["package"] = pkg_fp
                write_json_clean(stamps_p, stamps, top)
            apply_builtin_unixnu_package_patches(dest_p)
            cow_cloned.append("package")
        else:
            _safe_symlink(src_p, dest_p)
            map_links += 1

    # Copy unixnu entrypoint as a real file so Path(__file__).resolve().parent stays inside legacy-tree/
    # (preventing feeds.update_submodules from traversing workspace legacy_root/.gitmodules); link data TOMLs.
    legacy_root_rel = pkg_cfg.get("legacy_root")
    if not legacy_root_rel and adapter_cfg.get("legacy_scripts_root"):
        legacy_root_rel = str(Path(adapter_cfg["legacy_scripts_root"]).parent.as_posix())
    if legacy_root_rel and legacy_root_rel != ".":
        lroot_abs = ensure_within_workspace(top / legacy_root_rel, top, "package.legacy_root")
        if not lroot_abs.is_dir():
            raise BuildExecutionError(f"Package legacy_root missing: '{legacy_root_rel}'")
        unixnu_src = lroot_abs / "unixnu"
        if unixnu_src.is_file():
            unixnu_dst = legacy_tree / "unixnu"
            if unixnu_dst.is_symlink():
                unixnu_dst.unlink()
            if not unixnu_dst.is_file() or unixnu_dst.read_bytes() != unixnu_src.read_bytes():
                shutil.copy2(unixnu_src, unixnu_dst)
        for fname in ("feeds.toml", "components.toml"):
            cand = lroot_abs / fname
            dest = legacy_tree / fname
            if cand.is_file() and not dest.exists() and not dest.is_symlink():
                _safe_symlink(cand, dest)
                map_links += 1

    # Copy scripts (upstream first, then overlays) so Path(__file__).resolve() resolves inside legacy-tree
    scripts_copied = 0
    owned_scripts: set[str] = set()
    legacy_scripts_rel = adapter_cfg.get("legacy_scripts_root")
    if not legacy_scripts_rel and legacy_root_rel:
        legacy_scripts_rel = f"{legacy_root_rel}/scripts"
    if legacy_scripts_rel:
        up_scripts = ensure_within_workspace(top / legacy_scripts_rel, top, "package.legacy_scripts_root")
        if not up_scripts.is_dir():
            raise BuildExecutionError(f"Package scripts directory missing: '{legacy_scripts_rel}'")
        scripts_copied += _copy_scripts_overlay(
            up_scripts, legacy_tree / "scripts", top=top, owned_rel_files=owned_scripts
        )
        apply_builtin_unixnu_scripts_patches(legacy_tree / "scripts")
    for ov_rel in adapter_cfg.get("script_overlays") or []:
        ov_dir = ensure_within_workspace(top / ov_rel, top, f"package.script_overlays:{ov_rel}")
        if not ov_dir.is_dir():
            raise BuildExecutionError(f"Package script overlay missing: '{ov_rel}'")
        scripts_copied += _copy_scripts_overlay(
            ov_dir, legacy_tree / "scripts", top=top, owned_rel_files=owned_scripts
        )

    # Ensure no .gitmodules exists inside legacy-tree
    gm = legacy_tree / ".gitmodules"
    if gm.is_symlink() or gm.is_file():
        gm.unlink()

    return {
        "dir_links_created": dir_links,
        "map_links_created": map_links,
        "cow_cloned": sorted(set(cow_cloned)),
        "scripts_copied": scripts_copied,
    }


def _assemble_package_legacy_device(
    *,
    top: Path,
    legacy_device: Path,
    legacy_tree: Path,
    firmware_cache: Path,
    device_dir_rel: str,
    adapter_cfg: dict[str, Any],
    pkg_cfg: dict[str, Any],
    boot_menu_timeout: int | None = None,
    usb_debug_boot_args: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble isolated legacy-device/ sharing CoW copies from legacy-tree/ and isolating firmware cache."""
    _refuse_symlink(legacy_device, "package.legacy-device")
    src_dev = ensure_within_workspace(top / device_dir_rel, top, "package.device_dir_rel")
    if not src_dev.is_dir():
        raise BuildExecutionError(f"Package device_dir_rel missing: '{device_dir_rel}'")

    legacy_device.mkdir(parents=True, exist_ok=True)
    for existing in list(legacy_device.iterdir()):
        if existing.is_symlink():
            existing.unlink()

    # Link direct non-reserved children from device repo (skip .git, .gitmodules, .cache, board.toml)
    merged_dev_sdc: dict[str, list[str]] = {}
    for k, v in (adapter_cfg.get("device_symlink_dir_contents") or {}).items():
        merged_dev_sdc[k] = list(v)
    for k, v in (pkg_cfg.get("device_symlink_dir_contents") or {}).items():
        merged_dev_sdc[k] = list(v)
    reserved_roots = {Path(k).parts[0] for k in merged_dev_sdc if Path(k).parts}

    root_links = 0
    for child in sorted(src_dev.iterdir()):
        if (
            child.name in (".git", ".gitmodules", "__pycache__", ".cache", "board.toml", "scripts")
            or child.name in reserved_roots
        ):
            continue
        ensure_within_workspace(child, top, f"package.device_dir_rel:{child.name}")
        _safe_symlink(child, legacy_device / child.name)
        root_links += 1

    # Copy device scripts as real files so Path(__file__).resolve().parents[1] stays inside legacy-device/
    # (prevents build-wifi-userspace.py / build-bluetooth-userspace.py from resolving back into workspace repos)
    src_dev_scripts = src_dev / "scripts"
    dst_dev_scripts = legacy_device / "scripts"
    if dst_dev_scripts.is_symlink():
        dst_dev_scripts.unlink()
    if src_dev_scripts.is_dir():
        dev_owned_scripts: set[str] = set()
        _copy_scripts_overlay(
            src_dev_scripts, dst_dev_scripts, top=top, owned_rel_files=dev_owned_scripts
        )

    # Stage writable board.toml with [firmware].submodules neutralized and optional payload overrides
    src_board = src_dev / "board.toml"
    patched_kargs_summary: dict[str, list[str]] = {}
    if src_board.is_file():
        patched_board = _strip_firmware_submodules_in_board_toml(
            src_board.read_text(encoding="utf-8")
        )
        if boot_menu_timeout is not None:
            patched_board = _patch_board_toml_payload_timeout(patched_board, boot_menu_timeout)
        if usb_debug_boot_args is not None:
            patched_board, patched_kargs_summary = _patch_board_toml_kernel_args(
                patched_board,
                boot_arg_remove=list(usb_debug_boot_args.get("boot_arg_remove") or []),
                boot_arg_add=list(usb_debug_boot_args.get("boot_arg_add") or []),
                max_cmdline_bytes=int(usb_debug_boot_args.get("max_cmdline_bytes", 1000)),
            )
        atomic_write_text(legacy_device / "board.toml", patched_board)

    # Isolate .cache/firmware strictly inside package/firmware-cache
    dev_cache = legacy_device / ".cache"
    _refuse_symlink(dev_cache, "package.legacy-device/.cache")
    dev_cache.mkdir(parents=True, exist_ok=True)
    _safe_symlink(firmware_cache, dev_cache / "firmware")

    # Populate device_symlink_dir_contents sharing CoW dirs from legacy-tree/
    cow_entries: set[str] = set(adapter_cfg.get("cow_dir_entries") or [])
    cow_entries.update(pkg_cfg.get("cow_dirs") or [])
    if pkg_cfg.get("nativemetal_repo"):
        cow_entries.add(pkg_cfg["nativemetal_repo"])

    dir_links = 0
    if merged_dev_sdc:
        dir_links, _ = _populate_symlink_dir_contents(
            root_dir=legacy_device,
            top=top,
            mapping=merged_dev_sdc,
            field_name="device_symlink_dir_contents",
            cow_entries=cow_entries,
            shared_cow_root=legacy_tree,
        )

    return {
        "device_dir_rel": device_dir_rel,
        "root_links": root_links,
        "dir_links": dir_links,
        "usb_debug_kernel_args": patched_kargs_summary,
    }


_PACKAGE_LLVM_KEG_DIRS: tuple[str, ...] = (
    "/opt/homebrew/opt/llvm/bin",
    "/usr/local/opt/llvm/bin",
)
_PACKAGE_LLD_KEG_DIRS: tuple[str, ...] = (
    "/opt/homebrew/opt/lld/bin",
    "/usr/local/opt/lld/bin",
)
_PACKAGE_EXTRA_FALLBACK_DIRS: tuple[str, ...] = (
    "/opt/homebrew/opt/bison/bin",
    "/usr/local/opt/bison/bin",
)


def _prepare_uefi_clang_bin(
    pkg_cache: Path,
    *,
    llvm_dirs: tuple[str, ...] = _PACKAGE_LLVM_KEG_DIRS,
    lld_dirs: tuple[str, ...] = _PACKAGE_LLD_KEG_DIRS,
) -> str | None:
    """Create a trailing-slash CLANG_BIN symlink directory for EDK II CLANGPDB without shadowing /usr/bin/clang."""
    llvm_dir: Path | None = None
    for cand in llvm_dirs:
        p = Path(cand)
        if (
            p.is_dir()
            and os.access(p / "clang", os.X_OK)
            and os.access(p / "llvm-lib", os.X_OK)
            and os.access(p / "llvm-rc", os.X_OK)
        ):
            llvm_dir = p
            break
    if llvm_dir is None:
        return None

    lld_link: Path | None = None
    for cand_dir in (str(llvm_dir), *lld_dirs):
        cand_bin = Path(cand_dir) / "lld-link"
        if cand_bin.is_file() and os.access(cand_bin, os.X_OK):
            lld_link = cand_bin
            break
    if lld_link is None:
        found = shutil.which("lld-link")
        if found:
            lld_link = Path(found)
    if lld_link is None:
        return None

    tc_dir = pkg_cache / "uefi-toolchain"
    _refuse_symlink(tc_dir, "package/.cache/uefi-toolchain")
    tc_dir.mkdir(parents=True, exist_ok=True)
    for name in ("clang", "llvm-lib", "llvm-rc", "llvm-nm", "llvm-objcopy"):
        src = llvm_dir / name
        if src.is_file() and os.access(src, os.X_OK):
            _safe_symlink(src, tc_dir / name)
    _safe_symlink(lld_link, tc_dir / "lld-link")
    return str(tc_dir) + os.sep


def _build_package_env(
    *,
    top: Path,
    legacy_tree: Path,
    legacy_device: Path,
    pkg_unixnu_out: Path,
    pkg_edk2: Path | None,
    pkg_uefi: Path | None,
    eff: dict[str, Any],
    adapter_cfg: dict[str, Any],
    pkg_cfg: dict[str, Any],
    jobs: int,
    gpu_backend: str | None,
    data_gib: int | None,
    unique_chip_id: str | None,
    skip_extract: bool,
    boot_menu_theme: str | None = None,
) -> dict[str, str]:
    """Build clean subprocess environment for packaging steps (zero leaked secrets)."""
    shim_dir = legacy_tree / ".cache" / "shim-bin"
    # Do NOT prepend Homebrew llvm/bin ahead of caller PATH (/usr/bin/clang must win for Xcode clang);
    # append keg llvm/lld/bison as fallbacks and expose Homebrew LLVM/LLD to EDK II via CLANG_BIN.
    prepend_dirs = [str(shim_dir)]
    caller_segs = [s for s in os.environ.get("PATH", "").split(os.pathsep) if s]
    fallback_candidates = (
        *_APPEND_FALLBACK_PATH_DIRS,
        *_PREPEND_KEG_PATH_DIRS,
        *_PACKAGE_EXTRA_FALLBACK_DIRS,
    )
    fallback_dirs = [d for d in fallback_candidates if Path(d).is_dir()]
    ordered_path: list[str] = []
    for seg in [*prepend_dirs, *caller_segs, *fallback_dirs]:
        if seg not in ordered_path:
            ordered_path.append(seg)

    # Scrub inherited caller XNU_* and lab/account env vars so stray shell exports cannot leak
    scrub_exact = {"UNIXNU_LAB_USER", "UNIXNU_LAB_PASSWORD", "UNI_PKG_USER_STDIN"}
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("XNU_") and k not in scrub_exact
    }
    env["PATH"] = os.pathsep.join(ordered_path)
    env["LC_ALL"] = "C"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    pkg_cache = legacy_tree.parent / ".cache"
    pycache_dir = pkg_cache / "pycache"
    pycache_dir.mkdir(parents=True, exist_ok=True)
    env["PYTHONPYCACHEPREFIX"] = str(pycache_dir)
    env["ZERO_AR_DATE"] = "1"
    env["JOBS"] = str(jobs)
    env["UNI_JOBS"] = str(jobs)
    env["UNIXNU_ROOT"] = str(legacy_tree)
    env["UNIXNU_DEVICE"] = str(legacy_device)
    env["UNIXNU_OUT"] = str(pkg_unixnu_out)

    if not env.get("CLANG_BIN"):
        uefi_clang_bin = _prepare_uefi_clang_bin(
            pkg_cache,
            llvm_dirs=_PACKAGE_LLVM_KEG_DIRS,
            lld_dirs=_PACKAGE_LLD_KEG_DIRS,
        )
        if uefi_clang_bin:
            env["CLANG_BIN"] = uefi_clang_bin

    if pkg_edk2 is not None:
        env["UNIXNU_EDK2"] = str(pkg_edk2)
    if pkg_uefi is not None:
        env["UNIXNU_UEFI"] = str(pkg_uefi)
    if gpu_backend:
        env["UNIXNU_GPU_BACKEND"] = gpu_backend
    if data_gib is not None:
        gib_var = pkg_cfg.get("data_gib_env") or "UNIXNU_DATA_GIB"
        env[gib_var] = str(data_gib)
    if unique_chip_id:
        env["UNIXNU_UNIQUE_CHIP_ID"] = unique_chip_id
    if boot_menu_theme:
        env["UNIXNU_BOOT_MENU_THEME"] = boot_menu_theme
    if skip_extract or pkg_cfg.get("allow_missing_firmware"):
        env["UNIXNU_ALLOW_MISSING_FIRMWARE"] = "1"

    if sys.platform == "darwin" and not env.get("SSL_CERT_FILE"):
        for ca_cand in _DARWIN_CA_BUNDLE_CANDIDATES:
            if Path(ca_cand).is_file():
                env["SSL_CERT_FILE"] = ca_cand
                break

    # Apply non-secret extra_env from package config
    for k, v in (pkg_cfg.get("extra_env") or {}).items():
        env[k] = _substitute_placeholders(str(v), legacy_tree=legacy_tree, top=top)

    # Preserve non-XNU adapter env hints (e.g. UNIXNU_IPSW_BUILD)
    for k, v in (adapter_cfg.get("env") or {}).items():
        if k.startswith("UNIXNU_") and k not in env:
            env[k] = _substitute_placeholders(str(v), legacy_tree=legacy_tree, top=top)

    return env


def _resolve_package_script_cmd(
    entry: str, *, legacy_tree: Path, legacy_device: Path, top: Path, label: str
) -> list[str]:
    parts = _safe_shlex_split(entry, label)
    raw = parts[0]
    if raw.startswith("device:"):
        rel = raw[len("device:"):]
        script = _ensure_tree_input_within_workspace(legacy_device, rel, top, label)
        if not script.is_file():
            raise BuildExecutionError(f"Package device script missing: '{raw}'")
        if script.suffix == ".py":
            return [sys.executable, "-B", str(script), *parts[1:]]
        if script.suffix == ".sh":
            return ["bash", str(script), *parts[1:]]
        return [str(script), *parts[1:]]

    p = Path(raw)
    if p.is_absolute():
        raise BuildExecutionError(f"Absolute script path forbidden in package config: '{raw}'")
    rel = str(p) if p.parts[0] == "scripts" else str(Path("scripts") / p)
    script = _ensure_tree_input_within_workspace(legacy_tree, rel, top, label)
    if not script.is_file():
        raise BuildExecutionError(f"Package script missing: '{raw}'")
    if script.suffix == ".py":
        return [sys.executable, "-B", str(script), *parts[1:]]
    if script.suffix == ".sh":
        return ["bash", str(script), *parts[1:]]
    return [str(script), *parts[1:]]


def _find_staged_unixnu_work_dir(
    pkg_unixnu_out: Path,
    legacy_device: Path,
    pkg_cfg: dict[str, Any],
    eff: dict[str, Any],
) -> Path:
    """Locate unixnu's ctx.work directory matching legacy Context layout:
    schema_version=2 -> <out>/<board>/<os_profile>/<defconfig_stem>
    schema_version=1 -> <out>/<board>.
    """
    board_name = "board"
    schema_ver = 2
    bdata: dict[str, Any] = {}
    bt = legacy_device / "board.toml"
    if bt.is_file():
        import tomllib
        try:
            bdata = tomllib.loads(bt.read_text(encoding="utf-8"))
            bn = (bdata.get("board") or {}).get("name")
            if isinstance(bn, str) and bn.strip():
                board_name = bn.strip()
            sv = bdata.get("schema_version")
            if isinstance(sv, int):
                schema_ver = sv
        except (OSError, tomllib.TOMLDecodeError):
            pass

    if schema_ver == 1:
        return pkg_unixnu_out / board_name

    os_prof_rel = pkg_cfg.get("os_profile_rel") or ""
    if os_prof_rel:
        os_prof_name = Path(os_prof_rel).parent.name or "default"
    else:
        os_prof_name = (
            str((bdata.get("board") or {}).get("os_profile") or "")
            or str(pkg_cfg.get("os_arg") or "default")
        )

    defconfig_name = (
        (eff.get("kernel") or {}).get("defconfig")
        or ((bdata.get("package") or {}).get("defconfig") or {}).get(os_prof_name)
        or (bdata.get("kernel") or {}).get("defconfig")
    )
    if isinstance(defconfig_name, str) and defconfig_name.strip():
        cfg_stem = defconfig_name.strip().removesuffix("_defconfig")
        return pkg_unixnu_out / board_name / os_prof_name / cfg_stem
    return pkg_unixnu_out / board_name / os_prof_name


def _probe_adreno_abi_via_subprocess(legacy_tree: Path, env: dict[str, str]) -> str | None:
    """Query legacy unixnu.kernel.adreno_abi_sha256 across the GPL/APSL subprocess boundary."""
    scripts_dir = legacy_tree / "scripts"
    if not (scripts_dir / "unixnu" / "kernel.py").is_file():
        return None
    proc = subprocess.run(
        [sys.executable, "-B", "-c", _SUBPROCESS_ABI_PROBE, str(scripts_dir), str(legacy_tree)],
        cwd=str(legacy_tree),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        return None
    try:
        data = json.loads(proc.stdout.strip())
        val = data.get("adreno_abi_sha256")
        return str(val) if val else None
    except (json.JSONDecodeError, ValueError):
        return None


def _decrypt_aea_via_subprocess(
    *,
    legacy_tree: Path,
    aea_path: Path,
    env: dict[str, str],
    log_path: Path,
    logger: Logger,
) -> tuple[Path, float]:
    """Decrypt an IPSW .aea image via legacy unixnu.ipsw.decrypt_aea across subprocess boundary."""
    scripts_dir = legacy_tree / "scripts"
    if not (scripts_dir / "unixnu" / "ipsw.py").is_file():
        raise BuildExecutionError(
            f"OS image '{aea_path.name}' is AEA-encrypted but legacy unixnu/ipsw.py is missing"
        )
    _, elapsed = _run_logged_step(
        step_name="ipsw-decrypt-os",
        cmd=[
            sys.executable,
            "-B",
            "-c",
            _SUBPROCESS_AEA_DECRYPT,
            str(scripts_dir),
            str(aea_path),
        ],
        cwd=legacy_tree,
        env=env,
        log_path=log_path,
        logger=logger,
    )
    decrypted: Path | None = None
    for raw_line in reversed(log_path.read_text(encoding="utf-8", errors="replace").splitlines()):
        stripped = raw_line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("decrypted"), str):
            decrypted = Path(obj["decrypted"])
            break
    if decrypted is None or not decrypted.is_file():
        raise BuildExecutionError(
            f"ipsw-decrypt-os exited 0 without producing a decrypted disk image (see '{log_path.name}')"
        )
    return decrypted, elapsed


def _stage_clean_symlink_dir(src_abs: Path, dest_dir: Path, top: Path, label: str) -> Path:
    """Create a symlink-overlay directory excluding .git, .gitmodules, and __pycache__."""
    _refuse_symlink(dest_dir, label)
    if not src_abs.is_dir():
        raise BuildExecutionError(f"Package local module directory missing for {label}: '{rel_posix(src_abs, top)}'")
    dest_dir.mkdir(parents=True, exist_ok=True)
    for existing in list(dest_dir.iterdir()):
        if existing.is_symlink():
            existing.unlink()
    for child in sorted(src_abs.iterdir()):
        if child.name in (".git", ".gitmodules", "__pycache__"):
            continue
        ensure_within_workspace(child, top, f"{label}:{child.name}")
        _safe_symlink(child, dest_dir / child.name)
    for forbidden in (".git", ".gitmodules"):
        p = dest_dir / forbidden
        if p.is_symlink() or p.is_file():
            p.unlink()
    return dest_dir


def _bridge_kernel_build_outputs(out_dir: Path, unixnu_work: Path) -> int:
    """Expose non-XNU kernel-stage build outputs (e.g. root-policies) inside unixnu_work/tree/build/."""
    src_build = out_dir / "kernel" / "legacy-tree" / "build"
    if not src_build.is_dir() or src_build.is_symlink():
        return 0
    dst_build = unixnu_work / "tree" / "build"
    _refuse_symlink(dst_build, "package.unixnu-out/tree/build")
    dst_build.mkdir(parents=True, exist_ok=True)
    linked = 0
    for child in sorted(src_build.iterdir()):
        if child.name in ("xnu", "generated", ".git", "__pycache__"):
            continue
        dest = dst_build / child.name
        if dest.is_symlink() or not dest.exists():
            _safe_symlink(child, dest)
            linked += 1
    return linked


def _stage_prebuilt_kernel(
    *,
    out_dir: Path,
    unixnu_work: Path,
    legacy_tree: Path,
    env: dict[str, str],
) -> Path:
    """Stage prebuilt out/.../kernel/obj/kernel.macho (+ kernel.json) into unixnu_work/kernel/."""
    src_obj = out_dir / "kernel" / "obj"
    src_macho = src_obj / "kernel.macho"
    if not src_macho.is_file():
        raise BuildExecutionError(
            "Prebuilt kernel.macho not found under target kernel/obj; run 'm kernel' before 'm package'"
        )
    dst_kdir = unixnu_work / "kernel"
    dst_kdir.mkdir(parents=True, exist_ok=True)
    dst_macho = dst_kdir / "kernel.macho"
    _atomic_copy_file(src_macho, dst_macho)
    macho_sha = sha256_file(dst_macho)

    src_map = src_obj / "kernel.map.json"
    if src_map.is_file():
        _atomic_copy_file(src_map, dst_kdir / "kernel.map.json")

    src_json = src_obj / "kernel.json"
    rec: dict[str, Any] = {}
    if src_json.is_file():
        try:
            rec = json.loads(src_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            rec = {}
    rec["output"] = str(dst_macho.resolve())
    if (dst_kdir / "kernel.map.json").is_file():
        rec["map"] = str((dst_kdir / "kernel.map.json").resolve())
    rec.setdefault("candidate_sha256", macho_sha)
    if not rec.get("adreno_abi_sha256") and rec.get("candidate_sha256") == macho_sha:
        abi_sha = _probe_adreno_abi_via_subprocess(legacy_tree, env)
        if abi_sha:
            rec["adreno_abi_sha256"] = abi_sha
    atomic_write_text(dst_kdir / "kernel.json", json.dumps(rec, indent=2) + "\n")
    return dst_macho


def _run_data_seed_creation(
    *,
    legacy_tree: Path,
    env: dict[str, str],
    os_image: Path,
    seed_out: Path,
    data_seed_tool: str,
    data_gib: int,
    skip_setup: bool,
    auto_login: bool,
    user_stdin_json: str | None,
    volume_uuid: str | None,
    log_path: Path,
    logger: Logger,
    top: Path,
) -> float:
    """Create first-install Data seed via sudo -n without ever exposing credentials in argv or logs."""
    if not _check_sudo_primed():
        raise BuildExecutionError(
            "sudo credentials are not cached for --init-data; prime sudo separately first "
            "(e.g. `sudo -S -p '' -v`) before invoking `m package --init-data` "
            "(never mix sudo password and --user-stdin JSON on the same stdin pipe)"
        )

    tool_path = _ensure_tree_input_within_workspace(
        legacy_tree, data_seed_tool, top, "package.data_seed_tool"
    )
    if not tool_path.is_file():
        raise BuildExecutionError(f"Data seed tool missing in legacy-tree: '{data_seed_tool}'")

    seed_out.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        "-B",
        str(tool_path),
        str(os_image),
        str(seed_out),
        "--gib",
        str(data_gib),
    ]
    if skip_setup:
        cmd.append("--skip-setup")
    if user_stdin_json is not None:
        cmd.append("--user-stdin")
        if auto_login:
            cmd.append("--auto-login")
    if volume_uuid:
        cmd.extend(["--volume-uuid", volume_uuid])

    use_sudo = os.geteuid() != 0
    if use_sudo:
        sudo_env_args = ["PYTHONDONTWRITEBYTECODE=1"]
        if env.get("PYTHONPYCACHEPREFIX"):
            sudo_env_args.append(f"PYTHONPYCACHEPREFIX={env['PYTHONPYCACHEPREFIX']}")
        full_cmd = ["sudo", "-n", "env", *sudo_env_args, *cmd]
    else:
        full_cmd = cmd
    secret_variants = extract_secret_variants(user_stdin_json)
    logger.step(f"data-seed (--gib {data_gib}, sudo={'yes' if use_sudo else 'root'})")
    started = time.monotonic()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        full_cmd,
        cwd=str(legacy_tree),
        env=env,
        input=user_stdin_json.encode("utf-8") if user_stdin_json is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    elapsed = time.monotonic() - started
    raw_output = (proc.stdout or b"").decode("utf-8", errors="replace")
    redacted_output = redact_secrets(raw_output, secret_variants)
    log_path.write_text(redacted_output, encoding="utf-8")
    if proc.returncode != 0:
        block = redact_secrets(extract_failure_block(redacted_output), secret_variants)
        raise BuildExecutionError(
            f"data-seed failed (exit {proc.returncode}); see log '{log_path.name}':\n{block}"
        )
    if use_sudo and seed_out.exists():
        chown_proc = subprocess.run(
            ["sudo", "-n", "chown", str(os.getuid()), str(seed_out)],
            cwd=str(legacy_tree),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if chown_proc.returncode != 0:
            raise BuildExecutionError(
                f"sudo -n chown failed on Data seed (exit {chown_proc.returncode})"
            )
    if not seed_out.is_file():
        raise BuildExecutionError("data-seed exited 0 without producing data.dbr")
    return elapsed


def run_legacy_package_build(
    *,
    top: Path,
    out_dir: Path,
    effective_config_path: Path,
    dry_run: bool = False,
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
    logger: Logger | None = None,
) -> dict[str, Any]:
    """Execute or dry-run the declarative packaging pipeline."""
    log_obj = logger if logger is not None else Logger()
    eff = json.loads(effective_config_path.read_text(encoding="utf-8"))
    pkg_cfg = eff.get("package") or {}
    if not pkg_cfg:
        raise BuildExecutionError(
            "Target has no declarative [package] configuration; "
            "configure [product.releases.<rel>.package] before running `m package`"
        )
    adapter_cfg = (eff.get("kernel") or {}).get("legacy_adapter") or {}
    usb_debug_cfg = eff.get("usb_debug") or {}
    eff_usb_debug = resolve_usb_debug_enabled(usb_debug, usb_debug_cfg)
    usb_debug_boot_args: dict[str, Any] | None = (
        {
            "boot_arg_remove": list(usb_debug_cfg.get("boot_arg_remove") or []),
            "boot_arg_add": list(usb_debug_cfg.get("boot_arg_add") or []),
            "max_cmdline_bytes": int(usb_debug_cfg.get("max_cmdline_bytes", 1000)),
        }
        if eff_usb_debug
        else None
    )

    if init_data and data_ramdisk:
        raise SchemaError("--init-data and --data-ramdisk cannot be combined")

    eff_jobs = resolve_jobs(jobs)
    ram_label, ram_targets = parse_ram_targets(ram, pkg_cfg)

    # Resolve data_gib: CLI > env > config
    eff_data_gib: int | None = None
    if data_gib is not None:
        if isinstance(data_gib, bool) or not isinstance(data_gib, int) or data_gib < 1:
            raise SchemaError(f"Invalid --data-gib '{data_gib}': must be a positive integer >= 1")
        eff_data_gib = data_gib
    else:
        gib_env_key = pkg_cfg.get("data_gib_env") or "UNIXNU_DATA_GIB"
        raw_env_gib = os.environ.get(gib_env_key)
        if raw_env_gib is not None and raw_env_gib != "":
            eff_data_gib = parse_strict_positive_int(raw_env_gib, label=gib_env_key)
        elif pkg_cfg.get("default_data_gib") is not None:
            eff_data_gib = int(pkg_cfg["default_data_gib"])

    # Resolve gpu_backend: CLI > env > config
    eff_gpu_backend = (
        gpu_backend
        or os.environ.get("UNIXNU_GPU_BACKEND")
        or pkg_cfg.get("gpu_backend")
    )
    if eff_gpu_backend is not None:
        eff_gpu_backend = str(eff_gpu_backend).strip().lower()
        if eff_gpu_backend not in ("native", "m2v"):
            raise SchemaError(f"Invalid --gpu-backend '{eff_gpu_backend}': must be 'native' or 'm2v'")

    # Resolve unique_chip_id: CLI > env (strict hex, non-zero)
    eff_chip_id = unique_chip_id or os.environ.get("UNIXNU_UNIQUE_CHIP_ID")
    if eff_chip_id is not None:
        eff_chip_id = eff_chip_id.strip()
        if not HEX_RE.fullmatch(eff_chip_id) or int(eff_chip_id, 16) == 0:
            raise SchemaError(
                "Invalid --unique-chip-id: must be a non-zero hexadecimal string"
            )

    eff_skip_extract = bool(pkg_cfg.get("skip_extract", False)) if skip_extract is None else bool(skip_extract)
    eff_skip_setup = bool(pkg_cfg.get("skip_setup", False)) if skip_setup is None else bool(skip_setup)
    eff_auto_login = bool(pkg_cfg.get("auto_login", False)) if auto_login is None else bool(auto_login)

    # Resolve boot_menu_timeout: CLI > config (non-negative int >= 0)
    eff_boot_menu_timeout: int | None = None
    if boot_menu_timeout is not None:
        if isinstance(boot_menu_timeout, bool) or not isinstance(boot_menu_timeout, int) or boot_menu_timeout < 0:
            raise SchemaError(
                f"Invalid --boot-menu-timeout '{boot_menu_timeout}': must be an integer >= 0"
            )
        eff_boot_menu_timeout = boot_menu_timeout
    elif pkg_cfg.get("boot_menu_timeout") is not None:
        cfg_bmt = pkg_cfg["boot_menu_timeout"]
        if isinstance(cfg_bmt, bool) or not isinstance(cfg_bmt, int) or cfg_bmt < 0:
            raise SchemaError(
                f"Invalid package.boot_menu_timeout '{cfg_bmt}': must be an integer >= 0"
            )
        eff_boot_menu_timeout = cfg_bmt

    # Resolve boot_menu_theme: CLI > env > config ('default' | 'oc-like' | 'grub')
    eff_boot_menu_theme = (
        boot_menu_theme
        or os.environ.get("UNIXNU_BOOT_MENU_THEME")
        or pkg_cfg.get("boot_menu_theme")
    )
    if eff_boot_menu_theme is not None:
        eff_boot_menu_theme = str(eff_boot_menu_theme).strip().lower()
        if eff_boot_menu_theme not in ("default", "oc-like", "grub"):
            raise SchemaError(
                f"Invalid --boot-menu-theme '{eff_boot_menu_theme}': must be 'default', 'oc-like', or 'grub'"
            )

    if user_stdin_json is not None:
        user_stdin_json = validate_user_stdin_json(user_stdin_json)

    volume_uuid = _resolve_volume_uuid(
        top=top, eff=eff, pkg_cfg=pkg_cfg, adapter_cfg=adapter_cfg
    )

    # Validate output directory layout (symlink-safe)
    pkg_root = out_dir / "package"
    _refuse_symlink(pkg_root, "out/.../package")
    pkg_root.mkdir(parents=True, exist_ok=True)
    for sub in ("logs", ".cache", "firmware-cache", "unixnu-out"):
        p = pkg_root / sub
        _refuse_symlink(p, f"package/{sub}")
        p.mkdir(parents=True, exist_ok=True)

    pkg_logs = pkg_root / "logs"
    pkg_cache = pkg_root / ".cache"
    firmware_cache = pkg_root / "firmware-cache"
    pkg_unixnu_out = pkg_root / "unixnu-out"

    # Share top/out/ipsw into pkg_unixnu_out/ipsw so IPSW members are never double-downloaded
    shared_ipsw_dir = top / "out" / "ipsw"
    _refuse_symlink(top / "out", "out")
    _refuse_symlink(shared_ipsw_dir, "out/ipsw")
    shared_ipsw_dir.mkdir(parents=True, exist_ok=True)
    _safe_symlink(shared_ipsw_dir, pkg_unixnu_out / "ipsw")

    legacy_tree = pkg_root / "legacy-tree"
    legacy_device = pkg_root / "legacy-device"
    pkg_edk2: Path | None = None
    pkg_uefi: Path | None = None
    cow_stamps_path = pkg_cache / ".pkg-cow-stamps.json"

    edk2_info: dict[str, Any] | None = None
    if pkg_cfg.get("edk2_repo"):
        pkg_edk2 = pkg_root / "edk2"
        edk2_info = _stage_cow_tree_with_submodules(
            top=top,
            src_rel=pkg_cfg["edk2_repo"],
            submodules=pkg_cfg.get("edk2_submodules") or {},
            dest_dir=pkg_edk2,
            stamps_path=cow_stamps_path,
            stamp_prefix="edk2",
            dry_run=dry_run,
        )

    uefi_info: dict[str, Any] | None = None
    if pkg_cfg.get("uefi_repo"):
        pkg_uefi = pkg_root / "uefi"
        uefi_info = _stage_cow_tree_with_submodules(
            top=top,
            src_rel=pkg_cfg["uefi_repo"],
            submodules=pkg_cfg.get("uefi_submodules") or {},
            dest_dir=pkg_uefi,
            stamps_path=cow_stamps_path,
            stamp_prefix="uefi",
            dry_run=dry_run,
        )
        if not dry_run:
            src_uefi_abs = ensure_within_workspace(top / pkg_cfg["uefi_repo"], top, "package.uefi_repo")
            epoch = _read_repo_commit_epoch(src_uefi_abs)
            empty_home = pkg_cache / "git-empty-home"
            empty_home.mkdir(parents=True, exist_ok=True)
            _init_synthetic_uefi_git(pkg_uefi, epoch, empty_home)

    assembly_tree: dict[str, Any] = {}
    assembly_dev: dict[str, Any] = {}
    device_dir_rel = pkg_cfg.get("device_dir_rel") or adapter_cfg.get("device_dir_rel") or (eff.get("device") or {}).get("device_dir")
    if not dry_run:
        patch_search_bases: list[Path] = []
        prod_dev_rel = (eff.get("device") or {}).get("device_dir")
        if prod_dev_rel:
            patch_search_bases.append(ensure_within_workspace(top / prod_dev_rel, top, "device.device_dir"))
        if device_dir_rel:
            dev_abs = ensure_within_workspace(top / device_dir_rel, top, "package.device_dir_rel")
            if dev_abs not in patch_search_bases:
                patch_search_bases.append(dev_abs)
        patch_search_bases.append(top)

        assembly_tree = _assemble_package_legacy_tree(
            top=top,
            legacy_tree=legacy_tree,
            firmware_cache=firmware_cache,
            adapter_cfg=adapter_cfg,
            pkg_cfg=pkg_cfg,
            patch_search_bases=patch_search_bases,
        )
        if device_dir_rel:
            assembly_dev = _assemble_package_legacy_device(
                top=top,
                legacy_device=legacy_device,
                legacy_tree=legacy_tree,
                firmware_cache=firmware_cache,
                device_dir_rel=device_dir_rel,
                adapter_cfg=adapter_cfg,
                pkg_cfg=pkg_cfg,
                boot_menu_timeout=eff_boot_menu_timeout,
                usb_debug_boot_args=usb_debug_boot_args,
            )

    # Plan ordered steps (STRICT DISK-BUDGET ORDER: firmware_preflight BEFORE OS IPSW / data-seed!)
    planned_steps: list[str] = []
    if pkg_cfg.get("firmware_preflight"):
        planned_steps.append("firmware-preflight")
    if not eff_skip_extract:
        if pkg_cfg.get("pre_extract_scripts"):
            planned_steps.append("pre-extract")
        if pkg_cfg.get("extract_files_script"):
            planned_steps.append("extract-files")
    planned_steps.append("stage-kernel")
    if init_data:
        planned_steps.extend(["ipsw-fetch-os", "data-seed"])
    planned_steps.extend(["unixnu-defconfig", "unixnu-package-payload"])
    for lbl, _ in ram_targets or [("default", 0)]:
        planned_steps.append(f"unixnu-firmware-{lbl}")
        planned_steps.append(f"unixnu-bootimg-{lbl}")
    planned_steps.append("publish-manifest")

    plan_summary: dict[str, Any] = {
        "schema_version": 1,
        "dry_run": dry_run,
        "target": (eff.get("target") or {}).get("canonical"),
        "os_arg": pkg_cfg.get("os_arg"),
        "gpu_backend": eff_gpu_backend,
        "ram_label": ram_label,
        "ram_targets": [{"label": lbl, "gb": gb} for lbl, gb in ram_targets],
        "data_gib": eff_data_gib,
        "volume_uuid": volume_uuid,
        "init_data": init_data,
        "data_ramdisk_provided": bool(data_ramdisk),
        "skip_extract": eff_skip_extract,
        "skip_setup": eff_skip_setup,
        "auto_login": eff_auto_login,
        "boot_menu_timeout": eff_boot_menu_timeout,
        "boot_menu_theme": eff_boot_menu_theme,
        "usb_debug_enabled": eff_usb_debug,
        "user_stdin_provided": user_stdin_json is not None,
        "unique_chip_id_provided": eff_chip_id is not None,
        "jobs": eff_jobs,
        "edk2": edk2_info,
        "uefi": uefi_info,
        "planned_steps": planned_steps,
        "package_root": rel_posix(pkg_root, top),
    }

    if dry_run:
        if usb_debug_boot_args is not None and device_dir_rel:
            src_dev_abs = ensure_within_workspace(
                top / device_dir_rel, top, "package.device_dir_rel"
            )
            src_board = src_dev_abs / "board.toml"
            if src_board.is_file():
                _, dry_kargs = _patch_board_toml_kernel_args(
                    src_board.read_text(encoding="utf-8"),
                    boot_arg_remove=list(usb_debug_boot_args.get("boot_arg_remove") or []),
                    boot_arg_add=list(usb_debug_boot_args.get("boot_arg_add") or []),
                    max_cmdline_bytes=int(usb_debug_boot_args.get("max_cmdline_bytes", 1000)),
                )
                plan_summary["usb_debug_kernel_args"] = dry_kargs
        plan_path = pkg_logs / "package-plan.json"
        write_json_clean(plan_path, plan_summary, top)
        return plan_summary

    env = _build_package_env(
        top=top,
        legacy_tree=legacy_tree,
        legacy_device=legacy_device,
        pkg_unixnu_out=pkg_unixnu_out,
        pkg_edk2=pkg_edk2,
        pkg_uefi=pkg_uefi,
        eff=eff,
        adapter_cfg=adapter_cfg,
        pkg_cfg=pkg_cfg,
        jobs=eff_jobs,
        gpu_backend=eff_gpu_backend,
        data_gib=eff_data_gib,
        unique_chip_id=eff_chip_id,
        skip_extract=eff_skip_extract,
        boot_menu_theme=eff_boot_menu_theme,
    )

    steps_executed: list[dict[str, Any]] = []

    # Firmware preflight (extracts and deletes large fastboot archive before OS IPSW download)
    for idx, entry in enumerate(pkg_cfg.get("firmware_preflight") or [], 1):
        cmd = _resolve_package_script_cmd(
            entry,
            legacy_tree=legacy_tree,
            legacy_device=legacy_device,
            top=top,
            label=f"package.firmware_preflight[{idx - 1}]",
        )
        raw_first = _safe_shlex_split(entry, f"package.firmware_preflight[{idx - 1}]")[0]
        stem = Path(raw_first.removeprefix("device:")).stem
        step_name = f"firmware-preflight-{idx:02d}-{stem}"
        _, elapsed = _run_logged_step(
            step_name=step_name,
            cmd=cmd,
            cwd=legacy_tree,
            env=env,
            log_path=pkg_logs / f"{step_name}.log",
            logger=log_obj,
        )
        steps_executed.append({"step": step_name, "status": "ok", "elapsed_s": round(elapsed, 2)})

    # Pre-extract and proprietary extract-files (targeting isolated legacy-device)
    if not eff_skip_extract:
        for idx, entry in enumerate(pkg_cfg.get("pre_extract_scripts") or [], 1):
            cmd = _resolve_package_script_cmd(
                entry,
                legacy_tree=legacy_tree,
                legacy_device=legacy_device,
                top=top,
                label=f"package.pre_extract_scripts[{idx - 1}]",
            )
            step_name = f"pre-extract-{idx:02d}"
            _, elapsed = _run_logged_step(
                step_name=step_name,
                cmd=cmd,
                cwd=legacy_tree,
                env=env,
                log_path=pkg_logs / f"{step_name}.log",
                logger=log_obj,
            )
            steps_executed.append({"step": step_name, "status": "ok", "elapsed_s": round(elapsed, 2)})

        if pkg_cfg.get("extract_files_script"):
            cmd = _resolve_package_script_cmd(
                pkg_cfg["extract_files_script"],
                legacy_tree=legacy_tree,
                legacy_device=legacy_device,
                top=top,
                label="package.extract_files_script",
            )
            if "--device" not in cmd:
                cmd.extend(["--device", str(legacy_device)])
            _, elapsed = _run_logged_step(
                step_name="extract-files",
                cmd=cmd,
                cwd=legacy_tree,
                env=env,
                log_path=pkg_logs / "extract-files.log",
                logger=log_obj,
            )
            steps_executed.append({"step": "extract-files", "status": "ok", "elapsed_s": round(elapsed, 2)})

    unixnu_entry = legacy_tree / "unixnu"
    if not unixnu_entry.is_file():
        raise BuildExecutionError("Legacy 'unixnu' entrypoint missing inside staged legacy-tree")

    unixnu_work = _find_staged_unixnu_work_dir(pkg_unixnu_out, legacy_device, pkg_cfg, eff)
    unixnu_work.mkdir(parents=True, exist_ok=True)

    # Stage prebuilt kernel.macho (+ kernel.json with ABI stamp) and bridge non-XNU kernel build outputs
    staged_kernel = _stage_prebuilt_kernel(
        out_dir=out_dir,
        unixnu_work=unixnu_work,
        legacy_tree=legacy_tree,
        env=env,
    )
    _bridge_kernel_build_outputs(out_dir, unixnu_work)
    steps_executed.append({"step": "stage-kernel", "status": "ok"})

    # Base unixnu CLI prefix and full offline local-module wiring (prevents git fetches/submodule updates)
    unixnu_base = [
        sys.executable,
        "-B",
        str(unixnu_entry),
    ]
    unixnu_common: list[str] = [
        "-D",
        str(legacy_device),
        "--out",
        str(pkg_unixnu_out),
        "-j",
        str(eff_jobs),
    ]
    if pkg_cfg.get("os_arg"):
        unixnu_common.extend(["--os", str(pkg_cfg["os_arg"])])
    if pkg_edk2 is not None:
        unixnu_common.extend(["--edk2", str(pkg_edk2)])
    if pkg_uefi is not None:
        unixnu_common.extend(["--uefi", str(pkg_uefi)])
    if eff_gpu_backend:
        unixnu_common.extend(["--gpu-backend", eff_gpu_backend])
    if eff_chip_id:
        unixnu_common.extend(["--unique-chip-id", eff_chip_id])
    if eff_boot_menu_theme:
        unixnu_common.extend(["--boot-menu-theme", eff_boot_menu_theme])

    for kind_flag, sub_name in (
        ("--local-drivers", "drivers"),
        ("--local-kits", "kits"),
        ("--local-patches", "patches"),
        ("--local-package", "package"),
    ):
        cand_dir = legacy_tree / sub_name
        if cand_dir.is_dir():
            unixnu_common.extend([kind_flag, str(cand_dir)])

    seen_local_modules: set[str] = set()
    # 1. Explicit declarative package.local_modules overrides
    for mod_key, ws_rel in sorted((pkg_cfg.get("local_modules") or {}).items()):
        src_abs = ensure_within_workspace(top / ws_rel, top, f"package.local_modules.{mod_key}")
        safe_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", mod_key)
        staged_mod = _stage_clean_symlink_dir(
            src_abs, pkg_root / "local-modules" / safe_slug, top, f"package.local_modules.{mod_key}"
        )
        unixnu_common.extend(["--local-module", f"{mod_key}={staged_mod}"])
        seen_local_modules.add(mod_key)

    # 2. Auto-wire SoC platform_path from device.toml (matching board.toml soc_source / lowercase / basename)
    dev_sec = eff.get("device") or {}
    soc_name = dev_sec.get("soc")
    plat_rel = dev_sec.get("platform_path")
    if soc_name and plat_rel:
        plat_abs = ensure_within_workspace(top / plat_rel, top, "device.platform_path")
        if plat_abs.is_dir():
            soc_keys: list[str] = []
            bt = legacy_device / "board.toml"
            if bt.is_file():
                import tomllib
                try:
                    bdata = tomllib.loads(bt.read_text(encoding="utf-8"))
                    bsoc = (bdata.get("board") or {}).get("soc_source")
                    if isinstance(bsoc, str) and bsoc.strip():
                        soc_keys.append(bsoc.strip())
                except (OSError, tomllib.TOMLDecodeError):
                    pass
            for cand_k in (str(soc_name).lower(), plat_abs.name, str(soc_name)):
                if cand_k and cand_k not in soc_keys:
                    soc_keys.append(cand_k)
            staged_soc = _stage_clean_symlink_dir(
                plat_abs, pkg_root / "socs" / soc_keys[0], top, f"soc:{soc_keys[0]}"
            )
            for sk in soc_keys:
                mod_k = f"soc:{sk}"
                if mod_k not in seen_local_modules:
                    unixnu_common.extend(["--local-module", f"{mod_k}={staged_soc}"])
                    seen_local_modules.add(mod_k)

    # 3. Auto-wire CoW edk2 as refer:edk2 so feeds.fetch never clones edk2 from network
    if pkg_edk2 is not None and "refer:edk2" not in seen_local_modules:
        unixnu_common.extend(["--local-module", f"refer:edk2={pkg_edk2}"])
        seen_local_modules.add("refer:edk2")

    # 4. Auto-wire staged legacy-tree/refer/* entries
    refer_dir = legacy_tree / "refer"
    if refer_dir.is_dir():
        for ref_child in sorted(refer_dir.iterdir()):
            if ref_child.name in (".git", "__pycache__") or not ref_child.is_dir():
                continue
            ref_key = f"refer:{ref_child.name}"
            if ref_key not in seen_local_modules:
                unixnu_common.extend(["--local-module", f"{ref_key}={ref_child}"])
                seen_local_modules.add(ref_key)

    # Data seed creation (if --init-data and no existing seed)
    resolved_data_ramdisk: Path | None = None
    if data_ramdisk:
        dr_path = Path(data_ramdisk).expanduser().resolve()
        if not dr_path.is_file():
            raise BuildExecutionError(f"Configured --data-ramdisk not found: '{data_ramdisk}'")
        resolved_data_ramdisk = dr_path
    elif (pkg_root / "data.dbr").is_file() and not init_data:
        resolved_data_ramdisk = pkg_root / "data.dbr"
    elif init_data:
        if eff_data_gib is None:
            raise BuildExecutionError("--init-data requires --data-gib or package.default_data_gib")
        if not pkg_cfg.get("data_seed_tool"):
            raise BuildExecutionError("--init-data requires package.data_seed_tool in target config")
        # Check sudo BEFORE fetching the multi-GiB OS IPSW image
        if not _check_sudo_primed():
            raise BuildExecutionError(
                "sudo credentials are not cached for --init-data; prime sudo separately first "
                "(e.g. `sudo -S -p '' -v`) before invoking `m package --init-data` "
                "(never mix sudo password and --user-stdin JSON on the same stdin pipe)"
            )
        # Fetch OS disk image via unixnu ipsw fetch OS
        ipsw_log = pkg_logs / "ipsw-fetch-os.log"
        _, elapsed = _run_logged_step(
            step_name="ipsw-fetch-os",
            cmd=[*unixnu_base, "ipsw", *unixnu_common, "fetch", "OS"],
            cwd=legacy_tree,
            env=env,
            log_path=ipsw_log,
            logger=log_obj,
        )
        steps_executed.append({"step": "ipsw-fetch-os", "status": "ok", "elapsed_s": round(elapsed, 2)})
        os_img_lines = [ln.strip() for ln in ipsw_log.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        os_img_path = Path(os_img_lines[-1]) if os_img_lines else Path("")
        if not os_img_path.is_file():
            raise BuildExecutionError(
                f"ipsw fetch OS did not report a valid OS disk image path (see '{ipsw_log.name}')"
            )
        if os_img_path.suffix == ".aea":
            os_img_path, dec_elapsed = _decrypt_aea_via_subprocess(
                legacy_tree=legacy_tree,
                aea_path=os_img_path,
                env=env,
                log_path=pkg_logs / "ipsw-decrypt-os.log",
                logger=log_obj,
            )
            steps_executed.append({"step": "ipsw-decrypt-os", "status": "ok", "elapsed_s": round(dec_elapsed, 2)})
        seed_out = pkg_root / "data.dbr"
        seed_elapsed = _run_data_seed_creation(
            legacy_tree=legacy_tree,
            env=env,
            os_image=os_img_path,
            seed_out=seed_out,
            data_seed_tool=pkg_cfg["data_seed_tool"],
            data_gib=eff_data_gib,
            skip_setup=eff_skip_setup,
            auto_login=eff_auto_login,
            user_stdin_json=user_stdin_json,
            volume_uuid=volume_uuid,
            log_path=pkg_logs / "data-seed.log",
            logger=log_obj,
            top=top,
        )
        steps_executed.append({"step": "data-seed", "status": "ok", "elapsed_s": round(seed_elapsed, 2)})
        resolved_data_ramdisk = seed_out

    # Defconfig and unixnu build package payload
    defconfig_name = (eff.get("kernel") or {}).get("defconfig")
    defconfig_cmd = [*unixnu_base, "defconfig", *unixnu_common]
    if defconfig_name:
        defconfig_cmd.append(str(defconfig_name))
    _, elapsed = _run_logged_step(
        step_name="unixnu-defconfig",
        cmd=defconfig_cmd,
        cwd=legacy_tree,
        env=env,
        log_path=pkg_logs / "unixnu-defconfig.log",
        logger=log_obj,
    )
    steps_executed.append({"step": "unixnu-defconfig", "status": "ok", "elapsed_s": round(elapsed, 2)})

    pkg_payload_cmd = [
        *unixnu_base,
        "build",
        *unixnu_common,
        "--kernel",
        str(staged_kernel),
        "--target",
        str(pkg_cfg.get("uefi_target", "DEBUG")),
    ]
    if resolved_data_ramdisk is not None:
        pkg_payload_cmd.extend(["--data-ramdisk", str(resolved_data_ramdisk)])
    pkg_payload_cmd.extend(["package", "payload"])

    _, elapsed = _run_logged_step(
        step_name="unixnu-package-payload",
        cmd=pkg_payload_cmd,
        cwd=legacy_tree,
        env=env,
        log_path=pkg_logs / "unixnu-package-payload.log",
        logger=log_obj,
    )
    steps_executed.append({"step": "unixnu-package-payload", "status": "ok", "elapsed_s": round(elapsed, 2)})

    # Build UEFI firmware and bootimg per RAM target (with --skip-preflight since preflight already ran)
    staged_outputs: dict[str, dict[str, Any]] = {}
    ram_loop = ram_targets if ram_targets else [("default", 0)]
    ram_define_key = pkg_cfg.get("ram_define_key")
    ram_define_fmt = pkg_cfg.get("ram_define_format") or "{ram_gb}"
    uefi_target = str(pkg_cfg.get("uefi_target", "DEBUG"))

    for lbl, gb in ram_loop:
        ram_env = dict(env)
        if ram_define_key and gb > 0:
            formatted = ram_define_fmt.format(ram_gb=gb, ram=lbl)
            ram_env[ram_define_key] = formatted
            existing_defs = ram_env.get("UNIXNU_FIRMWARE_DEFINES", "").strip()
            entry_def = f"{ram_define_key}={formatted}"
            ram_env["UNIXNU_FIRMWARE_DEFINES"] = (
                f"{existing_defs},{entry_def}" if existing_defs else entry_def
            )

        fw_step = f"unixnu-firmware-{lbl}"
        _, elapsed = _run_logged_step(
            step_name=fw_step,
            cmd=[
                *unixnu_base,
                "build",
                *unixnu_common,
                "--skip-preflight",
                "--target",
                uefi_target,
                "firmware",
            ],
            cwd=legacy_tree,
            env=ram_env,
            log_path=pkg_logs / f"{fw_step}.log",
            logger=log_obj,
        )
        steps_executed.append({"step": fw_step, "status": "ok", "elapsed_s": round(elapsed, 2)})

        boot_filename = f"boot-{lbl}.img" if gb > 0 else "boot.img"
        boot_out = pkg_root / boot_filename
        bi_step = f"unixnu-bootimg-{lbl}"
        bootimg_cmd = [
            *unixnu_base,
            "bootimg",
            *unixnu_common,
            "--target",
            uefi_target,
        ]
        built_dtb = out_dir / "dtb" / "hardware.dtb"
        if built_dtb.is_file():
            bootimg_cmd.extend(["--dtb", str(built_dtb)])
        bootimg_cmd.extend(["-o", str(boot_out)])
        _, elapsed = _run_logged_step(
            step_name=bi_step,
            cmd=bootimg_cmd,
            cwd=legacy_tree,
            env=ram_env,
            log_path=pkg_logs / f"{bi_step}.log",
            logger=log_obj,
        )
        steps_executed.append({"step": bi_step, "status": "ok", "elapsed_s": round(elapsed, 2)})
        if not boot_out.is_file():
            raise BuildExecutionError(f"bootimg exited 0 without producing '{boot_filename}'")
        staged_outputs[boot_filename] = {
            "path": rel_posix(boot_out, top),
            "sha256": sha256_file(boot_out),
            "bytes": boot_out.stat().st_size,
        }

    # Stage payload.img, kernel.macho, data.dbr, and write host-path-clean package.manifest.json
    src_payload = unixnu_work / "payload" / "payload.img"
    if not src_payload.is_file():
        raise BuildExecutionError(
            f"unixnu-package-payload exited 0 but payload.img is missing at '{rel_posix(src_payload, top)}'"
        )
    dst_payload = pkg_root / "payload.img"
    _atomic_copy_file(src_payload, dst_payload)
    staged_outputs["payload.img"] = {
        "path": rel_posix(dst_payload, top),
        "sha256": sha256_file(dst_payload),
        "bytes": dst_payload.stat().st_size,
    }

    dst_kernel = pkg_root / "kernel.macho"
    _atomic_copy_file(staged_kernel, dst_kernel)
    staged_outputs["kernel.macho"] = {
        "path": rel_posix(dst_kernel, top),
        "sha256": sha256_file(dst_kernel),
        "bytes": dst_kernel.stat().st_size,
    }

    if resolved_data_ramdisk is not None and resolved_data_ramdisk.is_file():
        dst_data = pkg_root / "data.dbr"
        if resolved_data_ramdisk.resolve() != dst_data.resolve():
            _atomic_copy_file(resolved_data_ramdisk, dst_data)
        staged_outputs["data.dbr"] = {
            "path": rel_posix(dst_data, top),
            "sha256": sha256_file(dst_data),
            "bytes": dst_data.stat().st_size,
        }

    manifest_obj: dict[str, Any] = {
        "schema_version": 1,
        "target": (eff.get("target") or {}).get("canonical"),
        "os_arg": pkg_cfg.get("os_arg"),
        "gpu_backend": eff_gpu_backend,
        "ram_label": ram_label,
        "data_gib": eff_data_gib,
        "volume_uuid": volume_uuid,
        "usb_debug_enabled": eff_usb_debug,
        "outputs": staged_outputs,
        "steps_executed": steps_executed,
        "assembly": {
            "legacy_tree": assembly_tree,
            "legacy_device": assembly_dev,
            "edk2": edk2_info,
            "uefi": uefi_info,
        },
    }
    manifest_path = pkg_root / "package.manifest.json"
    write_json_clean(manifest_path, manifest_obj, top)
    staged_outputs["package.manifest.json"] = {
        "path": rel_posix(manifest_path, top),
        "sha256": sha256_file(manifest_path),
        "bytes": manifest_path.stat().st_size,
    }

    return {
        **plan_summary,
        "steps_executed": steps_executed,
        "staged_files": staged_outputs,
        "manifest": rel_posix(manifest_path, top),
    }


def _parse_tri_bool(flag_true: bool, flag_false: bool) -> bool | None:
    if flag_true and flag_false:
        raise SchemaError("Conflicting boolean flags passed")
    if flag_true:
        return True
    if flag_false:
        return False
    return None


def _strict_pos_int_arg(raw: str) -> int:
    try:
        return parse_strict_positive_int(raw, label="argument")
    except SchemaError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _strict_non_neg_int_arg(raw: str) -> int:
    cleaned = raw.strip()
    if not cleaned.isascii() or not cleaned.isdigit():
        raise argparse.ArgumentTypeError(
            f"Invalid integer '{raw}': expected a base-10 non-negative integer >= 0"
        )
    return int(cleaned, 10)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="uni-legacy-package",
        description="Declarative packaging adapter for YouNiXNU",
    )
    parser.add_argument("--top", default=os.environ.get("UNI_TOP"), help="Workspace root")
    parser.add_argument("--out-dir", default=os.environ.get("UNI_OUT_DIR"), help="Target output root")
    parser.add_argument(
        "--effective-config",
        default=os.environ.get("UNI_EFFECTIVE_CONFIG"),
        help="Path to effective-config.json",
    )
    parser.add_argument("--dry-run", action="store_true", help="Plan and stage dry-run without executing")
    parser.add_argument("-j", "--jobs", type=_strict_pos_int_arg, default=None, help="Parallel build jobs (>= 1)")
    parser.add_argument("--ram", default=os.environ.get("UNI_PKG_RAM"), help="RAM target (e.g. 8gb, 12gb, 16gb, all)")
    parser.add_argument("--data-gib", type=_strict_pos_int_arg, default=None, help="Data volume size in GiB")
    parser.add_argument("--gpu-backend", default=None, help="Metal GPU backend (native or m2v)")
    parser.add_argument("--unique-chip-id", default=os.environ.get("UNI_PKG_UNIQUE_CHIP_ID"), help="Non-zero hex chip seed")
    parser.add_argument("--init-data", action="store_true", default=False, help="Create first-install Data seed")
    parser.add_argument("--no-init-data", action="store_true", default=False, help="Do not create Data seed")
    parser.add_argument("--data-ramdisk", default=os.environ.get("UNI_PKG_DATA_RAMDISK"), help="Existing Data ramdisk seed")
    parser.add_argument("--skip-extract", action="store_true", default=False, help="Skip proprietary firmware extraction")
    parser.add_argument("--no-skip-extract", action="store_true", default=False, help="Run proprietary firmware extraction")
    parser.add_argument("--skip-setup", action="store_true", default=False, help="Mark macOS Setup Assistant done")
    parser.add_argument("--no-skip-setup", action="store_true", default=False, help="Do not mark Setup Assistant done")
    parser.add_argument("--auto-login", action="store_true", default=False, help="Configure automatic login for --user-stdin")
    parser.add_argument("--no-auto-login", action="store_true", default=False, help="Disable automatic login")
    parser.add_argument(
        "--boot-menu-timeout",
        type=_strict_non_neg_int_arg,
        default=None,
        help="DarwinBoot menu timeout in seconds (>= 0)",
    )
    parser.add_argument(
        "--boot-menu-theme",
        default=None,
        help="DarwinBoot menu theme ('default', 'oc-like', or 'grub')",
    )
    parser.add_argument(
        "--usb-debug",
        action="store_true",
        default=False,
        help="Enable opt-in USB debug boot-arg swap in payload",
    )
    parser.add_argument(
        "--no-usb-debug",
        action="store_true",
        default=False,
        help="Disable opt-in USB debug boot-arg swap in payload",
    )
    parser.add_argument("--user-stdin", action="store_true", default=False, help="Read account JSON from stdin")
    parser.add_argument("--no-color", action="store_true", default=False, help="Disable ANSI color output")
    args = parser.parse_args(argv)

    logger = Logger(no_color=bool(args.no_color))
    secret_variants: list[str] = []
    try:
        if not args.top or not args.out_dir or not args.effective_config:
            raise BuildExecutionError(
                "uni-legacy-package requires --top, --out-dir, and --effective-config "
                "(or UNI_TOP, UNI_OUT_DIR, UNI_EFFECTIVE_CONFIG)"
            )
        top = Path(args.top).resolve()
        out_dir = Path(args.out_dir).resolve()
        eff_cfg = Path(args.effective_config).resolve()
        if not eff_cfg.is_file():
            raise BuildExecutionError(f"effective-config.json not found: '{eff_cfg}'")

        dry_run = bool(args.dry_run or os.environ.get("UNI_LEGACY_PACKAGE_DRY_RUN") == "1")
        init_tri = _parse_tri_bool(args.init_data, args.no_init_data)
        if init_tri is None:
            init_data = os.environ.get("UNI_PKG_INIT_DATA") == "1"
        else:
            init_data = init_tri

        skip_extract = _parse_tri_bool(args.skip_extract, args.no_skip_extract)
        if skip_extract is None and os.environ.get("UNI_PKG_SKIP_EXTRACT") in ("0", "1"):
            skip_extract = os.environ.get("UNI_PKG_SKIP_EXTRACT") == "1"

        skip_setup = _parse_tri_bool(args.skip_setup, args.no_skip_setup)
        if skip_setup is None and os.environ.get("UNI_PKG_SKIP_SETUP") in ("0", "1"):
            skip_setup = os.environ.get("UNI_PKG_SKIP_SETUP") == "1"

        auto_login = _parse_tri_bool(args.auto_login, args.no_auto_login)
        if auto_login is None and os.environ.get("UNI_PKG_AUTO_LOGIN") in ("0", "1"):
            auto_login = os.environ.get("UNI_PKG_AUTO_LOGIN") == "1"

        usb_debug_flag = _parse_tri_bool(args.usb_debug, args.no_usb_debug)

        eff_data_gib = args.data_gib
        if eff_data_gib is None and os.environ.get("UNI_PKG_DATA_GIB"):
            eff_data_gib = parse_strict_positive_int(
                os.environ["UNI_PKG_DATA_GIB"], label="UNI_PKG_DATA_GIB"
            )

        user_stdin_json: str | None = None
        if args.user_stdin or os.environ.get("UNI_PKG_USER_STDIN") == "1":
            user_stdin_json = validate_user_stdin_json(sys.stdin.read())
            secret_variants = extract_secret_variants(user_stdin_json)

        res = run_legacy_package_build(
            top=top,
            out_dir=out_dir,
            effective_config_path=eff_cfg,
            dry_run=dry_run,
            jobs=args.jobs,
            ram=args.ram,
            data_gib=eff_data_gib,
            gpu_backend=args.gpu_backend or os.environ.get("UNI_PKG_GPU_BACKEND"),
            unique_chip_id=args.unique_chip_id,
            init_data=init_data,
            data_ramdisk=args.data_ramdisk,
            skip_extract=skip_extract,
            skip_setup=skip_setup,
            auto_login=auto_login,
            boot_menu_timeout=args.boot_menu_timeout,
            boot_menu_theme=args.boot_menu_theme,
            usb_debug=usb_debug_flag,
            user_stdin_json=user_stdin_json,
            logger=logger,
        )
        if dry_run:
            logger.info(
                f"uni-legacy-package: dry-run planned {len(res['planned_steps'])} step(s) "
                f"(ram={res['ram_label']}, data_gib={res['data_gib']})"
            )
        else:
            logger.pass_(
                f"uni-legacy-package: produced {len(res['staged_files'])} package artifact(s)"
            )
        return 0
    except UniError as exc:
        logger.error(f"uni-legacy-package: {redact_secrets(str(exc), secret_variants)}")
        return exc.exit_code
    except Exception as exc:  # pragma: no cover
        logger.error(f"uni-legacy-package: unexpected error: {redact_secrets(str(exc), secret_variants)}")
        return 1
