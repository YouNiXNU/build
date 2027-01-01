# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Strict TOML loading and schema validation for YouNiXNU."""

from __future__ import annotations

import math
import re
import tomllib
from pathlib import Path
from typing import Any

from .errors import PolicyError, SchemaError, VariantError

IDENT_RE = re.compile(r"^[a-z0-9_]+$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
TEXT_FIXUP_RE = re.compile(
    r"^[A-Za-z0-9_.\-]{1,63},[0-9a-fA-F]{1,16},(?:[0-9a-fA-F]{2}){1,16},(?:[0-9a-fA-F]{2}){1,16}$"
)
VALID_NAMESPACES = ("global", "device", "local")
VALID_VARIANT_ROLES = ("baseline", "reference", "experimental", "debug", "custom")
VALID_PATCH_SCOPES = ("soc", "os", "device")

RESERVED_BUILD_VAR_PREFIXES = ("TARGET_", "UNI_")
RESERVED_BUILD_VARS = frozenset(
    {"OUT_DIR", "DEVICE_DIR", "PLATFORM_DIR", "RELEASE_ELIGIBLE"}
)


def load_toml_file(path: Path, source_label: str) -> dict[str, Any]:
    """Load a TOML file and return its root table."""
    if not path.is_file():
        raise SchemaError(f"{source_label}: file not found")
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise SchemaError(f"{source_label}: invalid TOML syntax: {exc}") from exc
    if not isinstance(data, dict):
        raise SchemaError(f"{source_label}: root TOML value must be a table")
    return data


def _check_keys(
    table: dict[str, Any],
    allowed: set[str],
    required: set[str],
    source_label: str,
    prefix: str = "",
) -> None:
    if not isinstance(table, dict):
        loc = prefix or "root"
        raise SchemaError(f"{source_label}: '{loc}' must be a table")
    unknown = sorted(set(table.keys()) - allowed)
    if unknown:
        loc = f"{prefix}." if prefix else ""
        joined = ", ".join(f"'{loc}{k}'" for k in unknown)
        raise SchemaError(f"{source_label}: unknown key(s): {joined}")
    missing = sorted(required - set(table.keys()))
    if missing:
        loc = f"{prefix}." if prefix else ""
        joined = ", ".join(f"'{loc}{k}'" for k in missing)
        raise SchemaError(f"{source_label}: missing required key(s): {joined}")


def _expect_str(
    val: Any,
    source_label: str,
    field: str,
    *,
    non_empty: bool = True,
    allow_outer_whitespace: bool = False,
) -> str:
    if not isinstance(val, str):
        raise SchemaError(f"{source_label}: '{field}' must be a string")
    if non_empty and not val.strip():
        raise SchemaError(f"{source_label}: '{field}' must not be empty")
    if not allow_outer_whitespace and val != val.strip():
        raise SchemaError(
            f"{source_label}: '{field}' must not have leading or trailing whitespace"
        )
    return val


def _expect_ident(val: Any, source_label: str, field: str) -> str:
    text = _expect_str(val, source_label, field)
    if not IDENT_RE.match(text):
        raise SchemaError(
            f"{source_label}: '{field}' value '{text}' must match [a-z0-9_]+"
        )
    return text


def _expect_rel_path(val: Any, source_label: str, field: str) -> str:
    text = _expect_str(val, source_label, field)
    if text.startswith("/") or text.startswith("~") or "\\" in text:
        raise SchemaError(
            f"{source_label}: '{field}' must be a workspace/repo-relative POSIX path, got '{text}'"
        )
    if text in (".", "./") or any(part in (".", "..") for part in text.split("/")):
        raise SchemaError(
            f"{source_label}: '{field}' must not contain '.' or '..' path segments: '{text}'"
        )
    parts = Path(text).parts
    if not parts or any(part in (".", "..") for part in parts):
        raise SchemaError(
            f"{source_label}: '{field}' must be a clean relative path: '{text}'"
        )
    return text


def _expect_tool_spec(val: Any, source_label: str, field: str) -> str:
    text = _expect_str(val, source_label, field)
    if text.startswith("/") or text.startswith("~") or "\\" in text:
        raise SchemaError(
            f"{source_label}: '{field}' must be a tool name or relative path, got '{text}'"
        )
    if any(part in (".", "..") for part in text.split("/")):
        raise SchemaError(
            f"{source_label}: '{field}' must not contain '.' or '..' path segments: '{text}'"
        )
    return text


def _expect_int(val: Any, source_label: str, field: str, *, positive: bool = False) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise SchemaError(f"{source_label}: '{field}' must be an integer")
    if positive and val <= 0:
        raise SchemaError(f"{source_label}: '{field}' must be > 0")
    return val


def _expect_bool(val: Any, source_label: str, field: str) -> bool:
    if not isinstance(val, bool):
        raise SchemaError(f"{source_label}: '{field}' must be a boolean")
    return val


def validate_text_fixup(value: Any, source_label: str, field: str) -> str:
    text = _expect_str(value, source_label, field)
    if len(text) >= 160 or not TEXT_FIXUP_RE.fullmatch(text):
        raise SchemaError(
            f"{source_label}: '{field}' malformed text_fixup '{text}' "
            f"(expected '<target>,<hex_offset>,<hex_old>,<hex_new>' under 160 chars)"
        )
    parts = text.split(",")
    if len(parts[2]) != len(parts[3]):
        raise SchemaError(
            f"{source_label}: '{field}' text_fixup old/new byte lengths must match: '{text}'"
        )
    return text


def _expect_text_fixups(val: Any, source_label: str, field: str) -> list[str]:
    if not isinstance(val, list):
        raise SchemaError(f"{source_label}: '{field}' must be a list of strings")
    return [
        validate_text_fixup(item, source_label, f"{field}[{idx}]")
        for idx, item in enumerate(val)
    ]


def _expect_str_list(
    val: Any,
    source_label: str,
    field: str,
    *,
    non_empty: bool = False,
    rel_paths: bool = False,
    idents: bool = False,
) -> list[str]:
    if not isinstance(val, list):
        raise SchemaError(f"{source_label}: '{field}' must be a list of strings")
    if non_empty and not val:
        raise SchemaError(f"{source_label}: '{field}' must not be empty")
    out: list[str] = []
    for idx, item in enumerate(val):
        item_field = f"{field}[{idx}]"
        if idents:
            out.append(_expect_ident(item, source_label, item_field))
        elif rel_paths:
            out.append(_expect_rel_path(item, source_label, item_field))
        else:
            out.append(_expect_str(item, source_label, item_field))
    return out


_SECRET_KEY_RE = re.compile(
    r"(?:password|passwd|secret|token|lab_user|lab_password|unique_chip_id|private_key)",
    re.IGNORECASE,
)


def _reject_secret_keys(obj: Any, source_label: str, prefix: str) -> None:
    """Recursively reject credential/secret/identity keys inside committed TOML configs."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and _SECRET_KEY_RE.search(k):
                raise SchemaError(
                    f"{source_label}: '{prefix}.{k}' is forbidden in declarative TOML "
                    f"(supply credentials/identity only at invocation time via CLI/stdin/env)"
                )
            _reject_secret_keys(v, source_label, f"{prefix}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _reject_secret_keys(item, source_label, f"{prefix}[{idx}]")


def _expect_str_map(val: Any, source_label: str, field: str) -> dict[str, str]:
    if not isinstance(val, dict):
        raise SchemaError(f"{source_label}: '{field}' must be a table of strings")
    out: dict[str, str] = {}
    for k, v in val.items():
        if not isinstance(k, str) or not k or k != k.strip():
            raise SchemaError(f"{source_label}: '{field}' keys must be clean non-empty strings")
        out[k] = _expect_str(v, source_label, f"{field}.{k}")
    return out


def _expect_scalar_map(
    val: Any,
    source_label: str,
    field: str,
    *,
    allow_float: bool = False,
    allow_bool: bool = True,
    forbid_reserved_vars: bool = False,
) -> dict[str, Any]:
    if not isinstance(val, dict):
        raise SchemaError(f"{source_label}: '{field}' must be a table")
    out: dict[str, Any] = {}
    for k, v in val.items():
        if not isinstance(k, str) or not k or k != k.strip():
            raise SchemaError(f"{source_label}: '{field}' keys must be clean non-empty strings")
        if forbid_reserved_vars and (
            k in RESERVED_BUILD_VARS or k.startswith(RESERVED_BUILD_VAR_PREFIXES)
        ):
            raise SchemaError(
                f"{source_label}: '{field}.{k}' cannot declare reserved built-in variable '{k}'"
            )
        if isinstance(v, bool):
            if not allow_bool:
                raise SchemaError(f"{source_label}: '{field}.{k}' cannot be a boolean")
        elif isinstance(v, float):
            if not allow_float:
                raise SchemaError(f"{source_label}: '{field}.{k}' cannot be a float")
            if not math.isfinite(v):
                raise SchemaError(f"{source_label}: '{field}.{k}' must be a finite number")
        elif isinstance(v, str):
            _expect_str(v, source_label, f"{field}.{k}", non_empty=False)
        elif not isinstance(v, int):
            raise SchemaError(f"{source_label}: '{field}.{k}' must be a scalar value")
        out[k] = v
    return out


def _validate_prelink(tbl: Any, source_label: str, prefix: str) -> dict[str, Any]:
    _check_keys(
        tbl,
        {
            "tool",
            "kernel",
            "slide",
            "early_security_init",
            "roots",
            "kernelcache_sha256",
            "extra_args",
            "regression_policy",
        },
        set(),
        source_label,
        prefix,
    )
    out: dict[str, Any] = {}
    if "tool" in tbl:
        out["tool"] = _expect_rel_path(tbl["tool"], source_label, f"{prefix}.tool")
    if "kernel" in tbl:
        out["kernel"] = _expect_rel_path(tbl["kernel"], source_label, f"{prefix}.kernel")
    if "slide" in tbl:
        out["slide"] = _expect_str(tbl["slide"], source_label, f"{prefix}.slide")
    if "early_security_init" in tbl:
        out["early_security_init"] = _expect_str(
            tbl["early_security_init"], source_label, f"{prefix}.early_security_init"
        )
    if "roots" in tbl:
        out["roots"] = _expect_str_list(tbl["roots"], source_label, f"{prefix}.roots")
    if "kernelcache_sha256" in tbl:
        kc_sha = _expect_str(
            tbl["kernelcache_sha256"], source_label, f"{prefix}.kernelcache_sha256"
        ).lower()
        if not HEX64_RE.fullmatch(kc_sha):
            raise SchemaError(
                f"{source_label}: '{prefix}.kernelcache_sha256' must be a 64-char hex SHA-256"
            )
        out["kernelcache_sha256"] = kc_sha
    if "extra_args" in tbl:
        out["extra_args"] = _expect_str_list(
            tbl["extra_args"], source_label, f"{prefix}.extra_args"
        )
    if "regression_policy" in tbl:
        rp = _expect_str(tbl["regression_policy"], source_label, f"{prefix}.regression_policy")
        if rp.startswith("device:"):
            _expect_rel_path(rp[len("device:"):], source_label, f"{prefix}.regression_policy")
        else:
            _expect_rel_path(rp, source_label, f"{prefix}.regression_policy")
        out["regression_policy"] = rp
    return out


def _validate_legacy_adapter_ipsw(tbl: Any, source_label: str, prefix: str) -> dict[str, Any]:
    _check_keys(
        tbl,
        {
            "url",
            "build",
            "product",
            "version",
            "device_class",
            "chip_id",
            "board_id",
            "kernelcache_sha256",
            "jobs",
        },
        set(),
        source_label,
        prefix,
    )
    out: dict[str, Any] = {}
    if "url" in tbl:
        url = _expect_str(tbl["url"], source_label, f"{prefix}.url")
        if not url.startswith(("http://", "https://")):
            _expect_rel_path(url, source_label, f"{prefix}.url")
        out["url"] = url
    for k in ("build", "product", "version", "device_class"):
        if k in tbl:
            out[k] = _expect_str(tbl[k], source_label, f"{prefix}.{k}")
    for k in ("chip_id", "board_id"):
        if k in tbl:
            iv = _expect_int(tbl[k], source_label, f"{prefix}.{k}")
            if iv < 0:
                raise SchemaError(f"{source_label}: '{prefix}.{k}' must be >= 0")
            out[k] = iv
    if "kernelcache_sha256" in tbl:
        kc_sha = _expect_str(
            tbl["kernelcache_sha256"], source_label, f"{prefix}.kernelcache_sha256"
        ).lower()
        if not HEX64_RE.fullmatch(kc_sha):
            raise SchemaError(
                f"{source_label}: '{prefix}.kernelcache_sha256' must be a 64-char hex SHA-256"
            )
        out["kernelcache_sha256"] = kc_sha
    if "jobs" in tbl:
        jobs = _expect_int(tbl["jobs"], source_label, f"{prefix}.jobs", positive=True)
        if jobs > 128:
            raise SchemaError(f"{source_label}: '{prefix}.jobs' must be in 1..128")
        out["jobs"] = jobs
    return out


def _validate_legacy_adapter(tbl: Any, source_label: str, prefix: str) -> dict[str, Any]:
    _check_keys(
        tbl,
        {
            "legacy_scripts_root",
            "script_overlays",
            "symlink_dir_contents",
            "device_symlink_dir_contents",
            "cow_dir_entries",
            "driver_patches",
            "symlink_maps",
            "xnu_work_rel",
            "device_dir_rel",
            "os_profile_rel",
            "bootstrap_command",
            "bootstrap_env",
            "bootstrap_required_outputs",
            "bootstrap_required_any_of",
            "pre_archive_scripts",
            "archives",
            "link_command",
            "raw_kernel_output",
            "prelink_enabled",
            "ipsw",
            "env",
        },
        set(),
        source_label,
        prefix,
    )
    out: dict[str, Any] = {}
    for k in (
        "legacy_scripts_root",
        "xnu_work_rel",
        "device_dir_rel",
        "os_profile_rel",
        "raw_kernel_output",
    ):
        if k in tbl:
            out[k] = _expect_rel_path(tbl[k], source_label, f"{prefix}.{k}")
    if "script_overlays" in tbl:
        out["script_overlays"] = _expect_str_list(
            tbl["script_overlays"], source_label, f"{prefix}.script_overlays", rel_paths=True
        )
    if "cow_dir_entries" in tbl:
        out["cow_dir_entries"] = _expect_str_list(
            tbl["cow_dir_entries"], source_label, f"{prefix}.cow_dir_entries", rel_paths=True
        )
    for map_key in ("symlink_dir_contents", "device_symlink_dir_contents", "driver_patches"):
        if map_key in tbl:
            raw_sdc = tbl[map_key]
            if not isinstance(raw_sdc, dict):
                raise SchemaError(f"{source_label}: '{prefix}.{map_key}' must be a table")
            sdc: dict[str, list[str]] = {}
            for dest_k, src_list in raw_sdc.items():
                dk = _expect_rel_path(dest_k, source_label, f"{prefix}.{map_key}")
                sdc[dk] = _expect_str_list(
                    src_list,
                    source_label,
                    f"{prefix}.{map_key}.{dk}",
                    rel_paths=True,
                )
            out[map_key] = sdc
    if "symlink_maps" in tbl:
        raw_sm = tbl["symlink_maps"]
        if not isinstance(raw_sm, dict):
            raise SchemaError(f"{source_label}: '{prefix}.symlink_maps' must be a table")
        sm: dict[str, str] = {}
        for dest_k, src_v in raw_sm.items():
            dk = _expect_rel_path(dest_k, source_label, f"{prefix}.symlink_maps")
            sm[dk] = _expect_rel_path(src_v, source_label, f"{prefix}.symlink_maps.{dk}")
        out["symlink_maps"] = sm
    if "bootstrap_command" in tbl:
        out["bootstrap_command"] = _expect_str_list(
            tbl["bootstrap_command"], source_label, f"{prefix}.bootstrap_command", non_empty=True
        )
    if "bootstrap_env" in tbl:
        b_env = _expect_str_map(
            tbl["bootstrap_env"], source_label, f"{prefix}.bootstrap_env"
        )
        _reject_secret_keys(b_env, source_label, f"{prefix}.bootstrap_env")
        out["bootstrap_env"] = b_env
    if "bootstrap_required_outputs" in tbl:
        out["bootstrap_required_outputs"] = _expect_str_list(
            tbl["bootstrap_required_outputs"],
            source_label,
            f"{prefix}.bootstrap_required_outputs",
            rel_paths=True,
        )
    if "bootstrap_required_any_of" in tbl:
        raw_groups = tbl["bootstrap_required_any_of"]
        if not isinstance(raw_groups, list):
            raise SchemaError(
                f"{source_label}: '{prefix}.bootstrap_required_any_of' must be a list of path lists"
            )
        groups: list[list[str]] = []
        for idx, grp in enumerate(raw_groups):
            groups.append(
                _expect_str_list(
                    grp,
                    source_label,
                    f"{prefix}.bootstrap_required_any_of[{idx}]",
                    non_empty=True,
                    rel_paths=True,
                )
            )
        out["bootstrap_required_any_of"] = groups
    if "pre_archive_scripts" in tbl:
        out["pre_archive_scripts"] = _expect_str_list(
            tbl["pre_archive_scripts"], source_label, f"{prefix}.pre_archive_scripts"
        )
    if "archives" in tbl:
        out["archives"] = _expect_str_list(
            tbl["archives"], source_label, f"{prefix}.archives"
        )
    if "link_command" in tbl:
        out["link_command"] = _expect_str_list(
            tbl["link_command"], source_label, f"{prefix}.link_command", non_empty=True
        )
    if "prelink_enabled" in tbl:
        out["prelink_enabled"] = _expect_bool(
            tbl["prelink_enabled"], source_label, f"{prefix}.prelink_enabled"
        )
    if "ipsw" in tbl:
        out["ipsw"] = _validate_legacy_adapter_ipsw(
            tbl["ipsw"], source_label, f"{prefix}.ipsw"
        )
    if "env" in tbl:
        env_map = _expect_str_map(tbl["env"], source_label, f"{prefix}.env")
        _reject_secret_keys(env_map, source_label, f"{prefix}.env")
        out["env"] = env_map
    return out


def _expect_schema_version(
    data: dict[str, Any], source_label: str, *, required: bool = True
) -> int:
    if "schema_version" not in data:
        if required:
            raise SchemaError(f"{source_label}: missing required key 'schema_version'")
        return 1
    ver = _expect_int(data["schema_version"], source_label, "schema_version")
    if ver != 1:
        raise SchemaError(
            f"{source_label}: unsupported schema_version {ver} (only version 1 is supported)"
        )
    return ver


def parse_canonical_variant_ref(ref: str, source_label: str, field: str) -> tuple[str, str]:
    """Parse '<ns>:<name>' strictly, rejecting unqualified or cross-device forms."""
    if not isinstance(ref, str) or not ref or ref != ref.strip():
        raise SchemaError(f"{source_label}: '{field}' must be a clean non-empty string")
    parts = ref.split(":")
    if len(parts) == 3 and parts[0] == "device":
        raise VariantError(
            f"{source_label}: '{field}' cross-device reference '{ref}' is forbidden"
        )
    if len(parts) != 2:
        raise VariantError(
            f"{source_label}: '{field}' must use explicit '<namespace>:<name>' syntax "
            f"(namespaces: {', '.join(VALID_NAMESPACES)}), got '{ref}'"
        )
    ns, name = parts
    if ns not in VALID_NAMESPACES:
        if "/" in ns or IDENT_RE.match(ns):
            raise VariantError(
                f"{source_label}: '{field}' invalid or cross-device namespace '{ns}' in '{ref}' "
                f"(allowed namespaces: {', '.join(VALID_NAMESPACES)})"
            )
        raise VariantError(
            f"{source_label}: '{field}' invalid namespace '{ns}' in '{ref}'"
        )
    if not IDENT_RE.match(name):
        raise SchemaError(
            f"{source_label}: '{field}' variant name '{name}' must match [a-z0-9_]+"
        )
    return ns, name


def validate_capabilities(data: dict[str, Any], source_label: str) -> dict[str, Any]:
    _check_keys(data, {"schema_version", "capabilities"}, {"schema_version", "capabilities"}, source_label)
    _expect_schema_version(data, source_label)
    caps = data["capabilities"]
    _check_keys(caps, {"kernel", "release", "variants"}, {"kernel", "release", "variants"}, source_label, "capabilities")

    kernel = caps["kernel"]
    _check_keys(
        kernel,
        {"allowed_configurations", "known_configurations", "required_tools", "required_tools_by_os"},
        {"allowed_configurations", "known_configurations"},
        source_label,
        "capabilities.kernel",
    )
    allowed_cfgs = _expect_str_list(kernel["allowed_configurations"], source_label, "capabilities.kernel.allowed_configurations", non_empty=True)
    known_cfgs = _expect_str_list(kernel["known_configurations"], source_label, "capabilities.kernel.known_configurations", non_empty=True)
    for cfg in allowed_cfgs:
        if cfg not in known_cfgs:
            raise SchemaError(
                f"{source_label}: allowed configuration '{cfg}' must appear in known_configurations"
            )
    required_tools = (
        _expect_str_list(kernel["required_tools"], source_label, "capabilities.kernel.required_tools")
        if "required_tools" in kernel
        else []
    )
    required_tools_by_os: dict[str, list[str]] = {}
    if "required_tools_by_os" in kernel:
        raw_by_os = kernel["required_tools_by_os"]
        if not isinstance(raw_by_os, dict):
            raise SchemaError(f"{source_label}: 'capabilities.kernel.required_tools_by_os' must be a table")
        for os_key, tools in raw_by_os.items():
            ok = _expect_ident(os_key, source_label, f"capabilities.kernel.required_tools_by_os.{os_key}")
            required_tools_by_os[ok] = _expect_str_list(
                tools, source_label, f"capabilities.kernel.required_tools_by_os.{ok}"
            )

    release = caps["release"]
    _check_keys(
        release,
        {"disallowed_namespaces", "disallowed_variants"},
        {"disallowed_namespaces", "disallowed_variants"},
        source_label,
        "capabilities.release",
    )
    disallowed_ns = _expect_str_list(release["disallowed_namespaces"], source_label, "capabilities.release.disallowed_namespaces")
    for ns in disallowed_ns:
        if ns not in VALID_NAMESPACES:
            raise SchemaError(f"{source_label}: invalid namespace '{ns}' in disallowed_namespaces")
    disallowed_vars = _expect_str_list(release["disallowed_variants"], source_label, "capabilities.release.disallowed_variants")
    for ref in disallowed_vars:
        parse_canonical_variant_ref(ref, source_label, "capabilities.release.disallowed_variants")

    variants = caps["variants"]
    _check_keys(
        variants,
        {"forbidden_sections", "forbidden_fields"},
        {"forbidden_sections", "forbidden_fields"},
        source_label,
        "capabilities.variants",
    )
    forbidden_sections = _expect_str_list(variants["forbidden_sections"], source_label, "capabilities.variants.forbidden_sections")
    forbidden_fields = _expect_str_list(variants["forbidden_fields"], source_label, "capabilities.variants.forbidden_fields")

    return {
        "schema_version": 1,
        "kernel": {
            "allowed_configurations": allowed_cfgs,
            "known_configurations": known_cfgs,
            "required_tools": required_tools,
            "required_tools_by_os": required_tools_by_os,
        },
        "release": {
            "disallowed_namespaces": disallowed_ns,
            "disallowed_variants": disallowed_vars,
        },
        "variants": {
            "forbidden_sections": forbidden_sections,
            "forbidden_fields": forbidden_fields,
        },
    }


def validate_device(
    data: dict[str, Any],
    source_label: str,
    *,
    expected_vendor: str,
    expected_codename: str,
) -> dict[str, Any]:
    _check_keys(
        data,
        {"schema_version", "device", "hardware", "components", "provenance"},
        {"schema_version", "device"},
        source_label,
    )
    _expect_schema_version(data, source_label)

    dev = data["device"]
    _check_keys(
        dev,
        {"codename", "vendor", "soc", "arch", "page_size", "platform_path", "display_name"},
        {"codename", "vendor", "soc", "arch"},
        source_label,
        "device",
    )
    codename = _expect_ident(dev["codename"], source_label, "device.codename")
    vendor = _expect_ident(dev["vendor"], source_label, "device.vendor")
    if codename != expected_codename:
        raise SchemaError(
            f"{source_label}: device.codename '{codename}' does not match directory '{expected_codename}'"
        )
    if vendor != expected_vendor:
        raise SchemaError(
            f"{source_label}: device.vendor '{vendor}' does not match directory '{expected_vendor}'"
        )
    soc = _expect_str(dev["soc"], source_label, "device.soc")
    arch = _expect_str(dev["arch"], source_label, "device.arch")
    page_size = _expect_int(dev["page_size"], source_label, "device.page_size", positive=True) if "page_size" in dev else None
    platform_path = _expect_rel_path(dev["platform_path"], source_label, "device.platform_path") if "platform_path" in dev else None
    display_name = _expect_str(dev["display_name"], source_label, "device.display_name") if "display_name" in dev else codename

    hw_out: dict[str, Any] = {}
    if "hardware" in data:
        hw = data["hardware"]
        _check_keys(
            hw,
            {
                "min_cpu_freq_khz",
                "max_cpu_freq_khz",
                "thermal_limits",
                "dts_entry",
                "dts_include_dirs",
                "adt_generator",
                "adt_inputs",
                "constraints",
            },
            set(),
            source_label,
            "hardware",
        )
        if "min_cpu_freq_khz" in hw:
            hw_out["min_cpu_freq_khz"] = _expect_int(hw["min_cpu_freq_khz"], source_label, "hardware.min_cpu_freq_khz", positive=True)
        if "max_cpu_freq_khz" in hw:
            hw_out["max_cpu_freq_khz"] = _expect_int(hw["max_cpu_freq_khz"], source_label, "hardware.max_cpu_freq_khz", positive=True)
        if (
            "min_cpu_freq_khz" in hw_out
            and "max_cpu_freq_khz" in hw_out
            and hw_out["min_cpu_freq_khz"] > hw_out["max_cpu_freq_khz"]
        ):
            raise SchemaError(f"{source_label}: hardware.min_cpu_freq_khz exceeds max_cpu_freq_khz")
        if "thermal_limits" in hw:
            hw_out["thermal_limits"] = _expect_scalar_map(hw["thermal_limits"], source_label, "hardware.thermal_limits", allow_float=True, allow_bool=False)
        if "dts_entry" in hw:
            hw_out["dts_entry"] = _expect_rel_path(hw["dts_entry"], source_label, "hardware.dts_entry")
        if "dts_include_dirs" in hw:
            hw_out["dts_include_dirs"] = _expect_str_list(hw["dts_include_dirs"], source_label, "hardware.dts_include_dirs", rel_paths=True)
        if "adt_generator" in hw:
            hw_out["adt_generator"] = _expect_tool_spec(hw["adt_generator"], source_label, "hardware.adt_generator")
        if "adt_inputs" in hw:
            hw_out["adt_inputs"] = _expect_str_list(hw["adt_inputs"], source_label, "hardware.adt_inputs")
        if "constraints" in hw:
            hw_out["constraints"] = _expect_scalar_map(hw["constraints"], source_label, "hardware.constraints", allow_float=True)

    comp_out: dict[str, list[str]] = {"board": [], "platform": []}
    if "components" in data:
        comp = data["components"]
        _check_keys(comp, {"board", "platform"}, set(), source_label, "components")
        if "board" in comp:
            comp_out["board"] = _expect_str_list(comp["board"], source_label, "components.board")
        if "platform" in comp:
            comp_out["platform"] = _expect_str_list(comp["platform"], source_label, "components.platform")

    prov_out: dict[str, str] = {}
    if "provenance" in data:
        prov = data["provenance"]
        _check_keys(prov, {"license_status", "upstream_origin", "notes"}, set(), source_label, "provenance")
        for key in ("license_status", "upstream_origin", "notes"):
            if key in prov:
                prov_out[key] = _expect_str(prov[key], source_label, f"provenance.{key}")

    return {
        "schema_version": 1,
        "device": {
            "codename": codename,
            "vendor": vendor,
            "soc": soc,
            "arch": arch,
            "page_size": page_size,
            "platform_path": platform_path,
            "display_name": display_name,
        },
        "hardware": hw_out,
        "components": comp_out,
        "provenance": prov_out,
    }


def _validate_patch_series_list(
    val: Any, source_label: str, field: str
) -> list[dict[str, str]]:
    if not isinstance(val, list):
        raise SchemaError(f"{source_label}: '{field}' must be a list of tables")
    out: list[dict[str, str]] = []
    for idx, item in enumerate(val):
        prefix = f"{field}[{idx}]"
        _check_keys(item, {"scope", "path"}, {"scope", "path"}, source_label, prefix)
        scope = _expect_str(item["scope"], source_label, f"{prefix}.scope")
        if scope not in VALID_PATCH_SCOPES:
            raise SchemaError(
                f"{source_label}: '{prefix}.scope' must be one of {list(VALID_PATCH_SCOPES)}"
            )
        path = _expect_rel_path(item["path"], source_label, f"{prefix}.path")
        out.append({"scope": scope, "path": path})
    return out


_RAM_LABEL_RE = re.compile(r"^[1-9][0-9]*(?:gb)?$", re.IGNORECASE)


def _expect_package_nested_table(
    tbl: Any, source_label: str, prefix: str
) -> dict[str, Any]:
    """Validate nested [package.runtime] / [package.install] tables with strict scalar/list/table types."""
    if not isinstance(tbl, dict):
        raise SchemaError(f"{source_label}: '{prefix}' must be a table")
    _reject_secret_keys(tbl, source_label, prefix)
    out: dict[str, Any] = {}
    for k, v in tbl.items():
        if not isinstance(k, str) or not k or k != k.strip():
            raise SchemaError(f"{source_label}: '{prefix}' keys must be non-empty clean strings")
        if isinstance(v, (bool, int)):
            out[k] = v
        elif isinstance(v, str):
            out[k] = _expect_str(v, source_label, f"{prefix}.{k}", non_empty=False)
        elif isinstance(v, list):
            out[k] = _expect_str_list(v, source_label, f"{prefix}.{k}")
        elif isinstance(v, dict):
            out[k] = _expect_package_nested_table(v, source_label, f"{prefix}.{k}")
        else:
            raise SchemaError(f"{source_label}: '{prefix}.{k}' has unsupported value type")
    return out


def _validate_package(tbl: Any, source_label: str, prefix: str) -> dict[str, Any]:
    _check_keys(
        tbl,
        {
            "tool_entry",
            "legacy_root",
            "device_dir_rel",
            "os_arg",
            "os_profile_rel",
            "gpu_backend",
            "default_ram",
            "allowed_ram_targets",
            "ram_define_key",
            "ram_define_format",
            "data_gib_env",
            "default_data_gib",
            "volume_uuid_var",
            "data_seed_tool",
            "skip_setup",
            "auto_login",
            "skip_extract",
            "allow_missing_firmware",
            "extract_files_script",
            "pre_extract_scripts",
            "uefi_repo",
            "uefi_submodules",
            "edk2_repo",
            "edk2_submodules",
            "nativemetal_repo",
            "cow_dirs",
            "local_modules",
            "symlink_maps",
            "device_symlink_dir_contents",
            "volume",
            "size_mib",
            "max_image_bytes",
            "ramdisk_max_bytes",
            "ramdisk_compression",
            "embed_ramdisk_in_kernel",
            "header_version",
            "uefi_dsc",
            "uefi_config",
            "uefi_fd_template",
            "uefi_target",
            "uefi_defines",
            "firmware_preflight",
            "firmware_patches",
            "firmware_packages",
            "runtime",
            "install",
            "boot_menu_timeout",
            "boot_menu_theme",
            "extra_env",
            "required_tools",
        },
        set(),
        source_label,
        prefix,
    )
    out: dict[str, Any] = {}
    for k in (
        "tool_entry",
        "legacy_root",
        "device_dir_rel",
        "os_profile_rel",
        "data_seed_tool",
        "uefi_repo",
        "edk2_repo",
        "nativemetal_repo",
        "uefi_dsc",
    ):
        if k in tbl:
            out[k] = _expect_rel_path(tbl[k], source_label, f"{prefix}.{k}")

    for k in (
        "os_arg",
        "ram_define_key",
        "ram_define_format",
        "data_gib_env",
        "volume_uuid_var",
        "volume",
        "uefi_config",
        "uefi_fd_template",
    ):
        if k in tbl:
            out[k] = _expect_str(tbl[k], source_label, f"{prefix}.{k}")

    if "gpu_backend" in tbl:
        gb = _expect_str(tbl["gpu_backend"], source_label, f"{prefix}.gpu_backend").lower()
        if gb not in ("native", "m2v"):
            raise SchemaError(f"{source_label}: '{prefix}.gpu_backend' must be 'native' or 'm2v'")
        out["gpu_backend"] = gb

    if "boot_menu_timeout" in tbl:
        bmt = _expect_int(tbl["boot_menu_timeout"], source_label, f"{prefix}.boot_menu_timeout")
        if bmt < 0:
            raise SchemaError(f"{source_label}: '{prefix}.boot_menu_timeout' must be >= 0")
        out["boot_menu_timeout"] = bmt

    if "boot_menu_theme" in tbl:
        btheme = _expect_str(tbl["boot_menu_theme"], source_label, f"{prefix}.boot_menu_theme").lower()
        if btheme not in ("default", "oc-like", "grub"):
            raise SchemaError(
                f"{source_label}: '{prefix}.boot_menu_theme' must be 'default', 'oc-like', or 'grub'"
            )
        out["boot_menu_theme"] = btheme

    if "default_ram" in tbl:
        dr = _expect_str(tbl["default_ram"], source_label, f"{prefix}.default_ram").lower()
        if dr != "all" and not _RAM_LABEL_RE.fullmatch(dr):
            raise SchemaError(
                f"{source_label}: '{prefix}.default_ram' must be '<N>gb', '<N>', or 'all', got '{dr}'"
            )
        out["default_ram"] = dr

    if "allowed_ram_targets" in tbl:
        raw_rams = _expect_str_list(
            tbl["allowed_ram_targets"], source_label, f"{prefix}.allowed_ram_targets", non_empty=True
        )
        norm_rams: list[str] = []
        for idx, rval in enumerate(raw_rams):
            rl = rval.lower()
            if not _RAM_LABEL_RE.fullmatch(rl):
                raise SchemaError(
                    f"{source_label}: '{prefix}.allowed_ram_targets[{idx}]' must be '<N>gb' or '<N>', got '{rval}'"
                )
            norm_rams.append(rl if rl.endswith("gb") else f"{rl}gb")
        out["allowed_ram_targets"] = norm_rams

    for k in ("default_data_gib", "size_mib", "max_image_bytes", "ramdisk_max_bytes"):
        if k in tbl:
            out[k] = _expect_int(tbl[k], source_label, f"{prefix}.{k}", positive=True)

    if "header_version" in tbl:
        hv = _expect_int(tbl["header_version"], source_label, f"{prefix}.header_version")
        if hv < 0 or hv > 4:
            raise SchemaError(f"{source_label}: '{prefix}.header_version' must be in 0..4")
        out["header_version"] = hv

    if "ramdisk_compression" in tbl:
        rc = _expect_str(tbl["ramdisk_compression"], source_label, f"{prefix}.ramdisk_compression")
        if rc not in ("none", "uefi-chunks"):
            raise SchemaError(
                f"{source_label}: '{prefix}.ramdisk_compression' must be 'none' or 'uefi-chunks'"
            )
        out["ramdisk_compression"] = rc

    if "uefi_target" in tbl:
        ut = _expect_str(tbl["uefi_target"], source_label, f"{prefix}.uefi_target").upper()
        if ut not in ("DEBUG", "RELEASE"):
            raise SchemaError(f"{source_label}: '{prefix}.uefi_target' must be 'DEBUG' or 'RELEASE'")
        out["uefi_target"] = ut

    for k in ("skip_setup", "auto_login", "skip_extract", "allow_missing_firmware", "embed_ramdisk_in_kernel"):
        if k in tbl:
            out[k] = _expect_bool(tbl[k], source_label, f"{prefix}.{k}")

    if "extract_files_script" in tbl:
        efs = _expect_str(tbl["extract_files_script"], source_label, f"{prefix}.extract_files_script")
        if efs.startswith("device:"):
            _expect_rel_path(efs[len("device:"):], source_label, f"{prefix}.extract_files_script")
        else:
            _expect_rel_path(efs, source_label, f"{prefix}.extract_files_script")
        out["extract_files_script"] = efs

    for k in ("pre_extract_scripts", "firmware_preflight", "firmware_packages", "required_tools"):
        if k in tbl:
            out[k] = _expect_str_list(tbl[k], source_label, f"{prefix}.{k}")

    for k in ("firmware_patches", "cow_dirs"):
        if k in tbl:
            out[k] = _expect_str_list(tbl[k], source_label, f"{prefix}.{k}", rel_paths=True)

    for map_k in ("uefi_submodules", "edk2_submodules", "symlink_maps"):
        if map_k in tbl:
            raw_map = tbl[map_k]
            if not isinstance(raw_map, dict):
                raise SchemaError(f"{source_label}: '{prefix}.{map_k}' must be a table")
            clean_map: dict[str, str] = {}
            for dk, sv in raw_map.items():
                clean_k = _expect_rel_path(dk, source_label, f"{prefix}.{map_k}")
                clean_v = _expect_rel_path(sv, source_label, f"{prefix}.{map_k}.{clean_k}")
                clean_map[clean_k] = clean_v
            out[map_k] = clean_map

    if "local_modules" in tbl:
        raw_lm = tbl["local_modules"]
        if not isinstance(raw_lm, dict):
            raise SchemaError(f"{source_label}: '{prefix}.local_modules' must be a table")
        lm_out: dict[str, str] = {}
        for mod_key, ws_rel in raw_lm.items():
            mk = _expect_str(mod_key, source_label, f"{prefix}.local_modules")
            if not re.fullmatch(r"[a-z]+:[A-Za-z0-9_.-]+", mk):
                raise SchemaError(
                    f"{source_label}: '{prefix}.local_modules.{mk}' key must be '<kind>:<name>'"
                )
            lm_out[mk] = _expect_rel_path(ws_rel, source_label, f"{prefix}.local_modules.{mk}")
        out["local_modules"] = lm_out

    if "device_symlink_dir_contents" in tbl:
        raw_sdc = tbl["device_symlink_dir_contents"]
        if not isinstance(raw_sdc, dict):
            raise SchemaError(f"{source_label}: '{prefix}.device_symlink_dir_contents' must be a table")
        sdc: dict[str, list[str]] = {}
        for dest_k, src_list in raw_sdc.items():
            dk = _expect_rel_path(dest_k, source_label, f"{prefix}.device_symlink_dir_contents")
            sdc[dk] = _expect_str_list(
                src_list, source_label, f"{prefix}.device_symlink_dir_contents.{dk}", rel_paths=True
            )
        out["device_symlink_dir_contents"] = sdc

    if "uefi_defines" in tbl:
        defs = _expect_scalar_map(tbl["uefi_defines"], source_label, f"{prefix}.uefi_defines")
        _reject_secret_keys(defs, source_label, f"{prefix}.uefi_defines")
        out["uefi_defines"] = defs

    if "extra_env" in tbl:
        env_map = _expect_str_map(tbl["extra_env"], source_label, f"{prefix}.extra_env")
        _reject_secret_keys(env_map, source_label, f"{prefix}.extra_env")
        out["extra_env"] = env_map

    for nested_k in ("runtime", "install"):
        if nested_k in tbl:
            out[nested_k] = _expect_package_nested_table(
                tbl[nested_k], source_label, f"{prefix}.{nested_k}"
            )

    return out


_VROOT_OBJECT_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def _validate_userdata(tbl: Any, source_label: str, prefix: str) -> dict[str, Any]:
    _check_keys(
        tbl,
        {
            "tool_entry",
            "legacy_root",
            "device_dir_rel",
            "os_arg",
            "os_profile_rel",
            "default_partition_gib",
            "reserve_mib",
            "guard_blocks",
            "compress",
            "objects",
            "local_modules",
            "symlink_maps",
            "cow_dirs",
            "device_symlink_dir_contents",
            "extra_env",
            "required_tools",
        },
        set(),
        source_label,
        prefix,
    )
    _reject_secret_keys(tbl, source_label, prefix)
    out: dict[str, Any] = {}
    for k in ("tool_entry", "legacy_root", "device_dir_rel", "os_profile_rel"):
        if k in tbl:
            out[k] = _expect_rel_path(tbl[k], source_label, f"{prefix}.{k}")
    if "os_arg" in tbl:
        out["os_arg"] = _expect_str(tbl["os_arg"], source_label, f"{prefix}.os_arg")
    for k in ("default_partition_gib", "reserve_mib", "guard_blocks"):
        if k in tbl:
            out[k] = _expect_int(tbl[k], source_label, f"{prefix}.{k}", positive=True)
    if "compress" in tbl:
        out["compress"] = _expect_bool(tbl["compress"], source_label, f"{prefix}.compress")
    if "objects" in tbl:
        raw_objs = tbl["objects"]
        if not isinstance(raw_objs, list):
            raise SchemaError(f"{source_label}: '{prefix}.objects' must be a list of tables")
        if len(raw_objs) > 4:
            raise SchemaError(f"{source_label}: '{prefix}.objects' supports at most 4 entries")
        seen_names: set[str] = set()
        objs_out: list[dict[str, str]] = []
        for idx, entry in enumerate(raw_objs):
            ep = f"{prefix}.objects[{idx}]"
            _check_keys(
                entry,
                {"name", "ipsw_member", "manifest_header_rel"},
                {"name", "ipsw_member", "manifest_header_rel"},
                source_label,
                ep,
            )
            name = _expect_str(entry["name"], source_label, f"{ep}.name")
            if len(name.encode("utf-8")) > 31 or not _VROOT_OBJECT_NAME_RE.fullmatch(name):
                raise SchemaError(
                    f"{source_label}: '{ep}.name' must match [A-Za-z0-9_.-]+ and fit in 31 bytes, got '{name}'"
                )
            if name in seen_names:
                raise SchemaError(f"{source_label}: duplicate userdata object name '{name}'")
            seen_names.add(name)
            ipsw_member = _expect_str(entry["ipsw_member"], source_label, f"{ep}.ipsw_member")
            manifest_header_rel = _expect_rel_path(
                entry["manifest_header_rel"], source_label, f"{ep}.manifest_header_rel"
            )
            objs_out.append(
                {
                    "name": name,
                    "ipsw_member": ipsw_member,
                    "manifest_header_rel": manifest_header_rel,
                }
            )
        out["objects"] = objs_out
    if "local_modules" in tbl:
        raw_lm = tbl["local_modules"]
        if not isinstance(raw_lm, dict):
            raise SchemaError(f"{source_label}: '{prefix}.local_modules' must be a table")
        lm_out: dict[str, str] = {}
        for mod_key, ws_rel in raw_lm.items():
            mk = _expect_str(mod_key, source_label, f"{prefix}.local_modules")
            if not re.fullmatch(r"[a-z]+:[A-Za-z0-9_.-]+", mk):
                raise SchemaError(
                    f"{source_label}: '{prefix}.local_modules.{mk}' key must be '<kind>:<name>'"
                )
            lm_out[mk] = _expect_rel_path(ws_rel, source_label, f"{prefix}.local_modules.{mk}")
        out["local_modules"] = lm_out
    if "symlink_maps" in tbl:
        raw_sm = tbl["symlink_maps"]
        if not isinstance(raw_sm, dict):
            raise SchemaError(f"{source_label}: '{prefix}.symlink_maps' must be a table")
        sm_out: dict[str, str] = {}
        for dk, sv in raw_sm.items():
            ck = _expect_rel_path(dk, source_label, f"{prefix}.symlink_maps")
            sm_out[ck] = _expect_rel_path(sv, source_label, f"{prefix}.symlink_maps.{ck}")
        out["symlink_maps"] = sm_out
    if "cow_dirs" in tbl:
        out["cow_dirs"] = _expect_str_list(
            tbl["cow_dirs"], source_label, f"{prefix}.cow_dirs", rel_paths=True
        )
    if "device_symlink_dir_contents" in tbl:
        raw_sdc = tbl["device_symlink_dir_contents"]
        if not isinstance(raw_sdc, dict):
            raise SchemaError(
                f"{source_label}: '{prefix}.device_symlink_dir_contents' must be a table"
            )
        sdc_out: dict[str, list[str]] = {}
        for dest_k, src_list in raw_sdc.items():
            dk = _expect_rel_path(dest_k, source_label, f"{prefix}.device_symlink_dir_contents")
            sdc_out[dk] = _expect_str_list(
                src_list,
                source_label,
                f"{prefix}.device_symlink_dir_contents.{dk}",
                rel_paths=True,
            )
        out["device_symlink_dir_contents"] = sdc_out
    if "extra_env" in tbl:
        env_map = _expect_str_map(tbl["extra_env"], source_label, f"{prefix}.extra_env")
        _reject_secret_keys(env_map, source_label, f"{prefix}.extra_env")
        out["extra_env"] = env_map
    if "required_tools" in tbl:
        out["required_tools"] = _expect_str_list(
            tbl["required_tools"], source_label, f"{prefix}.required_tools"
        )
    return out


def _validate_usb_debug(tbl: Any, source_label: str, prefix: str) -> dict[str, Any]:
    _check_keys(
        tbl,
        {
            "default_enabled",
            "src_rel",
            "include_rel",
            "patches",
            "tree_patches",
            "extra_cflags",
            "archive_script",
            "glue_source",
            "compile_record_rel",
            "archive_output",
            "boot_arg_remove",
            "boot_arg_add",
            "max_cmdline_bytes",
        },
        set(),
        source_label,
        prefix,
    )
    _reject_secret_keys(tbl, source_label, prefix)
    out: dict[str, Any] = {}
    if "default_enabled" in tbl:
        out["default_enabled"] = _expect_bool(
            tbl["default_enabled"], source_label, f"{prefix}.default_enabled"
        )
    for k in (
        "src_rel",
        "include_rel",
        "archive_script",
        "glue_source",
        "compile_record_rel",
        "archive_output",
    ):
        if k in tbl:
            out[k] = _expect_rel_path(tbl[k], source_label, f"{prefix}.{k}")
    if "patches" in tbl:
        out["patches"] = _expect_str_list(
            tbl["patches"], source_label, f"{prefix}.patches", rel_paths=True
        )
    if "tree_patches" in tbl:
        raw_tp = tbl["tree_patches"]
        if not isinstance(raw_tp, dict):
            raise SchemaError(f"{source_label}: '{prefix}.tree_patches' must be a table")
        tp_out: dict[str, list[str]] = {}
        for dest_k, patch_list in raw_tp.items():
            dk = _expect_rel_path(dest_k, source_label, f"{prefix}.tree_patches")
            tp_out[dk] = _expect_str_list(
                patch_list, source_label, f"{prefix}.tree_patches.{dk}", rel_paths=True
            )
        out["tree_patches"] = tp_out
    for k in ("extra_cflags", "boot_arg_remove", "boot_arg_add"):
        if k in tbl:
            out[k] = _expect_str_list(tbl[k], source_label, f"{prefix}.{k}")
    if "max_cmdline_bytes" in tbl:
        out["max_cmdline_bytes"] = _expect_int(
            tbl["max_cmdline_bytes"], source_label, f"{prefix}.max_cmdline_bytes", positive=True
        )
    return out


def validate_board_config(data: dict[str, Any], source_label: str) -> dict[str, Any]:
    _check_keys(
        data,
        {
            "schema_version",
            "board",
            "kernel",
            "dtb",
            "components",
            "prelink",
            "package",
            "userdata",
            "usb_debug",
            "vars",
        },
        {"schema_version", "board"},
        source_label,
    )
    _expect_schema_version(data, source_label)

    board = data["board"]
    _check_keys(
        board,
        {
            "boot_chain",
            "image_format",
            "alignment_bytes",
            "boot_args",
            "text_fixups",
            "defconfig",
            "config_fragments",
            "partition_layout",
        },
        set(),
        source_label,
        "board",
    )
    board_out: dict[str, Any] = {
        "boot_chain": _expect_str(board["boot_chain"], source_label, "board.boot_chain") if "boot_chain" in board else None,
        "image_format": _expect_str(board["image_format"], source_label, "board.image_format") if "image_format" in board else None,
        "alignment_bytes": _expect_int(board["alignment_bytes"], source_label, "board.alignment_bytes", positive=True) if "alignment_bytes" in board else None,
        "boot_args": _expect_str_list(board["boot_args"], source_label, "board.boot_args") if "boot_args" in board else [],
        "text_fixups": _expect_text_fixups(board["text_fixups"], source_label, "board.text_fixups") if "text_fixups" in board else [],
        "defconfig": _expect_str(board["defconfig"], source_label, "board.defconfig") if "defconfig" in board else None,
        "config_fragments": _expect_str_list(board["config_fragments"], source_label, "board.config_fragments", rel_paths=True) if "config_fragments" in board else [],
        "partition_layout": _expect_scalar_map(board["partition_layout"], source_label, "board.partition_layout", allow_bool=False) if "partition_layout" in board else {},
    }

    kernel_out: dict[str, Any] = {
        "source_path": None,
        "configuration": None,
        "make_args": [],
        "extra_cflags": [],
        "arm64_link_addr": None,
        "arm64_plkseg_addr": None,
        "large_memory_define": None,
        "driverkit_tag": None,
        "trustcache_tag": None,
        "target_arch": None,
        "build_entry": None,
        "required_tools": None,
        "legacy_adapter": {},
    }
    if "kernel" in data:
        k = data["kernel"]
        _check_keys(
            k,
            {
                "source_path",
                "configuration",
                "make_args",
                "extra_cflags",
                "arm64_link_addr",
                "arm64_plkseg_addr",
                "large_memory_define",
                "driverkit_tag",
                "trustcache_tag",
                "target_arch",
                "build_entry",
                "required_tools",
                "legacy_adapter",
            },
            set(),
            source_label,
            "kernel",
        )
        if "source_path" in k:
            kernel_out["source_path"] = _expect_rel_path(k["source_path"], source_label, "kernel.source_path")
        if "configuration" in k:
            kernel_out["configuration"] = _expect_str(k["configuration"], source_label, "kernel.configuration")
        if "make_args" in k:
            kernel_out["make_args"] = _expect_str_list(k["make_args"], source_label, "kernel.make_args")
        if "extra_cflags" in k:
            kernel_out["extra_cflags"] = _expect_str_list(k["extra_cflags"], source_label, "kernel.extra_cflags")
        if "arm64_link_addr" in k:
            kernel_out["arm64_link_addr"] = _expect_str(k["arm64_link_addr"], source_label, "kernel.arm64_link_addr")
        if "arm64_plkseg_addr" in k:
            kernel_out["arm64_plkseg_addr"] = _expect_str(k["arm64_plkseg_addr"], source_label, "kernel.arm64_plkseg_addr")
        if "large_memory_define" in k:
            kernel_out["large_memory_define"] = _expect_str(k["large_memory_define"], source_label, "kernel.large_memory_define")
        if "driverkit_tag" in k:
            kernel_out["driverkit_tag"] = _expect_str(k["driverkit_tag"], source_label, "kernel.driverkit_tag")
        if "trustcache_tag" in k:
            kernel_out["trustcache_tag"] = _expect_str(k["trustcache_tag"], source_label, "kernel.trustcache_tag")
        if "target_arch" in k:
            kernel_out["target_arch"] = _expect_str(k["target_arch"], source_label, "kernel.target_arch")
        if "build_entry" in k:
            kernel_out["build_entry"] = _expect_rel_path(k["build_entry"], source_label, "kernel.build_entry")
        if "required_tools" in k:
            kernel_out["required_tools"] = _expect_str_list(k["required_tools"], source_label, "kernel.required_tools")
        if "legacy_adapter" in k:
            kernel_out["legacy_adapter"] = _validate_legacy_adapter(
                k["legacy_adapter"], source_label, "kernel.legacy_adapter"
            )

    dtb_out: dict[str, Any] = {
        "dts": None,
        "include_dirs": [],
        "adt_tool": None,
        "adt_pipeline": None,
        "adt_config": None,
        "adt_args": [],
        "required_inputs": [],
        "normalizations": [],
    }
    if "dtb" in data:
        d = data["dtb"]
        _check_keys(
            d,
            {
                "dts",
                "include_dirs",
                "adt_tool",
                "adt_pipeline",
                "adt_config",
                "adt_args",
                "required_inputs",
                "normalizations",
            },
            set(),
            source_label,
            "dtb",
        )
        if "dts" in d:
            dtb_out["dts"] = _expect_rel_path(d["dts"], source_label, "dtb.dts")
        if "include_dirs" in d:
            dtb_out["include_dirs"] = _expect_str_list(d["include_dirs"], source_label, "dtb.include_dirs", rel_paths=True)
        if "adt_tool" in d:
            dtb_out["adt_tool"] = _expect_tool_spec(d["adt_tool"], source_label, "dtb.adt_tool")
        if "adt_pipeline" in d:
            dtb_out["adt_pipeline"] = _expect_rel_path(d["adt_pipeline"], source_label, "dtb.adt_pipeline")
        if "adt_config" in d:
            dtb_out["adt_config"] = _expect_rel_path(d["adt_config"], source_label, "dtb.adt_config")
        if "adt_args" in d:
            dtb_out["adt_args"] = _expect_str_list(d["adt_args"], source_label, "dtb.adt_args")
        if "required_inputs" in d:
            dtb_out["required_inputs"] = _expect_str_list(d["required_inputs"], source_label, "dtb.required_inputs")
        if "normalizations" in d:
            dtb_out["normalizations"] = _expect_str_list(d["normalizations"], source_label, "dtb.normalizations")

    embedded_components: dict[str, str] = {}
    if "components" in data:
        c = data["components"]
        _check_keys(c, {"embedded_components"}, set(), source_label, "components")
        if "embedded_components" in c:
            embedded_components = _expect_str_map(c["embedded_components"], source_label, "components.embedded_components")

    prelink_out = _validate_prelink(data["prelink"], source_label, "prelink") if "prelink" in data else {}
    package_out = _validate_package(data["package"], source_label, "package") if "package" in data else {}
    userdata_out = _validate_userdata(data["userdata"], source_label, "userdata") if "userdata" in data else {}
    usb_debug_out = _validate_usb_debug(data["usb_debug"], source_label, "usb_debug") if "usb_debug" in data else {}
    vars_out = _expect_scalar_map(data["vars"], source_label, "vars", forbid_reserved_vars=True) if "vars" in data else {}

    return {
        "schema_version": 1,
        "board": board_out,
        "kernel": kernel_out,
        "dtb": dtb_out,
        "embedded_components": embedded_components,
        "prelink": prelink_out,
        "package": package_out,
        "userdata": userdata_out,
        "usb_debug": usb_debug_out,
        "vars": vars_out,
    }


def _validate_release_override(
    tbl: dict[str, Any], source_label: str, prefix: str
) -> dict[str, Any]:
    _check_keys(
        tbl,
        {
            "defconfig",
            "config_fragments",
            "components",
            "embedded_components",
            "archive_order",
            "boot_args",
            "text_fixups",
            "make_args",
            "extra_cflags",
            "arm64_link_addr",
            "arm64_plkseg_addr",
            "large_memory_define",
            "driverkit_tag",
            "trustcache_tag",
            "kernel_configuration",
            "patch_series",
            "soc_patch_series",
            "os_patch_series",
            "patch_series_list",
            "dts",
            "include_dirs",
            "adt_tool",
            "adt_pipeline",
            "adt_config",
            "adt_args",
            "required_inputs",
            "normalizations",
            "required_tools",
            "build_entry",
            "legacy_adapter",
            "prelink",
            "package",
            "userdata",
            "usb_debug",
            "baseline",
            "vars",
        },
        set(),
        source_label,
        prefix,
    )
    out: dict[str, Any] = {}
    if "defconfig" in tbl:
        out["defconfig"] = _expect_str(tbl["defconfig"], source_label, f"{prefix}.defconfig")
    if "config_fragments" in tbl:
        out["config_fragments"] = _expect_str_list(tbl["config_fragments"], source_label, f"{prefix}.config_fragments", rel_paths=True)
    if "components" in tbl:
        out["components"] = _expect_str_list(tbl["components"], source_label, f"{prefix}.components")
    if "embedded_components" in tbl:
        out["embedded_components"] = _expect_str_map(tbl["embedded_components"], source_label, f"{prefix}.embedded_components")
    if "archive_order" in tbl:
        out["archive_order"] = _expect_str_list(tbl["archive_order"], source_label, f"{prefix}.archive_order")
    if "boot_args" in tbl:
        out["boot_args"] = _expect_str_list(tbl["boot_args"], source_label, f"{prefix}.boot_args")
    if "text_fixups" in tbl:
        out["text_fixups"] = _expect_text_fixups(tbl["text_fixups"], source_label, f"{prefix}.text_fixups")
    if "make_args" in tbl:
        out["make_args"] = _expect_str_list(tbl["make_args"], source_label, f"{prefix}.make_args")
    if "extra_cflags" in tbl:
        out["extra_cflags"] = _expect_str_list(tbl["extra_cflags"], source_label, f"{prefix}.extra_cflags")
    if "arm64_link_addr" in tbl:
        out["arm64_link_addr"] = _expect_str(tbl["arm64_link_addr"], source_label, f"{prefix}.arm64_link_addr")
    if "arm64_plkseg_addr" in tbl:
        out["arm64_plkseg_addr"] = _expect_str(tbl["arm64_plkseg_addr"], source_label, f"{prefix}.arm64_plkseg_addr")
    if "large_memory_define" in tbl:
        out["large_memory_define"] = _expect_str(tbl["large_memory_define"], source_label, f"{prefix}.large_memory_define")
    if "driverkit_tag" in tbl:
        out["driverkit_tag"] = _expect_str(tbl["driverkit_tag"], source_label, f"{prefix}.driverkit_tag")
    if "trustcache_tag" in tbl:
        out["trustcache_tag"] = _expect_str(tbl["trustcache_tag"], source_label, f"{prefix}.trustcache_tag")
    if "kernel_configuration" in tbl:
        out["kernel_configuration"] = _expect_str(tbl["kernel_configuration"], source_label, f"{prefix}.kernel_configuration")
    if "patch_series" in tbl:
        out["patch_series"] = _expect_rel_path(tbl["patch_series"], source_label, f"{prefix}.patch_series")
    if "soc_patch_series" in tbl:
        out["soc_patch_series"] = _expect_rel_path(tbl["soc_patch_series"], source_label, f"{prefix}.soc_patch_series")
    if "os_patch_series" in tbl:
        out["os_patch_series"] = _expect_rel_path(tbl["os_patch_series"], source_label, f"{prefix}.os_patch_series")
    if "patch_series_list" in tbl:
        out["patch_series_list"] = _validate_patch_series_list(tbl["patch_series_list"], source_label, f"{prefix}.patch_series_list")
    if "dts" in tbl:
        out["dts"] = _expect_rel_path(tbl["dts"], source_label, f"{prefix}.dts")
    if "include_dirs" in tbl:
        out["include_dirs"] = _expect_str_list(tbl["include_dirs"], source_label, f"{prefix}.include_dirs", rel_paths=True)
    if "adt_tool" in tbl:
        out["adt_tool"] = _expect_tool_spec(tbl["adt_tool"], source_label, f"{prefix}.adt_tool")
    if "adt_pipeline" in tbl:
        out["adt_pipeline"] = _expect_rel_path(tbl["adt_pipeline"], source_label, f"{prefix}.adt_pipeline")
    if "adt_config" in tbl:
        out["adt_config"] = _expect_rel_path(tbl["adt_config"], source_label, f"{prefix}.adt_config")
    if "adt_args" in tbl:
        out["adt_args"] = _expect_str_list(tbl["adt_args"], source_label, f"{prefix}.adt_args")
    if "required_inputs" in tbl:
        out["required_inputs"] = _expect_str_list(tbl["required_inputs"], source_label, f"{prefix}.required_inputs")
    if "normalizations" in tbl:
        out["normalizations"] = _expect_str_list(tbl["normalizations"], source_label, f"{prefix}.normalizations")
    if "required_tools" in tbl:
        out["required_tools"] = _expect_str_list(tbl["required_tools"], source_label, f"{prefix}.required_tools")
    if "build_entry" in tbl:
        out["build_entry"] = _expect_rel_path(tbl["build_entry"], source_label, f"{prefix}.build_entry")
    if "legacy_adapter" in tbl:
        out["legacy_adapter"] = _validate_legacy_adapter(
            tbl["legacy_adapter"], source_label, f"{prefix}.legacy_adapter"
        )
    if "prelink" in tbl:
        out["prelink"] = _validate_prelink(tbl["prelink"], source_label, f"{prefix}.prelink")
    if "package" in tbl:
        out["package"] = _validate_package(tbl["package"], source_label, f"{prefix}.package")
    if "userdata" in tbl:
        out["userdata"] = _validate_userdata(tbl["userdata"], source_label, f"{prefix}.userdata")
    if "usb_debug" in tbl:
        out["usb_debug"] = _validate_usb_debug(tbl["usb_debug"], source_label, f"{prefix}.usb_debug")
    if "baseline" in tbl:
        out["baseline"] = _expect_rel_path(tbl["baseline"], source_label, f"{prefix}.baseline")
    if "vars" in tbl:
        out["vars"] = _expect_scalar_map(tbl["vars"], source_label, f"{prefix}.vars", forbid_reserved_vars=True)
    return out


def validate_products(
    data: dict[str, Any], source_label: str, *, expected_device_codename: str
) -> dict[str, Any]:
    _check_keys(data, {"schema_version", "product"}, {"schema_version", "product"}, source_label)
    _expect_schema_version(data, source_label)
    raw_products = data["product"]
    if not isinstance(raw_products, list) or not raw_products:
        raise SchemaError(f"{source_label}: '[[product]]' must be a non-empty array of tables")

    products_out: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for idx, prod in enumerate(raw_products):
        prefix = f"product[{idx}]"
        _check_keys(
            prod,
            {
                "name",
                "device",
                "supported_releases",
                "allowed_base_variants",
                "defconfig",
                "config_fragments",
                "components",
                "embedded_components",
                "archive_order",
                "boot_args",
                "text_fixups",
                "make_args",
                "extra_cflags",
                "arm64_link_addr",
                "arm64_plkseg_addr",
                "large_memory_define",
                "driverkit_tag",
                "trustcache_tag",
                "kernel_configuration",
                "patch_series",
                "soc_patch_series",
                "os_patch_series",
                "patch_series_list",
                "dts",
                "include_dirs",
                "adt_tool",
                "adt_pipeline",
                "adt_config",
                "adt_args",
                "required_inputs",
                "normalizations",
                "required_tools",
                "build_entry",
                "legacy_adapter",
                "prelink",
                "package",
                "userdata",
                "usb_debug",
                "baseline",
                "vars",
                "releases",
            },
            {"name", "supported_releases", "allowed_base_variants"},
            source_label,
            prefix,
        )
        name = _expect_ident(prod["name"], source_label, f"{prefix}.name")
        if name in seen_names:
            raise SchemaError(f"{source_label}: duplicate product '{name}'")
        seen_names.add(name)

        if "device" in prod:
            dev_name = _expect_ident(prod["device"], source_label, f"{prefix}.device")
            if dev_name != expected_device_codename:
                raise SchemaError(
                    f"{source_label}: {prefix}.device '{dev_name}' does not match device '{expected_device_codename}'"
                )

        supported_releases = _expect_str_list(
            prod["supported_releases"], source_label, f"{prefix}.supported_releases", non_empty=True, idents=True
        )
        raw_bases = _expect_str_list(
            prod["allowed_base_variants"], source_label, f"{prefix}.allowed_base_variants", non_empty=True
        )
        allowed_bases: list[str] = []
        for b_idx, base_ref in enumerate(raw_bases):
            ns, vname = parse_canonical_variant_ref(base_ref, source_label, f"{prefix}.allowed_base_variants[{b_idx}]")
            if ns == "local":
                raise SchemaError(
                    f"{source_label}: '{prefix}.allowed_base_variants[{b_idx}]' cannot allow 'local:' namespace"
                )
            allowed_bases.append(f"{ns}:{vname}")

        releases_out: dict[str, dict[str, Any]] = {}
        if "releases" in prod:
            rel_tbl = prod["releases"]
            if not isinstance(rel_tbl, dict):
                raise SchemaError(f"{source_label}: '{prefix}.releases' must be a table")
            for rel_id, rel_cfg in rel_tbl.items():
                if rel_id not in supported_releases:
                    raise SchemaError(
                        f"{source_label}: '{prefix}.releases.{rel_id}' is not listed in supported_releases"
                    )
                releases_out[rel_id] = _validate_release_override(rel_cfg, source_label, f"{prefix}.releases.{rel_id}")

        products_out.append(
            {
                "name": name,
                "device": expected_device_codename,
                "supported_releases": supported_releases,
                "allowed_base_variants": allowed_bases,
                "defconfig": _expect_str(prod["defconfig"], source_label, f"{prefix}.defconfig") if "defconfig" in prod else None,
                "config_fragments": _expect_str_list(prod["config_fragments"], source_label, f"{prefix}.config_fragments", rel_paths=True) if "config_fragments" in prod else [],
                "components": _expect_str_list(prod["components"], source_label, f"{prefix}.components") if "components" in prod else [],
                "embedded_components": _expect_str_map(prod["embedded_components"], source_label, f"{prefix}.embedded_components") if "embedded_components" in prod else {},
                "archive_order": _expect_str_list(prod["archive_order"], source_label, f"{prefix}.archive_order") if "archive_order" in prod else [],
                "boot_args": _expect_str_list(prod["boot_args"], source_label, f"{prefix}.boot_args") if "boot_args" in prod else [],
                "text_fixups": _expect_text_fixups(prod["text_fixups"], source_label, f"{prefix}.text_fixups") if "text_fixups" in prod else [],
                "make_args": _expect_str_list(prod["make_args"], source_label, f"{prefix}.make_args") if "make_args" in prod else [],
                "extra_cflags": _expect_str_list(prod["extra_cflags"], source_label, f"{prefix}.extra_cflags") if "extra_cflags" in prod else [],
                "arm64_link_addr": _expect_str(prod["arm64_link_addr"], source_label, f"{prefix}.arm64_link_addr") if "arm64_link_addr" in prod else None,
                "arm64_plkseg_addr": _expect_str(prod["arm64_plkseg_addr"], source_label, f"{prefix}.arm64_plkseg_addr") if "arm64_plkseg_addr" in prod else None,
                "large_memory_define": _expect_str(prod["large_memory_define"], source_label, f"{prefix}.large_memory_define") if "large_memory_define" in prod else None,
                "driverkit_tag": _expect_str(prod["driverkit_tag"], source_label, f"{prefix}.driverkit_tag") if "driverkit_tag" in prod else None,
                "trustcache_tag": _expect_str(prod["trustcache_tag"], source_label, f"{prefix}.trustcache_tag") if "trustcache_tag" in prod else None,
                "kernel_configuration": _expect_str(prod["kernel_configuration"], source_label, f"{prefix}.kernel_configuration") if "kernel_configuration" in prod else None,
                "patch_series": _expect_rel_path(prod["patch_series"], source_label, f"{prefix}.patch_series") if "patch_series" in prod else None,
                "soc_patch_series": _expect_rel_path(prod["soc_patch_series"], source_label, f"{prefix}.soc_patch_series") if "soc_patch_series" in prod else None,
                "os_patch_series": _expect_rel_path(prod["os_patch_series"], source_label, f"{prefix}.os_patch_series") if "os_patch_series" in prod else None,
                "patch_series_list": _validate_patch_series_list(prod["patch_series_list"], source_label, f"{prefix}.patch_series_list") if "patch_series_list" in prod else None,
                "dts": _expect_rel_path(prod["dts"], source_label, f"{prefix}.dts") if "dts" in prod else None,
                "include_dirs": _expect_str_list(prod["include_dirs"], source_label, f"{prefix}.include_dirs", rel_paths=True) if "include_dirs" in prod else [],
                "adt_tool": _expect_tool_spec(prod["adt_tool"], source_label, f"{prefix}.adt_tool") if "adt_tool" in prod else None,
                "adt_pipeline": _expect_rel_path(prod["adt_pipeline"], source_label, f"{prefix}.adt_pipeline") if "adt_pipeline" in prod else None,
                "adt_config": _expect_rel_path(prod["adt_config"], source_label, f"{prefix}.adt_config") if "adt_config" in prod else None,
                "adt_args": _expect_str_list(prod["adt_args"], source_label, f"{prefix}.adt_args") if "adt_args" in prod else [],
                "required_inputs": _expect_str_list(prod["required_inputs"], source_label, f"{prefix}.required_inputs") if "required_inputs" in prod else [],
                "normalizations": _expect_str_list(prod["normalizations"], source_label, f"{prefix}.normalizations") if "normalizations" in prod else [],
                "required_tools": _expect_str_list(prod["required_tools"], source_label, f"{prefix}.required_tools") if "required_tools" in prod else None,
                "build_entry": _expect_rel_path(prod["build_entry"], source_label, f"{prefix}.build_entry") if "build_entry" in prod else None,
                "legacy_adapter": _validate_legacy_adapter(prod["legacy_adapter"], source_label, f"{prefix}.legacy_adapter") if "legacy_adapter" in prod else {},
                "prelink": _validate_prelink(prod["prelink"], source_label, f"{prefix}.prelink") if "prelink" in prod else {},
                "package": _validate_package(prod["package"], source_label, f"{prefix}.package") if "package" in prod else {},
                "userdata": _validate_userdata(prod["userdata"], source_label, f"{prefix}.userdata") if "userdata" in prod else {},
                "usb_debug": _validate_usb_debug(prod["usb_debug"], source_label, f"{prefix}.usb_debug") if "usb_debug" in prod else {},
                "baseline": _expect_rel_path(prod["baseline"], source_label, f"{prefix}.baseline") if "baseline" in prod else None,
                "vars": _expect_scalar_map(prod["vars"], source_label, f"{prefix}.vars", forbid_reserved_vars=True) if "vars" in prod else {},
                "releases": releases_out,
            }
        )

    return {"schema_version": 1, "products": products_out}


def validate_os_profile(
    data: dict[str, Any], source_label: str, *, expected_id: str
) -> dict[str, Any]:
    _check_keys(
        data,
        {"schema_version", "os", "kernel", "components", "external_inputs", "vars"},
        {"schema_version", "os"},
        source_label,
    )
    _expect_schema_version(data, source_label)

    os_tbl = data["os"]
    _check_keys(
        os_tbl,
        {
            "id",
            "family",
            "version",
            "build",
            "abi_version",
            "xnu_generation",
            "xnu_upstream_tag",
            "display_name",
        },
        {"id", "family", "version", "xnu_generation"},
        source_label,
        "os",
    )
    os_id = _expect_ident(os_tbl["id"], source_label, "os.id")
    if os_id != expected_id:
        raise SchemaError(
            f"{source_label}: os.id '{os_id}' does not match filename stem '{expected_id}'"
        )

    os_out = {
        "id": os_id,
        "family": _expect_str(os_tbl["family"], source_label, "os.family"),
        "version": _expect_str(os_tbl["version"], source_label, "os.version"),
        "build": _expect_str(os_tbl["build"], source_label, "os.build") if "build" in os_tbl else None,
        "abi_version": _expect_str(os_tbl["abi_version"], source_label, "os.abi_version") if "abi_version" in os_tbl else None,
        "xnu_generation": _expect_str(os_tbl["xnu_generation"], source_label, "os.xnu_generation"),
        "xnu_upstream_tag": _expect_str(os_tbl["xnu_upstream_tag"], source_label, "os.xnu_upstream_tag") if "xnu_upstream_tag" in os_tbl else None,
        "display_name": _expect_str(os_tbl["display_name"], source_label, "os.display_name") if "display_name" in os_tbl else os_id,
    }

    kernel_out: dict[str, Any] = {
        "default_configuration": None,
        "make_args": [],
        "extra_cflags": [],
        "arm64_link_addr": None,
        "arm64_plkseg_addr": None,
        "large_memory_define": None,
        "driverkit_tag": None,
        "trustcache_tag": None,
        "boot_args": [],
        "text_fixups": [],
        "config_fragments": [],
        "patch_series": None,
    }
    if "kernel" in data:
        k = data["kernel"]
        _check_keys(
            k,
            {
                "default_configuration",
                "make_args",
                "extra_cflags",
                "arm64_link_addr",
                "arm64_plkseg_addr",
                "large_memory_define",
                "driverkit_tag",
                "trustcache_tag",
                "boot_args",
                "text_fixups",
                "config_fragments",
                "patch_series",
            },
            set(),
            source_label,
            "kernel",
        )
        if "default_configuration" in k:
            kernel_out["default_configuration"] = _expect_str(k["default_configuration"], source_label, "kernel.default_configuration")
        if "make_args" in k:
            kernel_out["make_args"] = _expect_str_list(k["make_args"], source_label, "kernel.make_args")
        if "extra_cflags" in k:
            kernel_out["extra_cflags"] = _expect_str_list(k["extra_cflags"], source_label, "kernel.extra_cflags")
        if "arm64_link_addr" in k:
            kernel_out["arm64_link_addr"] = _expect_str(k["arm64_link_addr"], source_label, "kernel.arm64_link_addr")
        if "arm64_plkseg_addr" in k:
            kernel_out["arm64_plkseg_addr"] = _expect_str(k["arm64_plkseg_addr"], source_label, "kernel.arm64_plkseg_addr")
        if "large_memory_define" in k:
            kernel_out["large_memory_define"] = _expect_str(k["large_memory_define"], source_label, "kernel.large_memory_define")
        if "driverkit_tag" in k:
            kernel_out["driverkit_tag"] = _expect_str(k["driverkit_tag"], source_label, "kernel.driverkit_tag")
        if "trustcache_tag" in k:
            kernel_out["trustcache_tag"] = _expect_str(k["trustcache_tag"], source_label, "kernel.trustcache_tag")
        if "boot_args" in k:
            kernel_out["boot_args"] = _expect_str_list(k["boot_args"], source_label, "kernel.boot_args")
        if "text_fixups" in k:
            kernel_out["text_fixups"] = _expect_text_fixups(k["text_fixups"], source_label, "kernel.text_fixups")
        if "config_fragments" in k:
            kernel_out["config_fragments"] = _expect_str_list(k["config_fragments"], source_label, "kernel.config_fragments", rel_paths=True)
        if "patch_series" in k:
            kernel_out["patch_series"] = _expect_rel_path(k["patch_series"], source_label, "kernel.patch_series")

    comp_out: dict[str, list[str]] = {"required": [], "archive_order": []}
    if "components" in data:
        c = data["components"]
        _check_keys(c, {"required", "archive_order"}, set(), source_label, "components")
        if "required" in c:
            comp_out["required"] = _expect_str_list(c["required"], source_label, "components.required")
        if "archive_order" in c:
            comp_out["archive_order"] = _expect_str_list(c["archive_order"], source_label, "components.archive_order")

    ext_out: dict[str, Any] = {"required": [], "notes": None}
    if "external_inputs" in data:
        ext = data["external_inputs"]
        _check_keys(ext, {"required", "notes"}, set(), source_label, "external_inputs")
        if "required" in ext:
            ext_out["required"] = _expect_str_list(ext["required"], source_label, "external_inputs.required")
        if "notes" in ext:
            ext_out["notes"] = _expect_str(ext["notes"], source_label, "external_inputs.notes")

    vars_out = _expect_scalar_map(data["vars"], source_label, "vars", forbid_reserved_vars=True) if "vars" in data else {}

    return {
        "schema_version": 1,
        "os": os_out,
        "kernel": kernel_out,
        "components": comp_out,
        "external_inputs": ext_out,
        "vars": vars_out,
    }


def _validate_list_op(
    val: Any, source_label: str, field: str, *, rel_paths: bool = False
) -> dict[str, list[str]]:
    if not isinstance(val, dict):
        raise VariantError(
            f"{source_label}: '{field}' must use explicit list operation table "
            f"{{ add = [...], remove = [...], replace = [...] }}"
        )
    _check_keys(val, {"add", "remove", "replace"}, set(), source_label, field)
    if "replace" in val and ("add" in val or "remove" in val):
        raise VariantError(
            f"{source_label}: '{field}' cannot combine 'replace' with 'add' or 'remove'"
        )
    out: dict[str, list[str]] = {}
    for op in ("add", "remove", "replace"):
        if op in val:
            out[op] = _expect_str_list(val[op], source_label, f"{field}.{op}", rel_paths=rel_paths)
    return out


def _scan_forbidden_variant_keys(
    table: dict[str, Any], source_label: str, forbidden_sections: set[str], forbidden_fields: set[str], prefix: str = ""
) -> None:
    for key, value in table.items():
        full_key = f"{prefix}.{key}" if prefix else key
        if key == "release_eligible" or full_key in forbidden_fields:
            if key == "release_eligible":
                raise PolicyError(
                    f"{source_label}: variants cannot set 'release_eligible'; "
                    f"release authorization is controlled exclusively by release-policy.toml"
                )
            raise VariantError(
                f"{source_label}: variant is forbidden from overriding '{full_key}'"
            )
        if not prefix and key in forbidden_sections:
            raise VariantError(
                f"{source_label}: variant is forbidden from declaring section '[{key}]'"
            )
        if isinstance(value, dict):
            _scan_forbidden_variant_keys(value, source_label, forbidden_sections, forbidden_fields, full_key)


def validate_variant(
    data: dict[str, Any],
    source_label: str,
    *,
    expected_name: str,
    capabilities: dict[str, Any],
) -> dict[str, Any]:
    forbidden_sections = set(capabilities["variants"]["forbidden_sections"]) | {
        "hardware",
        "partitions",
        "board",
        "device",
        "toolchain",
    }
    forbidden_fields = set(capabilities["variants"]["forbidden_fields"]) | {"release_eligible"}
    _scan_forbidden_variant_keys(data, source_label, forbidden_sections, forbidden_fields)

    _check_keys(
        data,
        {"schema_version", "variant", "kernel", "components", "tuning", "vars", "override"},
        {"schema_version", "variant"},
        source_label,
    )
    _expect_schema_version(data, source_label)

    v = data["variant"]
    _check_keys(
        v,
        {"name", "description", "extends", "role", "experimental"},
        {"name"},
        source_label,
        "variant",
    )
    name = _expect_ident(v["name"], source_label, "variant.name")
    if name != expected_name:
        raise SchemaError(
            f"{source_label}: variant.name '{name}' does not match filename stem '{expected_name}'"
        )

    extends: str | None = None
    if "extends" in v:
        p_ns, p_name = parse_canonical_variant_ref(v["extends"], source_label, "variant.extends")
        extends = f"{p_ns}:{p_name}"

    role = _expect_str(v["role"], source_label, "variant.role") if "role" in v else "custom"
    if role not in VALID_VARIANT_ROLES:
        raise SchemaError(
            f"{source_label}: variant.role '{role}' must be one of {list(VALID_VARIANT_ROLES)}"
        )

    experimental = _expect_bool(v["experimental"], source_label, "variant.experimental") if "experimental" in v else (role == "experimental")
    description = _expect_str(v["description"], source_label, "variant.description") if "description" in v else ""

    kernel_out: dict[str, Any] = {}
    if "kernel" in data:
        k = data["kernel"]
        _check_keys(
            k,
            {"configuration", "make_args", "boot_args", "config_fragments"},
            set(),
            source_label,
            "kernel",
        )
        if "configuration" in k:
            kernel_out["configuration"] = _expect_str(k["configuration"], source_label, "kernel.configuration")
        if "make_args" in k:
            kernel_out["make_args"] = _validate_list_op(k["make_args"], source_label, "kernel.make_args")
        if "boot_args" in k:
            kernel_out["boot_args"] = _validate_list_op(k["boot_args"], source_label, "kernel.boot_args")
        if "config_fragments" in k:
            kernel_out["config_fragments"] = _validate_list_op(k["config_fragments"], source_label, "kernel.config_fragments", rel_paths=True)

    comp_out: dict[str, Any] = {}
    if "components" in data:
        c = data["components"]
        _check_keys(c, {"items", "archive_order"}, set(), source_label, "components")
        if "items" in c:
            comp_out["items"] = _validate_list_op(c["items"], source_label, "components.items")
        if "archive_order" in c:
            comp_out["archive_order"] = _validate_list_op(c["archive_order"], source_label, "components.archive_order")

    tuning_out: dict[str, Any] = {}
    if "tuning" in data:
        t = data["tuning"]
        _check_keys(t, {"params"}, set(), source_label, "tuning")
        if "params" in t:
            tuning_out["params"] = _expect_scalar_map(t["params"], source_label, "tuning.params", allow_float=True)

    vars_out = _expect_scalar_map(data["vars"], source_label, "vars", forbid_reserved_vars=True) if "vars" in data else {}

    override_fields: list[str] = []
    if "override" in data:
        ov = data["override"]
        _check_keys(ov, {"fields"}, set(), source_label, "override")
        if "fields" in ov:
            override_fields = _expect_str_list(ov["fields"], source_label, "override.fields")

    return {
        "schema_version": 1,
        "variant": {
            "name": name,
            "description": description,
            "extends": extends,
            "role": role,
            "experimental": experimental,
        },
        "kernel": kernel_out,
        "components": comp_out,
        "tuning": tuning_out,
        "vars": vars_out,
        "override": {"fields": override_fields},
    }


def validate_patch_series(
    data: dict[str, Any],
    source_label: str,
    *,
    scope: str,
) -> dict[str, Any]:
    if scope not in VALID_PATCH_SCOPES:
        raise SchemaError(f"{source_label}: invalid patch series scope '{scope}'")
    scope_key = scope
    _check_keys(
        data,
        {"schema_version", scope_key, "xnu", "patch_root", "patch"},
        {scope_key, "xnu"},
        source_label,
    )
    _expect_schema_version(data, source_label, required=False)
    target_id = _expect_str(data[scope_key], source_label, scope_key)
    xnu_gen = _expect_str(data["xnu"], source_label, "xnu")
    patch_root = (
        _expect_rel_path(data["patch_root"], source_label, "patch_root")
        if "patch_root" in data
        else None
    )

    raw_patches = data.get("patch", [])
    if not isinstance(raw_patches, list):
        raise SchemaError(f"{source_label}: '[[patch]]' must be an array of tables")

    patches_out: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_patches):
        prefix = f"patch[{idx}]"
        _check_keys(
            entry,
            {"file", "root", "reason", "owner", "review_when", "sha256", "origin"},
            {"file", "reason", "owner", "review_when"},
            source_label,
            prefix,
        )
        pfile = _expect_rel_path(entry["file"], source_label, f"{prefix}.file")
        proot = (
            _expect_rel_path(entry["root"], source_label, f"{prefix}.root")
            if "root" in entry
            else None
        )
        reason = _expect_str(entry["reason"], source_label, f"{prefix}.reason")
        owner = _expect_str(entry["owner"], source_label, f"{prefix}.owner")
        review_when = _expect_str(entry["review_when"], source_label, f"{prefix}.review_when")
        declared_sha: str | None = None
        if "sha256" in entry:
            declared_sha = _expect_str(entry["sha256"], source_label, f"{prefix}.sha256").lower()
            if not HEX64_RE.match(declared_sha):
                raise SchemaError(
                    f"{source_label}: '{prefix}.sha256' must be a 64-character lowercase hex digest"
                )
        origin = _expect_str(entry["origin"], source_label, f"{prefix}.origin") if "origin" in entry else None
        patches_out.append(
            {
                "file": pfile,
                "root": proot,
                "reason": reason,
                "owner": owner,
                "review_when": review_when,
                "declared_sha256": declared_sha,
                "origin": origin,
            }
        )

    return {
        "schema_version": 1,
        "scope": scope,
        scope_key: target_id,
        "xnu": xnu_gen,
        "patch_root": patch_root,
        "patches": patches_out,
    }


def _validate_adt_node_table(tbl: Any, source_label: str, prefix: str) -> dict[str, Any]:
    if not isinstance(tbl, dict):
        raise SchemaError(f"{source_label}: '{prefix}' must be a table")
    out: dict[str, Any] = {}
    for k, v in tbl.items():
        if not isinstance(k, str) or not k or k != k.strip():
            raise SchemaError(f"{source_label}: '{prefix}' keys must be clean non-empty strings")
        sub = f"{prefix}.{k}"
        if isinstance(v, dict):
            out[k] = _validate_adt_node_table(v, source_label, sub)
        elif isinstance(v, list):
            for idx, item in enumerate(v):
                if not isinstance(item, (str, int, bool)):
                    raise SchemaError(f"{source_label}: '{sub}[{idx}]' must be a string, int, or bool")
            out[k] = list(v)
        elif isinstance(v, (str, int, bool)):
            out[k] = v
        else:
            raise SchemaError(f"{source_label}: '{sub}' has unsupported value type")
    return out


def validate_adt_config(data: dict[str, Any], source_label: str) -> dict[str, Any]:
    _check_keys(
        data,
        {"schema_version", "payload", "adt", "generation"},
        {"schema_version"},
        source_label,
    )
    _expect_schema_version(data, source_label)

    payload_out: dict[str, Any] = {}
    if "payload" in data:
        p = data["payload"]
        _check_keys(p, {"dram_size", "text_fixups", "adt"}, set(), source_label, "payload")
        if "dram_size" in p:
            if isinstance(p["dram_size"], bool) or not isinstance(p["dram_size"], (int, str)):
                raise SchemaError(f"{source_label}: 'payload.dram_size' must be an int or string")
            payload_out["dram_size"] = p["dram_size"]
        if "text_fixups" in p:
            payload_out["text_fixups"] = _expect_text_fixups(p["text_fixups"], source_label, "payload.text_fixups")
        if "adt" in p:
            payload_out["adt"] = _validate_adt_node_table(p["adt"], source_label, "payload.adt")

    adt_out: dict[str, Any] = {}
    if "adt" in data:
        adt_out = _validate_adt_node_table(data["adt"], source_label, "adt")

    gen_out: dict[str, Any] = {
        "data": False,
        "trust": False,
        "addon": False,
        "root_policies": False,
        "default_test_unique_chip_id": None,
        "normalizations": [],
    }
    if "generation" in data:
        g = data["generation"]
        _check_keys(
            g,
            {"data", "trust", "addon", "root_policies", "default_test_unique_chip_id", "normalizations"},
            set(),
            source_label,
            "generation",
        )
        for flag in ("data", "trust", "addon", "root_policies"):
            if flag in g:
                gen_out[flag] = _expect_bool(g[flag], source_label, f"generation.{flag}")
        if "default_test_unique_chip_id" in g:
            chip_hex = _expect_str(g["default_test_unique_chip_id"], source_label, "generation.default_test_unique_chip_id")
            if not HEX_RE.match(chip_hex):
                raise SchemaError(
                    f"{source_label}: 'generation.default_test_unique_chip_id' must be hexadecimal"
                )
            gen_out["default_test_unique_chip_id"] = chip_hex
        if "normalizations" in g:
            norms = _expect_str_list(g["normalizations"], source_label, "generation.normalizations")
            for idx, np in enumerate(norms):
                if not np.startswith("/device-tree/") or np.count("/") < 2:
                    raise SchemaError(
                        f"{source_label}: 'generation.normalizations[{idx}]' must be an ADT property path under '/device-tree/'"
                    )
            gen_out["normalizations"] = norms

    return {
        "schema_version": 1,
        "payload": payload_out,
        "adt": adt_out,
        "generation": gen_out,
    }


def validate_release_policy(
    data: dict[str, Any], source_label: str, *, capabilities: dict[str, Any]
) -> dict[str, Any]:
    _check_keys(data, {"schema_version", "policy"}, {"schema_version", "policy"}, source_label)
    _expect_schema_version(data, source_label)

    pol = data["policy"]
    _check_keys(
        pol,
        {
            "allowed_targets",
            "require_clean_worktree",
            "require_manifest_pins",
            "require_no_policy_override",
            "notes",
        },
        {"allowed_targets"},
        source_label,
        "policy",
    )
    allowed_targets = _expect_str_list(pol["allowed_targets"], source_label, "policy.allowed_targets")
    disallowed_ns = set(capabilities["release"]["disallowed_namespaces"])
    disallowed_vars = set(capabilities["release"]["disallowed_variants"])

    validated_targets: list[str] = []
    for idx, entry in enumerate(allowed_targets):
        parts = entry.split("-")
        if len(parts) != 3:
            raise PolicyError(
                f"{source_label}: policy.allowed_targets[{idx}] '{entry}' must be '<product>-<release>-<ns>:<name>'"
            )
        prod, rel, var_ref = parts
        _expect_ident(prod, source_label, f"policy.allowed_targets[{idx}].product")
        _expect_ident(rel, source_label, f"policy.allowed_targets[{idx}].release")
        ns, vname = parse_canonical_variant_ref(var_ref, source_label, f"policy.allowed_targets[{idx}].variant")
        canon_var = f"{ns}:{vname}"
        if ns in disallowed_ns:
            raise PolicyError(
                f"{source_label}: policy.allowed_targets[{idx}] cannot authorize disallowed namespace '{ns}'"
            )
        if canon_var in disallowed_vars:
            raise PolicyError(
                f"{source_label}: policy.allowed_targets[{idx}] cannot authorize non-releasable variant '{canon_var}'"
            )
        validated_targets.append(f"{prod}-{rel}-{canon_var}")

    return {
        "schema_version": 1,
        "allowed_targets": validated_targets,
        "require_clean_worktree": _expect_bool(pol["require_clean_worktree"], source_label, "policy.require_clean_worktree")
        if "require_clean_worktree" in pol
        else True,
        "require_manifest_pins": _expect_bool(pol["require_manifest_pins"], source_label, "policy.require_manifest_pins")
        if "require_manifest_pins" in pol
        else True,
        "require_no_policy_override": _expect_bool(pol["require_no_policy_override"], source_label, "policy.require_no_policy_override")
        if "require_no_policy_override" in pol
        else True,
        "notes": _expect_str(pol["notes"], source_label, "policy.notes") if "notes" in pol else "",
    }
