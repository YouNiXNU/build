# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Target parsing, variant resolution, layer merging, capability and policy checks."""

from __future__ import annotations

import hashlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .discovery import (
    DiscoveredDevice,
    DiscoveredOSProfile,
    DiscoveredVariant,
    ReleasePolicyInfo,
    discover_devices,
    discover_os_profiles,
    discover_other_device_variant_names,
    ensure_within_workspace,
    load_capabilities,
    load_release_policy,
    rel_posix,
    resolve_search_dirs,
    sha256_file,
)
from .errors import (
    CapabilityError,
    DiscoveryError,
    SchemaError,
    TargetSyntaxError,
    UniError,
    VariantError,
)
from .git_info import find_enclosing_git_repo
from .patches import ResolvedPatch, resolve_patch_series
from .schema import (
    IDENT_RE,
    VALID_NAMESPACES,
    load_toml_file,
    validate_adt_config,
    validate_variant,
)


@dataclass(frozen=True)
class ParsedTarget:
    raw: str
    product: str
    release: str
    variant_namespace: str | None
    variant_name: str


@dataclass(frozen=True)
class ResolvedTarget:
    top: Path
    requested_target: str
    canonical_target: str
    product_name: str
    release_id: str
    variant_namespace: str
    variant_name: str
    canonical_variant: str
    out_dir_rel: str
    out_dir_abs: Path
    device: DiscoveredDevice
    os_profile: DiscoveredOSProfile
    variant_chain: list[DiscoveredVariant]
    effective_config: dict[str, Any]
    sources: dict[str, Any]
    patches: list[ResolvedPatch]
    build_vars: dict[str, str]
    release_eligible: bool
    release_policy_info: ReleasePolicyInfo
    release_policy_reason: str
    os_profiles_env_override: bool
    global_variants_env_override: bool
    capabilities: dict[str, Any]
    participating_paths: tuple[str, ...]


def parse_target_string(target: str) -> ParsedTarget:
    """Strictly parse '<product>-<release>-<variant>' where plain idents are [a-z0-9_]+."""
    if not target or not isinstance(target, str):
        raise TargetSyntaxError("Target must be '<product>-<release>-<variant>'")
    parts = target.split("-")
    if len(parts) != 3:
        raise TargetSyntaxError(
            f"Invalid target '{target}': expected '<product>-<release>-<variant>' "
            f"(3 hyphen-separated segments with [a-z0-9_]+ identifiers)"
        )
    product, release, raw_variant = parts
    if not IDENT_RE.match(product):
        raise TargetSyntaxError(
            f"Invalid product identifier '{product}' in '{target}': must match [a-z0-9_]+"
        )
    if not IDENT_RE.match(release):
        raise TargetSyntaxError(
            f"Invalid release identifier '{release}' in '{target}': must match [a-z0-9_]+"
        )
    if ":" in raw_variant:
        vparts = raw_variant.split(":")
        if len(vparts) != 2:
            raise TargetSyntaxError(
                f"Invalid variant specifier '{raw_variant}' in '{target}': expected '<name>' or '<ns>:<name>'"
            )
        ns, vname = vparts
        if ns not in VALID_NAMESPACES:
            raise TargetSyntaxError(
                f"Invalid variant namespace '{ns}' in '{target}' (allowed: {', '.join(VALID_NAMESPACES)})"
            )
        if not IDENT_RE.match(vname):
            raise TargetSyntaxError(
                f"Invalid variant name '{vname}' in '{target}': must match [a-z0-9_]+"
            )
        return ParsedTarget(
            raw=target,
            product=product,
            release=release,
            variant_namespace=ns,
            variant_name=vname,
        )
    if not IDENT_RE.match(raw_variant):
        raise TargetSyntaxError(
            f"Invalid variant name '{raw_variant}' in '{target}': must match [a-z0-9_]+"
        )
    return ParsedTarget(
        raw=target,
        product=product,
        release=release,
        variant_namespace=None,
        variant_name=raw_variant,
    )


def _index_variant_paths(
    top: Path, device: DiscoveredDevice
) -> tuple[dict[str, dict[str, Path]], bool]:
    """Index available variant TOML files by namespace without eagerly failing on unrelated files."""

    def _scan(namespace: str, dirs: list[Path], enforce_containment: bool) -> dict[str, Path]:
        found: dict[str, Path] = {}
        real_seen: dict[str, Path] = {}
        for directory in dirs:
            if not directory.is_dir():
                continue
            for p in sorted(directory.glob("*.toml")):
                if not p.is_file():
                    continue
                if enforce_containment:
                    ensure_within_workspace(p, top, f"variant:{namespace}:{p.stem}")
                stem = p.stem
                real = p.resolve()
                if stem in found:
                    if real_seen[stem] == real:
                        continue
                    raise VariantError(
                        f"Duplicate {namespace} variant '{stem}' in "
                        f"'{rel_posix(found[stem], top)}' and '{rel_posix(p, top)}' "
                        f"(implicit shadowing is forbidden)"
                    )
                found[stem] = p
                real_seen[stem] = real
        return found

    global_dirs, is_env_override = resolve_search_dirs(
        top,
        "UNI_GLOBAL_VARIANT_DIRS",
        [
            "build/profiles/variants",
            "profiles/variants",
            ".repo/manifests/profiles/variants",
        ],
    )

    return (
        {
            "global": _scan("global", global_dirs, not is_env_override),
            "device": _scan("device", [device.device_dir / "variants"], True),
            "local": _scan("local", [top / ".uni" / "local" / "variants"], True),
        },
        is_env_override,
    )


def _load_single_variant(
    *,
    top: Path,
    namespace: str,
    name: str,
    variant_index: dict[str, dict[str, Path]],
    capabilities: dict[str, Any],
    other_device_variants: dict[str, list[str]],
    active_codename: str,
    cache: dict[str, DiscoveredVariant],
) -> DiscoveredVariant:
    cid = f"{namespace}:{name}"
    if cid in cache:
        return cache[cid]
    path = variant_index[namespace].get(name)
    if path is None:
        if namespace == "device" and name in other_device_variants:
            others = ", ".join(other_device_variants[name])
            raise VariantError(
                f"Cross-device variant reference forbidden: 'device:{name}' does not exist "
                f"for device '{active_codename}' (found in other device(s): {others})"
            )
        raise VariantError(f"Variant '{cid}' not found")
    rel = rel_posix(path, top)
    raw = load_toml_file(path, rel)
    cfg = validate_variant(raw, rel, expected_name=name, capabilities=capabilities)
    dv = DiscoveredVariant(
        namespace=namespace,
        name=name,
        path=path,
        rel_path=rel,
        sha256=sha256_file(path),
        config=cfg,
    )
    cache[cid] = dv
    return dv


def _resolve_variant_chain(
    *,
    top: Path,
    requested_ns: str | None,
    requested_name: str,
    device: DiscoveredDevice,
    product: dict[str, Any],
    all_devices: dict[str, DiscoveredDevice],
    capabilities: dict[str, Any],
) -> tuple[list[DiscoveredVariant], bool]:
    variant_index, global_env_override = _index_variant_paths(top, device)
    other_dev_variants = discover_other_device_variant_names(
        top, all_devices, device.codename
    )

    if requested_ns is None:
        matches = [
            ns for ns in VALID_NAMESPACES if requested_name in variant_index[ns]
        ]
        if not matches:
            avail = sorted(
                f"{ns}:{n}"
                for ns in VALID_NAMESPACES
                for n in variant_index[ns]
            )
            raise VariantError(
                f"Unknown variant '{requested_name}' for product '{product['name']}' "
                f"(available: {', '.join(avail) if avail else 'none'})"
            )
        if len(matches) > 1:
            options = ", ".join(f"{ns}:{requested_name}" for ns in matches)
            raise VariantError(
                f"Ambiguous variant '{requested_name}': defined in multiple namespaces "
                f"({options}). Specify an explicit namespace prefix."
            )
        selected_ns = matches[0]
    else:
        selected_ns = requested_ns

    cache: dict[str, DiscoveredVariant] = {}
    chain_reversed: list[DiscoveredVariant] = []
    visited: list[str] = []

    cur_ns = selected_ns
    cur_name = requested_name

    while True:
        cid = f"{cur_ns}:{cur_name}"
        if cid in visited:
            cycle = " -> ".join([*visited, cid])
            raise VariantError(f"Cyclic variant inheritance detected: {cycle}")
        visited.append(cid)

        dv = _load_single_variant(
            top=top,
            namespace=cur_ns,
            name=cur_name,
            variant_index=variant_index,
            capabilities=capabilities,
            other_device_variants=other_dev_variants,
            active_codename=device.codename,
            cache=cache,
        )
        chain_reversed.append(dv)

        parent_ref = dv.config["variant"]["extends"]
        if parent_ref is None:
            break

        p_ns, p_name = parent_ref.split(":", 1)
        if dv.namespace == "global" and p_ns != "global":
            raise VariantError(
                f"Global variant '{dv.canonical_id}' can only extend 'global:*' variants, "
                f"cannot extend '{parent_ref}'"
            )
        if dv.namespace == "device" and p_ns not in ("global", "device"):
            raise VariantError(
                f"Device variant '{dv.canonical_id}' can only extend 'global:*' or same-device "
                f"'device:*' variants, cannot extend '{parent_ref}'"
            )

        cur_ns, cur_name = p_ns, p_name

    chain = list(reversed(chain_reversed))
    selected = chain[-1]

    allowed_bases = set(product["allowed_base_variants"])
    if selected.config["variant"]["experimental"] and selected.config["variant"]["extends"] is None:
        raise VariantError(
            f"Experimental variant '{selected.canonical_id}' must inherit from an approved "
            f"base variant for product '{product['name']}' (allowed: {sorted(allowed_bases)})"
        )
    if not any(v.canonical_id in allowed_bases for v in chain):
        raise VariantError(
            f"Variant '{selected.canonical_id}' does not inherit from an approved base variant "
            f"for product '{product['name']}' (allowed: {sorted(allowed_bases)})"
        )

    return chain, global_env_override


def _append_unique(dst: list[str], items: list[str]) -> list[str]:
    result = list(dst)
    for item in items:
        if item not in result:
            result.append(item)
    return result


def _apply_list_op(current: list[str], op: dict[str, list[str]]) -> list[str]:
    if "replace" in op:
        return list(op["replace"])
    result = list(current)
    if "remove" in op:
        to_remove = set(op["remove"])
        result = [x for x in result if x not in to_remove]
    if "add" in op:
        for item in op["add"]:
            if item not in result:
                result.append(item)
    return result


def _values_differ(old: Any, new: Any) -> bool:
    """Compare values with strict type sensitivity (bool True != int 1)."""
    return (type(old), old) != (type(new), new)


def _check_kernel_capability(cfg_value: str, source_label: str, capabilities: dict[str, Any]) -> None:
    allowed = capabilities["kernel"]["allowed_configurations"]
    known = capabilities["kernel"]["known_configurations"]
    if cfg_value not in known:
        raise CapabilityError(
            f"{source_label}: unknown kernel.configuration '{cfg_value}' "
            f"(known: {known}, currently allowed: {allowed})"
        )
    if cfg_value not in allowed:
        raise CapabilityError(
            f"{source_label}: kernel.configuration '{cfg_value}' is not enabled by "
            f"build/capabilities.toml (allowed: {allowed})"
        )


def _check_tuning_against_hardware(
    key: str,
    val: Any,
    hardware: dict[str, Any],
    source_label: str,
) -> None:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        min_cpu = hardware.get("min_cpu_freq_khz")
        max_cpu = hardware.get("max_cpu_freq_khz")
        if key in ("cpu_freq_khz", "min_cpu_freq_khz") and min_cpu is not None and val < min_cpu:
            raise VariantError(
                f"{source_label}: tuning.params.{key}={val} violates hardware.min_cpu_freq_khz ({min_cpu})"
            )
        if key in ("cpu_freq_khz", "max_cpu_freq_khz") and max_cpu is not None and val > max_cpu:
            raise VariantError(
                f"{source_label}: tuning.params.{key}={val} violates hardware.max_cpu_freq_khz ({max_cpu})"
            )
        thermal_limits = hardware.get("thermal_limits") or {}
        if key in thermal_limits:
            limit = thermal_limits[key]
            if isinstance(limit, (int, float)) and not isinstance(limit, bool) and val > limit:
                raise VariantError(
                    f"{source_label}: tuning.params.{key}={val} exceeds hardware.thermal_limits.{key} ({limit})"
                )


def _locate_series_file(
    *,
    top: Path,
    scope: str,
    rel_path: str,
    device: DiscoveredDevice,
    os_profile: DiscoveredOSProfile,
    platform_path: str | None,
) -> Path:
    candidates: list[Path] = []
    if scope == "device":
        candidates = [device.device_dir / rel_path]
    elif scope == "soc":
        if platform_path:
            candidates.append(top / platform_path / rel_path)
        candidates.append(top / rel_path)
    elif scope == "os":
        candidates = [os_profile.path.parent / rel_path, top / rel_path]

    for cand in candidates:
        if cand.is_file():
            return cand
    return candidates[0] if candidates else (top / rel_path)


def _resolve_existing_path(top: Path, device_dir: Path, rel_str: str, label: str) -> Path | None:
    for cand in (device_dir / rel_str, top / rel_str):
        if cand.exists():
            return ensure_within_workspace(cand, top, label)
    return None


def _hash_dts_dir(dir_path: Path) -> str:
    hasher = hashlib.sha256()
    for p in sorted(dir_path.rglob("*")):
        if p.is_file() and p.suffix in (".dts", ".dtsi", ".h"):
            rel = p.relative_to(dir_path).as_posix()
            hasher.update(f"{rel}\t{sha256_file(p)}\n".encode("utf-8"))
    return hasher.hexdigest()


def _merge_legacy_adapter(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Merge declarative legacy_adapter tables: nested dicts merge by key, scalars/lists override."""
    merged: dict[str, Any] = {}
    for k, v in base.items():
        if isinstance(v, dict):
            merged[k] = {
                dk: list(dv) if isinstance(dv, list) else dv
                for dk, dv in v.items()
            }
        elif isinstance(v, list):
            merged[k] = [list(x) if isinstance(x, list) else x for x in v]
        else:
            merged[k] = v
    for k, v in overlay.items():
        if k in ("symlink_maps", "bootstrap_env", "ipsw", "env") and isinstance(v, dict):
            cur = dict(merged.get(k) or {})
            cur.update(v)
            merged[k] = cur
        elif k in ("symlink_dir_contents", "device_symlink_dir_contents", "driver_patches") and isinstance(v, dict):
            cur = {
                dk: list(dv) if isinstance(dv, list) else dv
                for dk, dv in (merged.get(k) or {}).items()
            }
            for dk, dv in v.items():
                cur[dk] = list(dv)
            merged[k] = cur
        elif isinstance(v, list):
            merged[k] = [list(x) if isinstance(x, list) else x for x in v]
        else:
            merged[k] = v
    return merged


def _merge_package(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Merge declarative [package] tables: nested maps merge by key, scalars/lists override."""
    merged: dict[str, Any] = {}
    for k, v in base.items():
        if isinstance(v, dict):
            merged[k] = {
                dk: list(dv) if isinstance(dv, list) else (dict(dv) if isinstance(dv, dict) else dv)
                for dk, dv in v.items()
            }
        elif isinstance(v, list):
            merged[k] = list(v)
        else:
            merged[k] = v
    dict_merge_keys = {
        "uefi_submodules",
        "edk2_submodules",
        "local_modules",
        "symlink_maps",
        "uefi_defines",
        "extra_env",
        "runtime",
        "install",
    }
    for k, v in overlay.items():
        if k in dict_merge_keys and isinstance(v, dict):
            cur = dict(merged.get(k) or {})
            for dk, dv in v.items():
                if isinstance(dv, dict) and isinstance(cur.get(dk), dict):
                    sub = dict(cur[dk])
                    sub.update(dv)
                    cur[dk] = sub
                elif isinstance(dv, list):
                    cur[dk] = list(dv)
                else:
                    cur[dk] = dv
            merged[k] = cur
        elif k == "device_symlink_dir_contents" and isinstance(v, dict):
            cur = {
                dk: list(dv) if isinstance(dv, list) else dv
                for dk, dv in (merged.get(k) or {}).items()
            }
            for dk, dv in v.items():
                cur[dk] = list(dv)
            merged[k] = cur
        elif isinstance(v, list):
            merged[k] = list(v)
        else:
            merged[k] = v
    return merged


def _merge_userdata(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Merge declarative [userdata] tables: nested maps merge by key, scalars/lists override."""
    merged: dict[str, Any] = {}
    for k, v in base.items():
        if isinstance(v, dict):
            merged[k] = {
                dk: list(dv) if isinstance(dv, list) else (dict(dv) if isinstance(dv, dict) else dv)
                for dk, dv in v.items()
            }
        elif isinstance(v, list):
            merged[k] = [dict(x) if isinstance(x, dict) else x for x in v]
        else:
            merged[k] = v
    dict_merge_keys = {"local_modules", "symlink_maps", "extra_env"}
    for k, v in overlay.items():
        if k in dict_merge_keys and isinstance(v, dict):
            cur = dict(merged.get(k) or {})
            cur.update(v)
            merged[k] = cur
        elif k == "device_symlink_dir_contents" and isinstance(v, dict):
            cur = {
                dk: list(dv) if isinstance(dv, list) else dv
                for dk, dv in (merged.get(k) or {}).items()
            }
            for dk, dv in v.items():
                cur[dk] = list(dv)
            merged[k] = cur
        elif isinstance(v, list):
            merged[k] = [dict(x) if isinstance(x, dict) else x for x in v]
        else:
            merged[k] = v
    return merged


def _merge_usb_debug(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Merge declarative [usb_debug] tables: tree_patches merges by key, scalars/lists override."""
    merged: dict[str, Any] = {}
    for k, v in base.items():
        if isinstance(v, dict):
            merged[k] = {dk: list(dv) if isinstance(dv, list) else dv for dk, dv in v.items()}
        elif isinstance(v, list):
            merged[k] = list(v)
        else:
            merged[k] = v
    for k, v in overlay.items():
        if k == "tree_patches" and isinstance(v, dict):
            cur = {dk: list(dv) if isinstance(dv, list) else dv for dk, dv in (merged.get(k) or {}).items()}
            for dk, dv in v.items():
                cur[dk] = list(dv)
            merged[k] = cur
        elif isinstance(v, list):
            merged[k] = list(v)
        else:
            merged[k] = v
    return merged


def _default_required_tools(capabilities: dict[str, Any]) -> list[str]:
    by_os = capabilities["kernel"].get("required_tools_by_os") or {}
    host_key = "darwin" if sys.platform == "darwin" else ("linux" if sys.platform.startswith("linux") else sys.platform)
    if host_key in by_os:
        return list(by_os[host_key])
    return list(capabilities["kernel"].get("required_tools", []))


def resolve_target(top: Path, target_str: str) -> ResolvedTarget:
    """Resolve and validate a full target string into an effective configuration."""
    parsed = parse_target_string(target_str)
    capabilities = load_capabilities(top)
    all_devices, products_index = discover_devices(top)

    if parsed.product not in products_index:
        avail_products = sorted(products_index.keys())
        raise DiscoveryError(
            f"Unknown product '{parsed.product}' "
            f"(discovered: {', '.join(avail_products) if avail_products else 'none'})"
        )

    device, product = products_index[parsed.product]

    if parsed.release not in product["supported_releases"]:
        raise DiscoveryError(
            f"Release '{parsed.release}' is not supported by product '{parsed.product}' "
            f"(supported: {', '.join(product['supported_releases'])})"
        )

    os_profiles, os_env_override = discover_os_profiles(top)
    if parsed.release not in os_profiles:
        avail_os = sorted(os_profiles.keys())
        raise DiscoveryError(
            f"OS profile '{parsed.release}' not found in configured search paths "
            f"(discovered: {', '.join(avail_os) if avail_os else 'none'})"
        )
    os_profile = os_profiles[parsed.release]

    variant_chain, global_env_override = _resolve_variant_chain(
        top=top,
        requested_ns=parsed.variant_namespace,
        requested_name=parsed.variant_name,
        device=device,
        product=product,
        all_devices=all_devices,
        capabilities=capabilities,
    )
    selected_variant = variant_chain[-1]

    sources: dict[str, Any] = {}

    def record_scalar(field: str, source: str, action: str = "set") -> None:
        sources.setdefault(field, []).append({"source": source, "action": action})

    def record_list(field: str, source: str, action: str, detail: Any = None) -> None:
        entry: dict[str, Any] = {"source": source, "action": action}
        if detail is not None:
            entry["detail"] = detail
        sources.setdefault(field, []).append(entry)

    # Layer 1: device.toml
    dev_sec = device.device_cfg["device"]
    hw_sec = device.device_cfg["hardware"]
    dev_comp = device.device_cfg["components"]
    for k, v in dev_sec.items():
        if v is not None:
            record_scalar(f"device.{k}", device.device_file)

    components_items: list[str] = []
    if dev_comp["platform"]:
        components_items = _append_unique(components_items, dev_comp["platform"])
        record_list("components.items", device.device_file, "add", dev_comp["platform"])
    if dev_comp["board"]:
        components_items = _append_unique(components_items, dev_comp["board"])
        record_list("components.items", device.device_file, "add", dev_comp["board"])

    # Layer 2: BoardConfig.toml
    board_sec = device.board_cfg["board"]
    b_kernel = device.board_cfg["kernel"]
    b_dtb = device.board_cfg["dtb"]

    defconfig: str | None = board_sec["defconfig"]
    if defconfig is not None:
        record_scalar("kernel.defconfig", device.board_file)

    config_fragments: list[str] = list(board_sec["config_fragments"])
    if config_fragments:
        record_list("kernel.config_fragments", device.board_file, "add", config_fragments)

    boot_args: list[str] = list(board_sec["boot_args"])
    if boot_args:
        record_list("kernel.boot_args", device.board_file, "add", boot_args)

    text_fixups: list[str] = list(board_sec["text_fixups"])
    if text_fixups:
        record_list("kernel.text_fixups", device.board_file, "add", text_fixups)

    if b_kernel["source_path"] is not None:
        kernel_source_path = b_kernel["source_path"]
        record_scalar("kernel.source_path", device.board_file)
    else:
        kernel_source_path = "kernel/common"
        record_scalar("kernel.source_path", "build:default")

    kernel_configuration: str | None = b_kernel["configuration"]
    if kernel_configuration is not None:
        _check_kernel_capability(kernel_configuration, device.board_file, capabilities)
        record_scalar("kernel.configuration", device.board_file)

    make_args: list[str] = list(b_kernel["make_args"])
    if make_args:
        record_list("kernel.make_args", device.board_file, "add", make_args)

    extra_cflags: list[str] = list(b_kernel["extra_cflags"])
    if extra_cflags:
        record_list("kernel.extra_cflags", device.board_file, "add", extra_cflags)

    arm64_link_addr: str | None = b_kernel["arm64_link_addr"]
    if arm64_link_addr is not None:
        record_scalar("kernel.arm64_link_addr", device.board_file)
    arm64_plkseg_addr: str | None = b_kernel["arm64_plkseg_addr"]
    if arm64_plkseg_addr is not None:
        record_scalar("kernel.arm64_plkseg_addr", device.board_file)
    large_memory_define: str | None = b_kernel["large_memory_define"]
    if large_memory_define is not None:
        record_scalar("kernel.large_memory_define", device.board_file)
    driverkit_tag: str | None = b_kernel["driverkit_tag"]
    if driverkit_tag is not None:
        record_scalar("kernel.driverkit_tag", device.board_file)
    trustcache_tag: str | None = b_kernel["trustcache_tag"]
    if trustcache_tag is not None:
        record_scalar("kernel.trustcache_tag", device.board_file)

    target_arch: str = b_kernel["target_arch"] or dev_sec["arch"]
    record_scalar(
        "kernel.target_arch",
        device.board_file if b_kernel["target_arch"] else device.device_file,
    )

    kernel_build_entry: str | None = b_kernel["build_entry"]
    if kernel_build_entry is not None:
        record_scalar("kernel.build_entry", device.board_file)

    required_tools: list[str] | None = b_kernel["required_tools"]
    if required_tools is not None:
        record_scalar("kernel.required_tools", device.board_file)

    legacy_adapter: dict[str, Any] = _merge_legacy_adapter({}, b_kernel.get("legacy_adapter") or {})
    if legacy_adapter:
        record_scalar("kernel.legacy_adapter", device.board_file)

    embedded_components: dict[str, str] = dict(device.board_cfg.get("embedded_components", {}))
    if embedded_components:
        record_scalar("components.embedded_components", device.board_file)

    prelink_cfg: dict[str, Any] = dict(device.board_cfg.get("prelink", {}))
    if prelink_cfg:
        record_scalar("prelink", device.board_file)

    package_cfg: dict[str, Any] = _merge_package({}, device.board_cfg.get("package") or {})
    if package_cfg:
        record_scalar("package", device.board_file)

    userdata_cfg: dict[str, Any] = _merge_userdata({}, device.board_cfg.get("userdata") or {})
    if userdata_cfg:
        record_scalar("userdata", device.board_file)

    usb_debug_cfg: dict[str, Any] = _merge_usb_debug({}, device.board_cfg.get("usb_debug") or {})
    if usb_debug_cfg:
        record_scalar("usb_debug", device.board_file)

    dts_path: str | None = b_dtb["dts"] or hw_sec.get("dts_entry")
    if dts_path is not None:
        record_scalar("dtb.dts", device.board_file if b_dtb["dts"] else device.device_file)

    dtb_include_dirs: list[str] = _append_unique(
        list(hw_sec.get("dts_include_dirs", [])), b_dtb["include_dirs"]
    )
    if hw_sec.get("dts_include_dirs"):
        record_list("dtb.include_dirs", device.device_file, "add", hw_sec["dts_include_dirs"])
    if b_dtb["include_dirs"]:
        record_list("dtb.include_dirs", device.board_file, "add", b_dtb["include_dirs"])

    adt_tool: str | None = b_dtb["adt_tool"] or hw_sec.get("adt_generator")
    if adt_tool is not None:
        record_scalar("dtb.adt_tool", device.board_file if b_dtb["adt_tool"] else device.device_file)

    adt_pipeline: str | None = b_dtb["adt_pipeline"]
    if adt_pipeline is not None:
        record_scalar("dtb.adt_pipeline", device.board_file)

    adt_config: str | None = b_dtb["adt_config"]
    if adt_config is not None:
        record_scalar("dtb.adt_config", device.board_file)

    adt_args: list[str] = list(b_dtb["adt_args"])
    if adt_args:
        record_list("dtb.adt_args", device.board_file, "add", adt_args)

    dtb_required_inputs: list[str] = _append_unique(
        list(hw_sec.get("adt_inputs", [])), b_dtb["required_inputs"]
    )
    dtb_normalizations: list[str] = list(b_dtb["normalizations"])

    resolved_vars: dict[str, Any] = {}
    for k, v in device.board_cfg["vars"].items():
        resolved_vars[k] = v
        record_scalar(f"vars.{k}", device.board_file)

    # Layer 3: OS Profile
    os_k = os_profile.config["kernel"]
    os_c = os_profile.config["components"]

    if os_k["default_configuration"] is not None:
        _check_kernel_capability(os_k["default_configuration"], os_profile.rel_path, capabilities)
        if kernel_configuration is None:
            kernel_configuration = os_k["default_configuration"]
            record_scalar("kernel.configuration", os_profile.rel_path)

    if os_k["config_fragments"]:
        config_fragments = _append_unique(config_fragments, os_k["config_fragments"])
        record_list("kernel.config_fragments", os_profile.rel_path, "add", os_k["config_fragments"])
    if os_k["make_args"]:
        make_args = _append_unique(make_args, os_k["make_args"])
        record_list("kernel.make_args", os_profile.rel_path, "add", os_k["make_args"])
    if os_k["extra_cflags"]:
        extra_cflags = _append_unique(extra_cflags, os_k["extra_cflags"])
        record_list("kernel.extra_cflags", os_profile.rel_path, "add", os_k["extra_cflags"])
    if os_k["arm64_link_addr"] is not None and arm64_link_addr is None:
        arm64_link_addr = os_k["arm64_link_addr"]
        record_scalar("kernel.arm64_link_addr", os_profile.rel_path)
    if os_k["arm64_plkseg_addr"] is not None and arm64_plkseg_addr is None:
        arm64_plkseg_addr = os_k["arm64_plkseg_addr"]
        record_scalar("kernel.arm64_plkseg_addr", os_profile.rel_path)
    if os_k["large_memory_define"] is not None and large_memory_define is None:
        large_memory_define = os_k["large_memory_define"]
        record_scalar("kernel.large_memory_define", os_profile.rel_path)
    if os_k["driverkit_tag"] is not None and driverkit_tag is None:
        driverkit_tag = os_k["driverkit_tag"]
        record_scalar("kernel.driverkit_tag", os_profile.rel_path)
    if os_k["trustcache_tag"] is not None and trustcache_tag is None:
        trustcache_tag = os_k["trustcache_tag"]
        record_scalar("kernel.trustcache_tag", os_profile.rel_path)
    if os_k["boot_args"]:
        boot_args = _append_unique(boot_args, os_k["boot_args"])
        record_list("kernel.boot_args", os_profile.rel_path, "add", os_k["boot_args"])
    if os_k["text_fixups"]:
        text_fixups = _append_unique(text_fixups, os_k["text_fixups"])
        record_list("kernel.text_fixups", os_profile.rel_path, "add", os_k["text_fixups"])

    os_patch_series_rel: str | None = os_k["patch_series"]
    if os_patch_series_rel is not None:
        record_scalar("patches.os_series", os_profile.rel_path)

    archive_order: list[str] = []
    if os_c["required"]:
        components_items = _append_unique(components_items, os_c["required"])
        record_list("components.items", os_profile.rel_path, "add", os_c["required"])
    if os_c["archive_order"]:
        archive_order = list(os_c["archive_order"])
        record_list("components.archive_order", os_profile.rel_path, "set", os_c["archive_order"])

    for k, v in os_profile.config["vars"].items():
        resolved_vars[k] = v
        record_scalar(f"vars.{k}", os_profile.rel_path)

    # Layer 4 & 5: Product + Product release-specific section
    patch_series_rel: str | None = None
    soc_patch_series_rel: str | None = None
    patch_series_list: list[dict[str, str]] | None = None
    baseline_hint: str | None = None

    def _apply_product_layer(layer: dict[str, Any], src: str) -> None:
        nonlocal defconfig, config_fragments, components_items, archive_order
        nonlocal boot_args, text_fixups, make_args, extra_cflags
        nonlocal arm64_link_addr, arm64_plkseg_addr, large_memory_define, driverkit_tag, trustcache_tag
        nonlocal kernel_configuration, embedded_components, prelink_cfg, package_cfg, userdata_cfg, usb_debug_cfg
        nonlocal kernel_build_entry, legacy_adapter
        nonlocal patch_series_rel, soc_patch_series_rel, os_patch_series_rel, patch_series_list
        nonlocal dts_path, dtb_include_dirs, adt_tool, adt_pipeline, adt_config, adt_args
        nonlocal dtb_required_inputs, dtb_normalizations, required_tools, baseline_hint

        if layer.get("defconfig") is not None:
            defconfig = layer["defconfig"]
            record_scalar("kernel.defconfig", src)
        if layer.get("config_fragments"):
            config_fragments = _append_unique(config_fragments, layer["config_fragments"])
            record_list("kernel.config_fragments", src, "add", layer["config_fragments"])
        if layer.get("components"):
            components_items = _append_unique(components_items, layer["components"])
            record_list("components.items", src, "add", layer["components"])
        if layer.get("embedded_components"):
            embedded_components.update(layer["embedded_components"])
            record_scalar("components.embedded_components", src)
        if layer.get("archive_order"):
            archive_order = list(layer["archive_order"])
            record_list("components.archive_order", src, "set", layer["archive_order"])
        if layer.get("boot_args"):
            boot_args = _append_unique(boot_args, layer["boot_args"])
            record_list("kernel.boot_args", src, "add", layer["boot_args"])
        if layer.get("text_fixups"):
            text_fixups = _append_unique(text_fixups, layer["text_fixups"])
            record_list("kernel.text_fixups", src, "add", layer["text_fixups"])
        if layer.get("make_args"):
            make_args = _append_unique(make_args, layer["make_args"])
            record_list("kernel.make_args", src, "add", layer["make_args"])
        if layer.get("extra_cflags"):
            extra_cflags = _append_unique(extra_cflags, layer["extra_cflags"])
            record_list("kernel.extra_cflags", src, "add", layer["extra_cflags"])
        if layer.get("arm64_link_addr") is not None:
            arm64_link_addr = layer["arm64_link_addr"]
            record_scalar("kernel.arm64_link_addr", src)
        if layer.get("arm64_plkseg_addr") is not None:
            arm64_plkseg_addr = layer["arm64_plkseg_addr"]
            record_scalar("kernel.arm64_plkseg_addr", src)
        if layer.get("large_memory_define") is not None:
            large_memory_define = layer["large_memory_define"]
            record_scalar("kernel.large_memory_define", src)
        if layer.get("driverkit_tag") is not None:
            driverkit_tag = layer["driverkit_tag"]
            record_scalar("kernel.driverkit_tag", src)
        if layer.get("trustcache_tag") is not None:
            trustcache_tag = layer["trustcache_tag"]
            record_scalar("kernel.trustcache_tag", src)
        if layer.get("kernel_configuration") is not None:
            _check_kernel_capability(layer["kernel_configuration"], src, capabilities)
            kernel_configuration = layer["kernel_configuration"]
            record_scalar("kernel.configuration", src)
        if layer.get("prelink"):
            prelink_cfg.update(layer["prelink"])
            record_scalar("prelink", src)
        if layer.get("patch_series") is not None:
            patch_series_rel = layer["patch_series"]
            record_scalar("patches.device_series", src)
        if layer.get("soc_patch_series") is not None:
            soc_patch_series_rel = layer["soc_patch_series"]
            record_scalar("patches.soc_series", src)
        if layer.get("os_patch_series") is not None:
            os_patch_series_rel = layer["os_patch_series"]
            record_scalar("patches.os_series", src)
        if layer.get("patch_series_list") is not None:
            patch_series_list = layer["patch_series_list"]
            record_scalar("patches.series_list", src)
        if layer.get("dts") is not None:
            dts_path = layer["dts"]
            record_scalar("dtb.dts", src)
        if layer.get("include_dirs"):
            dtb_include_dirs = _append_unique(dtb_include_dirs, layer["include_dirs"])
            record_list("dtb.include_dirs", src, "add", layer["include_dirs"])
        if layer.get("adt_tool") is not None:
            adt_tool = layer["adt_tool"]
            record_scalar("dtb.adt_tool", src)
        if layer.get("adt_pipeline") is not None:
            adt_pipeline = layer["adt_pipeline"]
            record_scalar("dtb.adt_pipeline", src)
        if layer.get("adt_config") is not None:
            adt_config = layer["adt_config"]
            record_scalar("dtb.adt_config", src)
        if layer.get("adt_args"):
            adt_args = list(layer["adt_args"])
            record_list("dtb.adt_args", src, "set", layer["adt_args"])
        if layer.get("required_inputs"):
            dtb_required_inputs = _append_unique(dtb_required_inputs, layer["required_inputs"])
        if layer.get("normalizations"):
            dtb_normalizations = _append_unique(dtb_normalizations, layer["normalizations"])
        if layer.get("required_tools") is not None:
            required_tools = list(layer["required_tools"])
            record_scalar("kernel.required_tools", src)
        if layer.get("build_entry") is not None:
            kernel_build_entry = layer["build_entry"]
            record_scalar("kernel.build_entry", src)
        if layer.get("legacy_adapter"):
            legacy_adapter = _merge_legacy_adapter(legacy_adapter, layer["legacy_adapter"])
            record_scalar("kernel.legacy_adapter", src)
        if layer.get("package"):
            package_cfg = _merge_package(package_cfg, layer["package"])
            record_scalar("package", src)
        if layer.get("userdata"):
            userdata_cfg = _merge_userdata(userdata_cfg, layer["userdata"])
            record_scalar("userdata", src)
        if layer.get("usb_debug"):
            usb_debug_cfg = _merge_usb_debug(usb_debug_cfg, layer["usb_debug"])
            record_scalar("usb_debug", src)
        if layer.get("baseline") is not None:
            baseline_hint = layer["baseline"]
            record_scalar("verification.baseline", src)
        for k, v in (layer.get("vars") or {}).items():
            resolved_vars[k] = v
            record_scalar(f"vars.{k}", src)

    _apply_product_layer(product, f"{device.products_file}#product:{product['name']}")
    if parsed.release in product["releases"]:
        _apply_product_layer(
            product["releases"][parsed.release],
            f"{device.products_file}#product:{product['name']}.releases.{parsed.release}",
        )

    # Layer 6: Variant inheritance chain (root -> selected)
    tuning_params: dict[str, Any] = {}
    for dv in variant_chain:
        vcfg = dv.config
        vsrc = f"{dv.canonical_id} ({dv.rel_path})"
        allowed_overrides = set(vcfg["override"]["fields"])

        vk = vcfg["kernel"]
        if "configuration" in vk:
            req_cfg = vk["configuration"]
            _check_kernel_capability(req_cfg, vsrc, capabilities)
            if (
                kernel_configuration is not None
                and _values_differ(kernel_configuration, req_cfg)
                and "kernel.configuration" not in allowed_overrides
            ):
                raise VariantError(
                    f"{vsrc}: implicit override conflict on 'kernel.configuration' "
                    f"(existing='{kernel_configuration}', requested='{req_cfg}'). "
                    f"Add 'kernel.configuration' to [override].fields to override explicitly."
                )
            kernel_configuration = req_cfg
            record_scalar(
                "kernel.configuration",
                vsrc,
                action="override" if "kernel.configuration" in allowed_overrides else "set",
            )

        if "make_args" in vk:
            make_args = _apply_list_op(make_args, vk["make_args"])
            record_list("kernel.make_args", vsrc, "list_op", vk["make_args"])
        if "boot_args" in vk:
            boot_args = _apply_list_op(boot_args, vk["boot_args"])
            record_list("kernel.boot_args", vsrc, "list_op", vk["boot_args"])
        if "config_fragments" in vk:
            config_fragments = _apply_list_op(config_fragments, vk["config_fragments"])
            record_list("kernel.config_fragments", vsrc, "list_op", vk["config_fragments"])

        vc = vcfg["components"]
        if "items" in vc:
            components_items = _apply_list_op(components_items, vc["items"])
            record_list("components.items", vsrc, "list_op", vc["items"])
        if "archive_order" in vc:
            archive_order = _apply_list_op(archive_order, vc["archive_order"])
            record_list("components.archive_order", vsrc, "list_op", vc["archive_order"])

        vt = vcfg["tuning"].get("params", {})
        for k, val in vt.items():
            _check_tuning_against_hardware(k, val, hw_sec, vsrc)
            field_key = f"tuning.params.{k}"
            if k in tuning_params and _values_differ(tuning_params[k], val) and field_key not in allowed_overrides:
                raise VariantError(
                    f"{vsrc}: implicit override conflict on '{field_key}' "
                    f"(existing='{tuning_params[k]}', requested='{val}'). "
                    f"Add '{field_key}' to [override].fields to override explicitly."
                )
            tuning_params[k] = val
            record_scalar(field_key, vsrc, action="override" if field_key in allowed_overrides else "set")

        for k, val in vcfg["vars"].items():
            field_key = f"vars.{k}"
            if k in resolved_vars and _values_differ(resolved_vars[k], val) and field_key not in allowed_overrides:
                raise VariantError(
                    f"{vsrc}: implicit override conflict on '{field_key}' "
                    f"(existing='{resolved_vars[k]}', requested='{val}'). "
                    f"Add '{field_key}' to [override].fields to override explicitly."
                )
            resolved_vars[k] = val
            record_scalar(field_key, vsrc, action="override" if field_key in allowed_overrides else "set")

    if kernel_configuration is None:
        kernel_configuration = capabilities["kernel"]["allowed_configurations"][0]
        record_scalar("kernel.configuration", "build/capabilities.toml:default")
    else:
        _check_kernel_capability(kernel_configuration, "effective_config", capabilities)

    if required_tools is None:
        required_tools = _default_required_tools(capabilities)
        record_scalar("kernel.required_tools", "build/capabilities.toml:default")

    # Validate kernel.source_path containment (must not be '.' or inside out/)
    src_cand = top / kernel_source_path
    top_res = top.resolve()
    out_res = (top / "out").resolve()
    if src_cand.exists() or src_cand.is_symlink():
        src_res = ensure_within_workspace(src_cand, top, "kernel.source_path")
        if src_res == top_res:
            raise SchemaError("kernel.source_path must not point to workspace root")
        try:
            src_res.relative_to(out_res)
            raise SchemaError("kernel.source_path must not point inside 'out/'")
        except ValueError:
            pass
    elif kernel_source_path == "out" or kernel_source_path.startswith("out/"):
        raise SchemaError("kernel.source_path must not point inside 'out/'")

    # Track all participating paths for enclosing-repo inspection in provenance.json
    participating_paths: list[str] = [
        "build",
        device.rel_dir,
        kernel_source_path,
        os_profile.rel_path,
    ]
    if dev_sec["platform_path"]:
        participating_paths.append(dev_sec["platform_path"])
    for dv in variant_chain:
        participating_paths.append(dv.rel_path)

    # Validate & hash defconfig if declared
    defconfig_rel: str | None = None
    defconfig_sha: str | None = None
    if defconfig is not None:
        def_candidates = [
            device.device_dir / "configs" / defconfig,
            device.device_dir / defconfig,
            top / defconfig,
        ]
        found_def: Path | None = None
        for cand in def_candidates:
            if cand.is_file():
                found_def = ensure_within_workspace(cand, top, f"kernel.defconfig:{defconfig}")
                break
        if found_def is None:
            raise DiscoveryError(
                f"Declared defconfig '{defconfig}' not found under '{device.rel_dir}/configs/' or workspace"
            )
        defconfig_rel = rel_posix(found_def, top)
        defconfig_sha = sha256_file(found_def)
        participating_paths.append(defconfig_rel)

    # Resolve & hash config_fragments (real relative paths must exist; legacy ':' refs recorded as unmapped)
    fragments_resolved: list[dict[str, Any]] = []
    fragments_shas: list[str | None] = []
    for frag in config_fragments:
        if ":" in frag:
            fragments_resolved.append({"ref": frag, "path": None, "sha256": None})
            fragments_shas.append(None)
        else:
            found_frag = _resolve_existing_path(top, device.device_dir, frag, f"kernel.config_fragments:{frag}")
            if found_frag is None or not found_frag.is_file():
                raise DiscoveryError(f"Declared config_fragment '{frag}' not found")
            frel = rel_posix(found_frag, top)
            fsha = sha256_file(found_frag)
            fragments_resolved.append({"ref": frag, "path": frel, "sha256": fsha})
            fragments_shas.append(fsha)
            participating_paths.append(frel)

    # Hash dts, include_dirs, adt_config (and merge adt_config text_fixups & normalizations cleanly)
    dts_sha: str | None = None
    if dts_path:
        dts_abs = _resolve_existing_path(top, device.device_dir, dts_path, "dtb.dts")
        if dts_abs is not None and dts_abs.is_file():
            dts_sha = sha256_file(dts_abs)
            participating_paths.append(rel_posix(dts_abs, top))

    include_dirs_hashes: dict[str, str] = {}
    for inc in dtb_include_dirs:
        inc_abs = _resolve_existing_path(top, device.device_dir, inc, f"dtb.include_dirs:{inc}")
        if inc_abs is not None and inc_abs.is_dir():
            inc_rel = rel_posix(inc_abs, top)
            include_dirs_hashes[inc_rel] = _hash_dts_dir(inc_abs)
            participating_paths.append(inc_rel)

    adt_config_sha: str | None = None
    if adt_config:
        adt_cfg_abs = _resolve_existing_path(top, device.device_dir, adt_config, "dtb.adt_config")
        if adt_cfg_abs is not None and adt_cfg_abs.is_file():
            adt_cfg_rel = rel_posix(adt_cfg_abs, top)
            adt_cfg_parsed = validate_adt_config(load_toml_file(adt_cfg_abs, adt_cfg_rel), adt_cfg_rel)
            adt_config_sha = sha256_file(adt_cfg_abs)
            participating_paths.append(adt_cfg_rel)
            adt_fixups = adt_cfg_parsed.get("payload", {}).get("text_fixups", [])
            if adt_fixups:
                text_fixups = _append_unique(text_fixups, adt_fixups)
                record_list("kernel.text_fixups", adt_cfg_rel, "add", adt_fixups)
            adt_norms = adt_cfg_parsed.get("generation", {}).get("normalizations", [])
            if adt_norms:
                dtb_normalizations = _append_unique(dtb_normalizations, adt_norms)
                record_list("dtb.normalizations", adt_cfg_rel, "add", adt_norms)

    if adt_pipeline:
        pipe_abs = _resolve_existing_path(top, device.device_dir, adt_pipeline, "dtb.adt_pipeline")
        if pipe_abs is not None:
            participating_paths.append(rel_posix(pipe_abs, top))

    if kernel_build_entry:
        be_abs = _resolve_existing_path(top, device.device_dir, kernel_build_entry, "kernel.build_entry")
        if be_abs is not None:
            participating_paths.append(rel_posix(be_abs, top))

    if legacy_adapter:
        la_rel_paths: list[str] = []
        for k in ("legacy_scripts_root", "device_dir_rel"):
            if legacy_adapter.get(k):
                la_rel_paths.append(legacy_adapter[k])
        la_rel_paths.extend(legacy_adapter.get("script_overlays", []))
        la_rel_paths.extend(legacy_adapter.get("cow_dir_entries", []))
        la_rel_paths.extend((legacy_adapter.get("symlink_maps") or {}).values())
        for dest_k, patch_rels in (legacy_adapter.get("driver_patches") or {}).items():
            for p_rel in patch_rels:
                found_dp = _resolve_existing_path(
                    top, device.device_dir, p_rel, f"kernel.legacy_adapter.driver_patches.{dest_k}:{p_rel}"
                )
                if found_dp is not None:
                    participating_paths.append(rel_posix(found_dp, top))
                elif legacy_adapter.get("device_dir_rel"):
                    cand_dp = top / legacy_adapter["device_dir_rel"] / p_rel
                    if cand_dp.exists():
                        resolved_dp = ensure_within_workspace(
                            cand_dp, top, f"kernel.legacy_adapter.driver_patches.{dest_k}:{p_rel}"
                        )
                        participating_paths.append(rel_posix(resolved_dp, top))
        for rel_p in la_rel_paths:
            cand = top / rel_p
            if cand.exists():
                resolved_p = ensure_within_workspace(cand, top, f"kernel.legacy_adapter:{rel_p}")
                participating_paths.append(rel_posix(resolved_p, top))
        for map_key in ("symlink_dir_contents", "device_symlink_dir_contents"):
            for src_dirs in (legacy_adapter.get(map_key) or {}).values():
                for src_dir_rel in src_dirs:
                    cand_dir = top / src_dir_rel
                    if cand_dir.is_dir():
                        resolved_dir = ensure_within_workspace(
                            cand_dir, top, f"kernel.legacy_adapter.{map_key}:{src_dir_rel}"
                        )
                        enclosing_dir = find_enclosing_git_repo(resolved_dir, top)
                        if enclosing_dir is not None:
                            participating_paths.append(rel_posix(resolved_dir, top))
                        children = [
                            c for c in sorted(resolved_dir.iterdir())
                            if c.name not in (".git", "__pycache__")
                        ]
                        if not children and enclosing_dir is None:
                            participating_paths.append(rel_posix(resolved_dir, top))
                        for child in children:
                            child_res = ensure_within_workspace(
                                child, top, f"kernel.legacy_adapter:{src_dir_rel}/{child.name}"
                            )
                            participating_paths.append(rel_posix(child_res, top))

    if package_cfg:
        pkg_rel_paths: list[str] = []
        for k in ("tool_entry", "legacy_root", "device_dir_rel", "uefi_repo", "edk2_repo", "nativemetal_repo"):
            if package_cfg.get(k):
                pkg_rel_paths.append(package_cfg[k])
        pkg_rel_paths.extend(package_cfg.get("cow_dirs", []))
        for map_k in ("uefi_submodules", "edk2_submodules", "local_modules", "symlink_maps"):
            pkg_rel_paths.extend((package_cfg.get(map_k) or {}).values())
        for rel_p in pkg_rel_paths:
            cand = top / rel_p
            if cand.exists():
                resolved_p = ensure_within_workspace(cand, top, f"package:{rel_p}")
                participating_paths.append(rel_posix(resolved_p, top))
        for src_dirs in (package_cfg.get("device_symlink_dir_contents") or {}).values():
            for src_dir_rel in src_dirs:
                cand_dir = top / src_dir_rel
                if cand_dir.is_dir():
                    resolved_dir = ensure_within_workspace(
                        cand_dir, top, f"package.device_symlink_dir_contents:{src_dir_rel}"
                    )
                    if find_enclosing_git_repo(resolved_dir, top) is not None:
                        participating_paths.append(rel_posix(resolved_dir, top))
                    for child in sorted(resolved_dir.iterdir()):
                        if child.name in (".git", "__pycache__"):
                            continue
                        child_res = ensure_within_workspace(
                            child, top, f"package:{src_dir_rel}/{child.name}"
                        )
                        participating_paths.append(rel_posix(child_res, top))

    if userdata_cfg:
        ud_rel_paths: list[str] = []
        for k in ("tool_entry", "legacy_root", "device_dir_rel", "os_profile_rel"):
            if userdata_cfg.get(k):
                ud_rel_paths.append(userdata_cfg[k])
        ud_rel_paths.extend(userdata_cfg.get("cow_dirs", []))
        for map_k in ("local_modules", "symlink_maps"):
            ud_rel_paths.extend((userdata_cfg.get(map_k) or {}).values())
        ud_dev_rel = userdata_cfg.get("device_dir_rel") or package_cfg.get("device_dir_rel") or legacy_adapter.get("device_dir_rel")
        for obj in userdata_cfg.get("objects") or []:
            mh_rel = obj.get("manifest_header_rel")
            if mh_rel:
                if ud_dev_rel and (top / ud_dev_rel / mh_rel).exists():
                    ud_rel_paths.append(f"{ud_dev_rel}/{mh_rel}")
                else:
                    ud_rel_paths.append(mh_rel)
        for rel_p in ud_rel_paths:
            cand = top / rel_p
            if cand.exists():
                resolved_p = ensure_within_workspace(cand, top, f"userdata:{rel_p}")
                participating_paths.append(rel_posix(resolved_p, top))
        for src_dirs in (userdata_cfg.get("device_symlink_dir_contents") or {}).values():
            for src_dir_rel in src_dirs:
                cand_dir = top / src_dir_rel
                if cand_dir.is_dir():
                    resolved_dir = ensure_within_workspace(
                        cand_dir, top, f"userdata.device_symlink_dir_contents:{src_dir_rel}"
                    )
                    if find_enclosing_git_repo(resolved_dir, top) is not None:
                        participating_paths.append(rel_posix(resolved_dir, top))
                    for child in sorted(resolved_dir.iterdir()):
                        if child.name in (".git", "__pycache__"):
                            continue
                        child_res = ensure_within_workspace(
                            child, top, f"userdata:{src_dir_rel}/{child.name}"
                        )
                        participating_paths.append(rel_posix(child_res, top))

    if usb_debug_cfg:
        for rel_k in ("src_rel", "archive_script", "glue_source"):
            rel_v = usb_debug_cfg.get(rel_k)
            if rel_v:
                found_u = _resolve_existing_path(top, device.device_dir, rel_v, f"usb_debug.{rel_k}")
                if found_u is not None:
                    participating_paths.append(rel_posix(found_u, top))
        for p_rel in usb_debug_cfg.get("patches") or []:
            found_p = _resolve_existing_path(top, device.device_dir, p_rel, f"usb_debug.patches:{p_rel}")
            if found_p is not None:
                participating_paths.append(rel_posix(found_p, top))
        for dest_k, patch_rels in (usb_debug_cfg.get("tree_patches") or {}).items():
            for p_rel in patch_rels:
                found_p = _resolve_existing_path(
                    top, device.device_dir, p_rel, f"usb_debug.tree_patches.{dest_k}:{p_rel}"
                )
                if found_p is not None:
                    participating_paths.append(rel_posix(found_p, top))

    # Resolve declared patch series in exact declared order
    patches: list[ResolvedPatch] = []
    xnu_gen = os_profile.config["os"]["xnu_generation"]

    series_plan: list[tuple[str, str]] = []
    if patch_series_list is not None:
        for item in patch_series_list:
            series_plan.append((item["scope"], item["path"]))
    else:
        if soc_patch_series_rel is not None:
            series_plan.append(("soc", soc_patch_series_rel))
        if os_patch_series_rel is not None:
            series_plan.append(("os", os_patch_series_rel))
        if patch_series_rel is not None:
            series_plan.append(("device", patch_series_rel))

    for scope, rel_series in series_plan:
        expected_id = (
            device.codename
            if scope == "device"
            else (dev_sec["soc"] if scope == "soc" else os_profile.os_id)
        )
        series_abs = _locate_series_file(
            top=top,
            scope=scope,
            rel_path=rel_series,
            device=device,
            os_profile=os_profile,
            platform_path=dev_sec["platform_path"],
        )
        resolved_series = resolve_patch_series(
            top=top,
            series_path=series_abs,
            scope=scope,
            expected_target_id=expected_id,
            expected_xnu=xnu_gen,
        )
        participating_paths.append(rel_posix(series_abs, top))
        for p in resolved_series:
            participating_paths.append(p.rel_path)
        patches.extend(resolved_series)

    # Release policy evaluation (never inherited; local & disallowed/reference variants always false)
    canonical_variant = selected_variant.canonical_id
    canonical_target = f"{parsed.product}-{parsed.release}-{canonical_variant}"
    policy_info = load_release_policy(top, capabilities)

    disallowed_ns = set(capabilities["release"]["disallowed_namespaces"])
    disallowed_vars = set(capabilities["release"]["disallowed_variants"])

    if selected_variant.namespace in disallowed_ns:
        release_eligible = False
        policy_reason = f"namespace '{selected_variant.namespace}' is never release-eligible"
    elif canonical_variant in disallowed_vars or selected_variant.config["variant"]["role"] == "reference":
        release_eligible = False
        policy_reason = f"variant '{canonical_variant}' is a non-releasable reference variant"
    elif policy_info.is_override and policy_info.workspace_require_no_policy_override:
        release_eligible = False
        policy_reason = "release policy override via UNI_RELEASE_POLICY is blocked by workspace policy"
    elif canonical_target in policy_info.policy["allowed_targets"]:
        release_eligible = True
        policy_reason = f"explicitly authorized in {policy_info.source}"
    else:
        release_eligible = False
        policy_reason = f"target '{canonical_target}' is not listed in allowed_targets ({policy_info.source})"

    out_dir_rel = f"out/{parsed.product}-{parsed.release}/{selected_variant.namespace}__{selected_variant.name}"
    out_dir_abs = top / out_dir_rel

    # Build variables: user vars first, then reserved built-ins (built-ins can never be overwritten)
    build_vars: dict[str, str] = {k: str(v) for k, v in resolved_vars.items()}
    build_vars.update(
        {
            "TARGET_PRODUCT": parsed.product,
            "TARGET_RELEASE": parsed.release,
            "TARGET_VARIANT": canonical_variant,
            "TARGET_VARIANT_NAMESPACE": selected_variant.namespace,
            "TARGET_VARIANT_NAME": selected_variant.name,
            "TARGET_DEVICE": device.codename,
            "TARGET_VENDOR": device.vendor,
            "TARGET_SOC": dev_sec["soc"],
            "TARGET_ARCH": target_arch,
            "TARGET_OS": os_profile.os_id,
            "TARGET_XNU_GENERATION": xnu_gen,
            "TARGET_KERNEL_CONFIGURATION": kernel_configuration,
            "TARGET_DEFCONFIG": defconfig or "",
            "OUT_DIR": out_dir_rel,
            "DEVICE_DIR": device.rel_dir,
            "PLATFORM_DIR": dev_sec["platform_path"] or "",
            "RELEASE_ELIGIBLE": "true" if release_eligible else "false",
        }
    )

    effective_config: dict[str, Any] = {
        "schema_version": 1,
        "target": {
            "requested": target_str,
            "canonical": canonical_target,
            "product": parsed.product,
            "release": parsed.release,
            "variant": canonical_variant,
            "variant_namespace": selected_variant.namespace,
            "variant_name": selected_variant.name,
            "out_dir": out_dir_rel,
            "release_eligible": release_eligible,
        },
        "device": {
            **dev_sec,
            "device_dir": device.rel_dir,
            "hardware": hw_sec,
            "provenance": device.device_cfg["provenance"],
        },
        "board": board_sec,
        "os": {
            **os_profile.config["os"],
            "profile_path": os_profile.rel_path,
            "external_inputs": os_profile.config["external_inputs"],
        },
        "kernel": {
            "source_path": kernel_source_path,
            "configuration": kernel_configuration,
            "defconfig": defconfig,
            "defconfig_path": defconfig_rel,
            "defconfig_sha256": defconfig_sha,
            "config_fragments": config_fragments,
            "config_fragments_resolved": fragments_resolved,
            "config_fragments_sha256": fragments_shas,
            "make_args": make_args,
            "extra_cflags": extra_cflags,
            "arm64_link_addr": arm64_link_addr,
            "arm64_plkseg_addr": arm64_plkseg_addr,
            "large_memory_define": large_memory_define,
            "driverkit_tag": driverkit_tag,
            "trustcache_tag": trustcache_tag,
            "boot_args": boot_args,
            "text_fixups": text_fixups,
            "target_arch": target_arch,
            "build_entry": kernel_build_entry,
            "required_tools": required_tools,
            "legacy_adapter": legacy_adapter,
        },
        "dtb": {
            "dts": dts_path,
            "dts_sha256": dts_sha,
            "include_dirs": dtb_include_dirs,
            "include_dirs_sha256": include_dirs_hashes,
            "adt_tool": adt_tool,
            "adt_pipeline": adt_pipeline,
            "adt_config": adt_config,
            "adt_config_sha256": adt_config_sha,
            "adt_args": adt_args,
            "required_inputs": dtb_required_inputs,
            "normalizations": dtb_normalizations,
        },
        "components": {
            "items": components_items,
            "embedded_components": embedded_components,
            "archive_order": archive_order,
        },
        "prelink": prelink_cfg,
        "package": package_cfg,
        "userdata": userdata_cfg,
        "usb_debug": usb_debug_cfg,
        "tuning": {
            "params": tuning_params,
        },
        "verification": {
            "baseline": baseline_hint,
        },
        "vars": resolved_vars,
        "patches": [p.to_dict() for p in patches],
        "sources": sources,
    }

    return ResolvedTarget(
        top=top,
        requested_target=target_str,
        canonical_target=canonical_target,
        product_name=parsed.product,
        release_id=parsed.release,
        variant_namespace=selected_variant.namespace,
        variant_name=selected_variant.name,
        canonical_variant=canonical_variant,
        out_dir_rel=out_dir_rel,
        out_dir_abs=out_dir_abs,
        device=device,
        os_profile=os_profile,
        variant_chain=variant_chain,
        effective_config=effective_config,
        sources=sources,
        patches=patches,
        build_vars=build_vars,
        release_eligible=release_eligible,
        release_policy_info=policy_info,
        release_policy_reason=policy_reason,
        os_profiles_env_override=os_env_override,
        global_variants_env_override=global_env_override,
        capabilities=capabilities,
        participating_paths=tuple(sorted(set(participating_paths))),
    )


def list_available_targets(top: Path) -> list[str]:
    """List discoverable <product>-<release>-<ns>:<name> combinations."""
    load_capabilities(top)
    _, products_index = discover_devices(top)
    os_profiles, _ = discover_os_profiles(top)

    targets: list[str] = []
    for pname in sorted(products_index.keys()):
        device, product = products_index[pname]
        variant_index, _ = _index_variant_paths(top, device)
        all_var_ids = [
            f"{ns}:{vname}"
            for ns in VALID_NAMESPACES
            for vname in sorted(variant_index[ns].keys())
        ]
        for rel in product["supported_releases"]:
            if rel not in os_profiles:
                continue
            for vid in all_var_ids:
                candidate = f"{pname}-{rel}-{vid}"
                try:
                    resolve_target(top, candidate)
                    targets.append(candidate)
                except UniError:
                    continue
    return targets
