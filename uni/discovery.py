# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Workspace discovery, path containment, atomic I/O, and policy loading."""

from __future__ import annotations

import hashlib
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import DiscoveryError, PolicyError, SchemaError
from .schema import (
    load_toml_file,
    validate_board_config,
    validate_capabilities,
    validate_device,
    validate_os_profile,
    validate_products,
    validate_release_policy,
    validate_variant,
)


def rel_posix(path: Path, top: Path) -> str:
    """Return a workspace-relative POSIX path without ever exposing host roots."""
    try:
        return path.resolve().relative_to(top.resolve()).as_posix()
    except ValueError:
        return path.name


def ensure_within_workspace(path: Path, top: Path, label: str) -> Path:
    """Verify a resolved path stays strictly inside the workspace root (prevents symlink escape)."""
    top_res = top.resolve()
    resolved = path.resolve()
    try:
        resolved.relative_to(top_res)
    except ValueError as exc:
        raise SchemaError(
            f"{label}: resolved path escapes workspace root"
        ) from exc
    return resolved


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write bytes via same-directory temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def atomic_write_text(path: Path, text: str) -> None:
    atomic_write_bytes(path, text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class DiscoveredDevice:
    vendor: str
    codename: str
    device_dir: Path
    rel_dir: str
    device_cfg: dict[str, Any]
    board_cfg: dict[str, Any]
    products_cfg: dict[str, Any]
    device_file: str
    board_file: str
    products_file: str


@dataclass(frozen=True)
class DiscoveredOSProfile:
    os_id: str
    path: Path
    rel_path: str
    config: dict[str, Any]


@dataclass(frozen=True)
class DiscoveredVariant:
    namespace: str
    name: str
    path: Path
    rel_path: str
    sha256: str
    config: dict[str, Any]

    @property
    def canonical_id(self) -> str:
        return f"{self.namespace}:{self.name}"


@dataclass(frozen=True)
class ReleasePolicyInfo:
    policy: dict[str, Any]
    source: str
    is_override: bool
    path: Path | None
    workspace_require_no_policy_override: bool = True


def find_workspace_top(explicit_top: str | Path | None = None) -> Path:
    if explicit_top is not None:
        top = Path(explicit_top).resolve()
        if not (top / "build" / "capabilities.toml").is_file():
            raise DiscoveryError(
                "Workspace root does not contain 'build/capabilities.toml'"
            )
        return top

    env_top = os.environ.get("UNI_TOP")
    if env_top:
        top = Path(env_top).resolve()
        if (top / "build" / "capabilities.toml").is_file():
            return top

    # Infer from this module's location: <top>/build/uni/discovery.py
    inferred = Path(__file__).resolve().parent.parent.parent
    if (inferred / "build" / "capabilities.toml").is_file():
        return inferred

    cwd = Path.cwd().resolve()
    for candidate in (cwd, *cwd.parents):
        if (candidate / "build" / "capabilities.toml").is_file():
            return candidate

    raise DiscoveryError(
        "Unable to determine YouNiXNU workspace root (expected 'build/capabilities.toml')"
    )


def load_capabilities(top: Path) -> dict[str, Any]:
    cap_path = ensure_within_workspace(top / "build" / "capabilities.toml", top, "build/capabilities.toml")
    rel = rel_posix(cap_path, top)
    raw = load_toml_file(cap_path, rel)
    return validate_capabilities(raw, rel)


def discover_devices(top: Path) -> tuple[dict[str, DiscoveredDevice], dict[str, tuple[DiscoveredDevice, dict[str, Any]]]]:
    """Auto-discover device/*/*/products.toml and validate sibling device.toml & BoardConfig.toml."""
    devices_by_codename: dict[str, DiscoveredDevice] = {}
    products_index: dict[str, tuple[DiscoveredDevice, dict[str, Any]]] = {}

    device_root = top / "device"
    if not device_root.is_dir():
        return devices_by_codename, products_index

    for prod_path in sorted(device_root.glob("*/*/products.toml")):
        if not prod_path.is_file():
            continue
        dev_dir = prod_path.parent
        ensure_within_workspace(dev_dir, top, f"device/{dev_dir.parent.name}/{dev_dir.name}")
        codename = dev_dir.name
        vendor = dev_dir.parent.name
        rel_dir = rel_posix(dev_dir, top)

        dev_toml_path = dev_dir / "device.toml"
        board_toml_path = dev_dir / "BoardConfig.toml"
        if not dev_toml_path.is_file():
            raise DiscoveryError(f"{rel_dir}: missing sibling 'device.toml'")
        if not board_toml_path.is_file():
            raise DiscoveryError(f"{rel_dir}: missing sibling 'BoardConfig.toml'")

        ensure_within_workspace(dev_toml_path, top, f"{rel_dir}/device.toml")
        ensure_within_workspace(board_toml_path, top, f"{rel_dir}/BoardConfig.toml")
        ensure_within_workspace(prod_path, top, f"{rel_dir}/products.toml")

        dev_rel = rel_posix(dev_toml_path, top)
        board_rel = rel_posix(board_toml_path, top)
        prod_rel = rel_posix(prod_path, top)

        dev_cfg = validate_device(
            load_toml_file(dev_toml_path, dev_rel),
            dev_rel,
            expected_vendor=vendor,
            expected_codename=codename,
        )
        board_cfg = validate_board_config(
            load_toml_file(board_toml_path, board_rel),
            board_rel,
        )
        prod_cfg = validate_products(
            load_toml_file(prod_path, prod_rel),
            prod_rel,
            expected_device_codename=codename,
        )

        if codename in devices_by_codename:
            prev = devices_by_codename[codename]
            raise DiscoveryError(
                f"Duplicate device codename '{codename}' in '{prev.rel_dir}' and '{rel_dir}'"
            )

        disc = DiscoveredDevice(
            vendor=vendor,
            codename=codename,
            device_dir=dev_dir,
            rel_dir=rel_dir,
            device_cfg=dev_cfg,
            board_cfg=board_cfg,
            products_cfg=prod_cfg,
            device_file=dev_rel,
            board_file=board_rel,
            products_file=prod_rel,
        )
        devices_by_codename[codename] = disc

        for prod in prod_cfg["products"]:
            pname = prod["name"]
            if pname in products_index:
                prev_dev, _ = products_index[pname]
                raise DiscoveryError(
                    f"Duplicate product '{pname}' declared in '{prev_dev.products_file}' and '{prod_rel}'"
                )
            products_index[pname] = (disc, prod)

    return devices_by_codename, products_index


def resolve_search_dirs(top: Path, env_var: str, defaults: list[str]) -> tuple[list[Path], bool]:
    raw = os.environ.get(env_var)
    if raw is not None and raw.strip():
        dirs: list[Path] = []
        for item in raw.split(":"):
            item = item.strip()
            if not item:
                continue
            p = Path(item)
            dirs.append(p if p.is_absolute() else (top / p))
        return dirs, True
    return [top / rel for rel in defaults], False


def discover_os_profiles(top: Path) -> tuple[dict[str, DiscoveredOSProfile], bool]:
    search_dirs, is_env_override = resolve_search_dirs(
        top,
        "UNI_OS_PROFILE_DIRS",
        ["profiles/os", ".repo/manifests/profiles/os"],
    )
    profiles: dict[str, DiscoveredOSProfile] = {}
    seen_realpaths: dict[str, Path] = {}

    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for toml_path in sorted(directory.glob("*.toml")):
            if not toml_path.is_file():
                continue
            if not is_env_override:
                ensure_within_workspace(toml_path, top, f"os_profile:{toml_path.name}")
            real = toml_path.resolve()
            os_id = toml_path.stem
            rel = rel_posix(toml_path, top)
            if os_id in profiles:
                if seen_realpaths[os_id] == real:
                    continue
                raise DiscoveryError(
                    f"Duplicate OS profile '{os_id}' found in '{profiles[os_id].rel_path}' and '{rel}'"
                )
            cfg = validate_os_profile(load_toml_file(toml_path, rel), rel, expected_id=os_id)
            profiles[os_id] = DiscoveredOSProfile(
                os_id=os_id,
                path=toml_path,
                rel_path=rel,
                config=cfg,
            )
            seen_realpaths[os_id] = real

    return profiles, is_env_override


def discover_other_device_variant_names(
    top: Path,
    all_devices: dict[str, DiscoveredDevice],
    active_codename: str,
) -> dict[str, list[str]]:
    """Return mapping variant_name -> [other_device_codenames] for clear cross-device errors."""
    mapping: dict[str, list[str]] = {}
    for codename, dev in all_devices.items():
        if codename == active_codename:
            continue
        vdir = dev.device_dir / "variants"
        if not vdir.is_dir():
            continue
        for p in sorted(vdir.glob("*.toml")):
            if p.is_file():
                mapping.setdefault(p.stem, []).append(codename)
    return mapping


def _load_workspace_release_policy(top: Path, capabilities: dict[str, Any]) -> tuple[dict[str, Any], str, Path | None]:
    default_path = top / ".repo" / "manifests" / "release-policy.toml"
    if default_path.is_file():
        ensure_within_workspace(default_path, top, ".repo/manifests/release-policy.toml")
        rel = rel_posix(default_path, top)
        policy = validate_release_policy(
            load_toml_file(default_path, rel), rel, capabilities=capabilities
        )
        return policy, rel, default_path
    return (
        {
            "schema_version": 1,
            "allowed_targets": [],
            "require_clean_worktree": True,
            "require_manifest_pins": True,
            "require_no_policy_override": True,
            "notes": "Default deny (no release-policy.toml present)",
        },
        "builtin-default-deny",
        None,
    )


def load_release_policy(top: Path, capabilities: dict[str, Any]) -> ReleasePolicyInfo:
    ws_policy, ws_source, ws_path = _load_workspace_release_policy(top, capabilities)
    ws_require_no_override = bool(ws_policy.get("require_no_policy_override", True))

    env_pol = os.environ.get("UNI_RELEASE_POLICY")
    if env_pol is not None and env_pol.strip():
        pol_path = Path(env_pol)
        if not pol_path.is_absolute():
            pol_path = top / pol_path
        if not pol_path.is_file():
            raise PolicyError("UNI_RELEASE_POLICY points to a non-existent file")
        rel = rel_posix(pol_path, top)
        label = rel if pol_path.resolve().is_relative_to(top.resolve()) else "env:UNI_RELEASE_POLICY"
        policy = validate_release_policy(
            load_toml_file(pol_path, label), label, capabilities=capabilities
        )
        return ReleasePolicyInfo(
            policy=policy,
            source=label,
            is_override=True,
            path=pol_path,
            workspace_require_no_policy_override=ws_require_no_override,
        )

    return ReleasePolicyInfo(
        policy=ws_policy,
        source=ws_source,
        is_override=False,
        path=ws_path,
        workspace_require_no_policy_override=ws_require_no_override,
    )
