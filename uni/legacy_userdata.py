# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Declarative userdata adapter for `m userdata` / `uni build userdata`.

Orchestrates legacy `unixnu build userdata` strictly across a subprocess
boundary with zero hardcoded device/OS/host names, private keys, or UUIDs.
Computes key-independent VerifiedRoot per-4KiB-block SHA-256 hash tables
directly from decrypted raw disk images and verifies both `image_sha256`
(`manifest.header.bin[56:88]`) and `table_hash` (`manifest.header.bin[88:120]`)
against committed signed policy headers without running `make-root-policies.py`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .discovery import (
    atomic_write_text,
    ensure_within_workspace,
    rel_posix,
    sha256_file,
)
from .errors import BuildExecutionError, SchemaError, UniError
from .legacy_kernel import (
    _APPEND_FALLBACK_PATH_DIRS,
    _DARWIN_CA_BUNDLE_CANDIDATES,
    _PREPEND_KEG_PATH_DIRS,
    _run_logged_step,
    _safe_symlink,
    _substitute_placeholders,
    parse_strict_positive_int,
    resolve_jobs,
)
from .legacy_package import (
    _assemble_package_legacy_device,
    _assemble_package_legacy_tree,
    _decrypt_aea_via_subprocess,
    _find_staged_unixnu_work_dir,
    _refuse_symlink,
    _stage_clean_symlink_dir,
)
from .log import Logger
from .provenance import write_json_clean
from .schema import HEX64_RE

GIB = 1024 ** 3
MIB = 1024 ** 2
BLOCK_SIZE = 4096
STREAM_CHUNK = 8 * MIB
DEFAULT_RESERVE_MIB = 1024
DEFAULT_GUARD_BLOCKS = 1024
MAX_DATA_GIB = 1024
MANIFEST_HEADER_BYTES = 544
MANIFEST_MAGIC = b"VROOT01\x00"
UDIF_TRAILER_BYTES = 512
SHNGROOT_MAGIC = b"SHNGROOT"

# Subprocess helper to resolve an IPSW component to a plain decrypted disk image via legacy Ipsw.disk_image
# (strict GPL/APSL process boundary; reuses cached plain .dmg + .json sidecars without re-downloading .aea).
_SUBPROCESS_RESOLVE_DISK_IMAGE = """
import json, sys
from pathlib import Path

scripts_dir = sys.argv[1]
component = sys.argv[2]
cli_args = sys.argv[3:]
sys.path.insert(0, scripts_dir)

from unixnu import cli as legacy_cli
from unixnu.config import Context
from unixnu.ipsw import Ipsw

parsed = legacy_cli.parser().parse_args(["ipsw", *cli_args, "fetch", component])
ctx = Context(parsed)
source = Ipsw(ctx)
member = source.member(component)
plain = Path(source.disk_image(component)).resolve()

aea_path = None
aea_json = None
dmg_json = None
if member.endswith(".aea"):
    cand_aea = (source.cache / Path(member).name).resolve()
    cand_aea_json = cand_aea.with_suffix(cand_aea.suffix + ".json")
    cand_dmg_json = plain.with_suffix(plain.suffix + ".json")
    if cand_aea.is_file():
        aea_path = str(cand_aea)
    if cand_aea_json.is_file():
        aea_json = str(cand_aea_json)
    if cand_dmg_json.is_file():
        dmg_json = str(cand_dmg_json)
else:
    cand_dmg_json = plain.with_suffix(plain.suffix + ".json")
    if cand_dmg_json.is_file():
        dmg_json = str(cand_dmg_json)

print(json.dumps({
    "__uni_disk_image__": True,
    "component": component,
    "member": member,
    "dmg": str(plain),
    "aea": aea_path,
    "dmg_json": dmg_json,
    "aea_json": aea_json,
}), flush=True)
"""

# Subprocess helper to stream raw blocks from a UDIF DMG on non-Darwin hosts via legacy unixnu.udif
# and write VerifiedRoot per-4KiB-block SHA-256 table without importing legacy code into build/.
_SUBPROCESS_UDIF_VROOT_HASH = """
import hashlib, json, os, sys, tempfile
from pathlib import Path

scripts_dir = sys.argv[1]
dmg_path = Path(sys.argv[2])
out_path = Path(sys.argv[3])
sys.path.insert(0, scripts_dir)

from unixnu import udif

BLOCK = 4096
img = udif.Image(dmg_path)
if img.size <= 0:
    raise SystemExit(f"UDIF image raw size {img.size} is not positive")

image_hasher = hashlib.sha256()
table_hasher = hashlib.sha256()
total = 0
blocks = 0
buf = bytearray()

out_path.parent.mkdir(parents=True, exist_ok=True)
fd, tmp_name = tempfile.mkstemp(prefix=".vroot.", suffix=".tmp", dir=str(out_path.parent))
try:
    with os.fdopen(fd, "wb") as fh:
        for chunk in img.blocks():
            if not chunk:
                continue
            image_hasher.update(chunk)
            total += len(chunk)
            buf.extend(chunk)
            full_len = (len(buf) // BLOCK) * BLOCK
            if full_len:
                mv = memoryview(buf)
                out_batch = bytearray((full_len // BLOCK) * 32)
                pos = 0
                for off in range(0, full_len, BLOCK):
                    d = hashlib.sha256(mv[off : off + BLOCK]).digest()
                    out_batch[pos : pos + 32] = d
                    pos += 32
                    blocks += 1
                fh.write(out_batch)
                table_hasher.update(out_batch)
                del mv
                del buf[:full_len]
        # Apple's older iPadOS/iOS disk images are 512-byte-sector images whose
        # raw size is not always a 4 KiB multiple.  The signed VROOT policy's
        # block count is ceil(image_bytes / 4096), so the final partial block is
        # hashed as its actual bytes.  image_sha256 remains over the
        # exact raw bytes.
        if buf:
            digest = hashlib.sha256(bytes(buf)).digest()
            fh.write(digest)
            table_hasher.update(digest)
            blocks += 1
            buf.clear()
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_name, out_path)
except BaseException:
    try:
        os.unlink(tmp_name)
    except OSError:
        pass
    raise

if total != img.size:
    raise SystemExit(f"UDIF read {total} bytes, expected {img.size}")

print(json.dumps({
    "__uni_vroot_hash__": True,
    "image_bytes": total,
    "blocks": blocks,
    "image_sha256": image_hasher.hexdigest(),
    "table_sha256": table_hasher.hexdigest(),
}), flush=True)
"""


def parse_manifest_header(path: Path) -> dict[str, Any]:
    """Parse and validate a 544-byte VerifiedRoot signed policy header."""
    if not path.is_file():
        raise BuildExecutionError(f"VerifiedRoot manifest header not found: '{path.name}'")
    raw = path.read_bytes()
    if len(raw) != MANIFEST_HEADER_BYTES:
        raise BuildExecutionError(
            f"Invalid manifest.header.bin '{path.name}': expected {MANIFEST_HEADER_BYTES} bytes, got {len(raw)}"
        )
    if raw[:8] != MANIFEST_MAGIC:
        raise BuildExecutionError(
            f"Invalid manifest.header.bin '{path.name}': bad magic {raw[:8]!r} (expected {MANIFEST_MAGIC!r})"
        )
    return {
        "bytes": len(raw),
        "image_sha256": raw[56:88].hex(),
        "table_sha256": raw[88:120].hex(),
        "trusted_key_sha256": raw[120:152].hex(),
    }


def _store_blocks(pages: int) -> int:
    bitmap = (pages + 8 * BLOCK_SIZE - 1) // (8 * BLOCK_SIZE)
    return 1 + bitmap + pages


def compute_partition_budget(
    *,
    partition_gib: int,
    root_image_bytes: int,
    guard_blocks: int = DEFAULT_GUARD_BLOCKS,
    reserve_mib: int = DEFAULT_RESERVE_MIB,
) -> dict[str, int]:
    """Compute remaining userdata partition budget and max_data_gib (matches seed-data-grow)."""
    if isinstance(partition_gib, bool) or not isinstance(partition_gib, int) or partition_gib <= 0:
        raise SchemaError(f"Invalid partition_gib '{partition_gib}': must be a positive integer")
    if isinstance(root_image_bytes, bool) or not isinstance(root_image_bytes, int) or root_image_bytes <= 0:
        raise BuildExecutionError(f"Invalid root_image_bytes '{root_image_bytes}': must be > 0")
    if isinstance(guard_blocks, bool) or not isinstance(guard_blocks, int) or guard_blocks <= 0:
        raise SchemaError(f"Invalid guard_blocks '{guard_blocks}': must be > 0")
    if isinstance(reserve_mib, bool) or not isinstance(reserve_mib, int) or reserve_mib <= 0:
        raise SchemaError(f"Invalid reserve_mib '{reserve_mib}': must be > 0")

    partition_bytes = partition_gib * GIB
    root_blocks = (root_image_bytes + BLOCK_SIZE - 1) // BLOCK_SIZE
    reserved_bytes = (root_blocks + guard_blocks) * BLOCK_SIZE + reserve_mib * MIB
    avail_bytes = partition_bytes - reserved_bytes
    if avail_bytes <= 0:
        raise BuildExecutionError(
            f"Userdata partition ({partition_gib} GiB = {partition_bytes} B) is too small for "
            f"root image ({root_image_bytes} B) plus guard ({guard_blocks} blocks) and reserve ({reserve_mib} MiB)"
        )
    max_fit_gib = avail_bytes // GIB
    while max_fit_gib > 0 and _store_blocks(max_fit_gib * GIB // BLOCK_SIZE) * BLOCK_SIZE > avail_bytes:
        max_fit_gib -= 1
    max_data_gib = max_fit_gib - 1
    if max_data_gib < 3 or max_data_gib > MAX_DATA_GIB:
        raise BuildExecutionError(
            f"Computed max_data_gib ({max_data_gib} GiB) for {partition_gib} GiB partition "
            f"is outside supported range 3..{MAX_DATA_GIB} GiB"
        )
    return {
        "partition_gib": partition_gib,
        "partition_bytes": partition_bytes,
        "root_image_bytes": root_image_bytes,
        "guard_blocks": guard_blocks,
        "reserve_mib": reserve_mib,
        "avail_bytes": avail_bytes,
        "max_fit_gib": max_fit_gib,
        "max_data_gib": max_data_gib,
    }


def _is_udif_image(path: Path) -> bool:
    size = path.stat().st_size
    if size < UDIF_TRAILER_BYTES:
        return False
    with path.open("rb") as fh:
        fh.seek(size - UDIF_TRAILER_BYTES)
        return fh.read(4) == b"koly"


def _hash_raw_stream_to_vroot(
    stream_fh: Any,
    expected_size: int,
    out_path: Path,
    *,
    label: str,
) -> dict[str, Any]:
    """Stream raw bytes from a binary handle into a VerifiedRoot per-4KiB SHA-256 hashes.bin."""
    if expected_size <= 0:
        raise BuildExecutionError(f"{label}: raw disk image size {expected_size} is not positive")
    image_hasher = hashlib.sha256()
    table_hasher = hashlib.sha256()
    done = 0
    blocks = 0
    buf = bytearray()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vroot.", suffix=".tmp", dir=str(out_path.parent))
    try:
        with os.fdopen(fd, "wb") as out_fh:
            while done < expected_size:
                want = min(STREAM_CHUNK, expected_size - done)
                chunk = stream_fh.read(want)
                if not chunk:
                    raise BuildExecutionError(
                        f"{label}: short read at byte {done} (expected {expected_size} bytes)"
                    )
                image_hasher.update(chunk)
                done += len(chunk)
                buf.extend(chunk)
                full_len = (len(buf) // BLOCK_SIZE) * BLOCK_SIZE
                if full_len:
                    mv = memoryview(buf)
                    batch = bytearray((full_len // BLOCK_SIZE) * 32)
                    pos = 0
                    for off in range(0, full_len, BLOCK_SIZE):
                        batch[pos : pos + 32] = hashlib.sha256(mv[off : off + BLOCK_SIZE]).digest()
                        pos += 32
                        blocks += 1
                    out_fh.write(batch)
                    table_hasher.update(batch)
                    del mv
                    del buf[:full_len]
            if buf:
                # Match the signed VROOT block count (ceil of the raw image
                # size); the final partial block is hashed as its actual bytes.
                digest = hashlib.sha256(bytes(buf)).digest()
                out_fh.write(digest)
                table_hasher.update(digest)
                blocks += 1
                buf.clear()
            out_fh.flush()
            os.fsync(out_fh.fileno())
        os.replace(tmp_name, out_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    return {
        "image_bytes": done,
        "blocks": blocks,
        "image_sha256": image_hasher.hexdigest(),
        "table_sha256": table_hasher.hexdigest(),
    }


def _hash_udif_via_hdiutil(dmg_path: Path, out_path: Path) -> dict[str, Any]:
    """Attach a UDIF DMG read-only via macOS hdiutil and stream /dev/rdiskN into hashes.bin."""
    info_proc = subprocess.run(
        ["hdiutil", "imageinfo", "-plist", str(dmg_path)],
        capture_output=True,
        check=False,
    )
    if info_proc.returncode != 0:
        err = (info_proc.stderr or info_proc.stdout).decode("utf-8", errors="replace").strip()
        raise BuildExecutionError(f"hdiutil imageinfo failed for '{dmg_path.name}': {err}")
    total_bytes = int(plistlib.loads(info_proc.stdout)["Size Information"]["Total Bytes"])

    attach_proc = subprocess.run(
        ["hdiutil", "attach", "-nomount", "-readonly", "-noverify", "-noautofsck", str(dmg_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if attach_proc.returncode != 0:
        err = (attach_proc.stderr or attach_proc.stdout).strip()
        raise BuildExecutionError(f"hdiutil attach failed for '{dmg_path.name}': {err}")

    device: str | None = None
    for line in attach_proc.stdout.splitlines():
        m = re.match(r"(/dev/disk\d+)\s", line)
        if m:
            device = m.group(1)
            break
    if not device:
        raise BuildExecutionError(f"hdiutil attach did not return a disk device for '{dmg_path.name}'")

    raw_dev = device.replace("/dev/disk", "/dev/rdisk", 1)
    try:
        with open(raw_dev, "rb", buffering=0) as fh:
            return _hash_raw_stream_to_vroot(fh, total_bytes, out_path, label=dmg_path.name)
    finally:
        det = subprocess.run(["hdiutil", "detach", device], capture_output=True, check=False)
        if det.returncode != 0:
            subprocess.run(["hdiutil", "detach", device, "-force"], capture_output=True, check=False)


def _hash_udif_via_subprocess(
    *,
    dmg_path: Path,
    out_path: Path,
    legacy_tree: Path,
    env: dict[str, str],
    log_path: Path,
    logger: Logger,
) -> dict[str, Any]:
    """Decode UDIF DMG blocks on non-Darwin hosts across the GPL/APSL subprocess boundary."""
    scripts_dir = legacy_tree / "scripts"
    if not (scripts_dir / "unixnu" / "udif.py").is_file():
        raise BuildExecutionError(
            f"UDIF disk image '{dmg_path.name}' requires legacy unixnu/udif.py on non-Darwin hosts"
        )
    _run_logged_step(
        step_name=f"vroot-udif-{out_path.stem}",
        cmd=[
            sys.executable,
            "-B",
            "-c",
            _SUBPROCESS_UDIF_VROOT_HASH,
            str(scripts_dir),
            str(dmg_path),
            str(out_path),
        ],
        cwd=legacy_tree,
        env=env,
        log_path=log_path,
        logger=logger,
    )
    for raw_line in reversed(log_path.read_text(encoding="utf-8", errors="replace").splitlines()):
        stripped = raw_line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("__uni_vroot_hash__") is True:
            return {
                "image_bytes": int(obj["image_bytes"]),
                "blocks": int(obj["blocks"]),
                "image_sha256": str(obj["image_sha256"]),
                "table_sha256": str(obj["table_sha256"]),
            }
    raise BuildExecutionError(
        f"UDIF hash subprocess exited 0 without returning digest summary (see '{log_path.name}')"
    )


def generate_and_verify_vroot_hashes(
    *,
    object_name: str,
    dmg_path: Path,
    manifest_header_path: Path,
    hashes_out_path: Path,
    dmg_json_path: Path | None = None,
    legacy_tree: Path | None = None,
    env: dict[str, str] | None = None,
    log_path: Path | None = None,
    logger: Logger | None = None,
) -> dict[str, Any]:
    """Generate key-independent per-4KiB SHA-256 hashes.bin and verify against manifest.header.bin.

    Verifies:
      - image_sha256 == manifest.header.bin[56:88]
      - sha256(hashes.bin) == manifest.header.bin[88:120]
    Never runs make-root-policies.py and never requires a private key.
    """
    header = parse_manifest_header(manifest_header_path)
    if not dmg_path.is_file():
        raise BuildExecutionError(f"Decrypted disk image missing for '{object_name}': '{dmg_path.name}'")

    dmg_stat = dmg_path.stat()
    dmg_json_sha: str | None = None
    if dmg_json_path is not None and dmg_json_path.is_file():
        try:
            dmeta = json.loads(dmg_json_path.read_text(encoding="utf-8"))
            cand = dmeta.get("sha256")
            if isinstance(cand, str) and HEX64_RE.fullmatch(cand.lower()):
                dmg_json_sha = cand.lower()
        except (OSError, json.JSONDecodeError):
            dmg_json_sha = None

    meta_path = hashes_out_path.with_suffix(".meta.json")
    if (
        dmg_json_sha is not None
        and hashes_out_path.is_file()
        and meta_path.is_file()
    ):
        try:
            cached = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            cached = {}
        if (
            cached.get("dmg_name") == dmg_path.name
            and cached.get("dmg_size") == dmg_stat.st_size
            and cached.get("dmg_mtime_ns") == dmg_stat.st_mtime_ns
            and cached.get("dmg_json_sha256") == dmg_json_sha
            and cached.get("image_sha256") == header["image_sha256"]
            and cached.get("table_sha256") == header["table_sha256"]
            and sha256_file(hashes_out_path) == header["table_sha256"]
        ):
            return {
                "name": object_name,
                "hashes_path": hashes_out_path,
                "hashes_bytes": hashes_out_path.stat().st_size,
                "image_bytes": int(cached["image_bytes"]),
                "blocks": int(cached["blocks"]),
                "image_sha256": header["image_sha256"],
                "table_sha256": header["table_sha256"],
                "trusted_key_sha256": header["trusted_key_sha256"],
                "cached": True,
            }

    if _is_udif_image(dmg_path):
        if sys.platform == "darwin":
            computed = _hash_udif_via_hdiutil(dmg_path, hashes_out_path)
        else:
            if legacy_tree is None or env is None or log_path is None:
                raise BuildExecutionError(
                    f"UDIF disk image '{dmg_path.name}' requires staged legacy_tree on non-Darwin hosts"
                )
            computed = _hash_udif_via_subprocess(
                dmg_path=dmg_path,
                out_path=hashes_out_path,
                legacy_tree=legacy_tree,
                env=env,
                log_path=log_path,
                logger=logger if logger is not None else Logger(),
            )
    else:
        with dmg_path.open("rb") as fh:
            computed = _hash_raw_stream_to_vroot(
                fh, dmg_stat.st_size, hashes_out_path, label=dmg_path.name
            )

    actual_image_sha = computed["image_sha256"].lower()
    actual_table_sha = computed["table_sha256"].lower()
    if actual_image_sha != header["image_sha256"]:
        hashes_out_path.unlink(missing_ok=True)
        meta_path.unlink(missing_ok=True)
        raise BuildExecutionError(
            f"VerifiedRoot image_sha256 mismatch for '{object_name}' against manifest.header.bin[56:88]: "
            f"expected {header['image_sha256']}, got {actual_image_sha}"
        )
    if actual_table_sha != header["table_sha256"]:
        hashes_out_path.unlink(missing_ok=True)
        meta_path.unlink(missing_ok=True)
        raise BuildExecutionError(
            f"VerifiedRoot table_hash mismatch for '{object_name}' against manifest.header.bin[88:120]: "
            f"expected {header['table_sha256']}, got {actual_table_sha}"
        )

    hashes_bytes = hashes_out_path.stat().st_size
    expected_table_bytes = int(computed["blocks"]) * 32
    if hashes_bytes != expected_table_bytes:
        hashes_out_path.unlink(missing_ok=True)
        meta_path.unlink(missing_ok=True)
        raise BuildExecutionError(
            f"VerifiedRoot hashes.bin size mismatch for '{object_name}': "
            f"expected {expected_table_bytes} B, got {hashes_bytes} B"
        )

    if dmg_json_sha is not None:
        meta_obj = {
            "dmg_name": dmg_path.name,
            "dmg_size": dmg_stat.st_size,
            "dmg_mtime_ns": dmg_stat.st_mtime_ns,
            "dmg_json_sha256": dmg_json_sha,
            "image_bytes": int(computed["image_bytes"]),
            "blocks": int(computed["blocks"]),
            "image_sha256": actual_image_sha,
            "table_sha256": actual_table_sha,
            "trusted_key_sha256": header["trusted_key_sha256"],
        }
        atomic_write_text(meta_path, json.dumps(meta_obj, indent=2) + "\n")

    return {
        "name": object_name,
        "hashes_path": hashes_out_path,
        "hashes_bytes": hashes_bytes,
        "image_bytes": int(computed["image_bytes"]),
        "blocks": int(computed["blocks"]),
        "image_sha256": actual_image_sha,
        "table_sha256": actual_table_sha,
        "trusted_key_sha256": header["trusted_key_sha256"],
        "cached": False,
    }


def _safe_delete_aea_if_verified(
    *,
    shared_ipsw_dir: Path,
    dmg_path: Path,
    aea_path: Path | None,
    dmg_json_path: Path | None,
    aea_json_path: Path | None,
) -> bool:
    """Delete .dmg.aea ONLY after plain .dmg + .dmg.json + .dmg.aea.json are verified intact.

    Never deletes .dmg.json or .dmg.aea.json sidecars so legacy ipsw.py continues to reuse
    the decrypted plain .dmg without re-downloading the archive.
    """
    if aea_path is None or not aea_path.exists() or aea_path.is_symlink():
        return False
    if not dmg_path.is_file() or dmg_path.is_symlink():
        return False
    if dmg_json_path is None or not dmg_json_path.is_file() or dmg_json_path.is_symlink():
        return False
    if aea_json_path is None or not aea_json_path.is_file() or aea_json_path.is_symlink():
        return False

    aea_resolved = aea_path.resolve()
    dmg_resolved = dmg_path.resolve()
    if dmg_resolved.parent != aea_resolved.parent:
        return False

    allowed_roots = [shared_ipsw_dir.resolve()]
    ext_cache = os.environ.get("UNI_IPSW_CACHE_DIR")
    if ext_cache and ext_cache.strip():
        allowed_roots.append(Path(ext_cache.strip()).expanduser().resolve())
    in_allowed_cache = False
    for root in allowed_roots:
        try:
            aea_resolved.relative_to(root)
            in_allowed_cache = True
            break
        except ValueError:
            continue
    if not in_allowed_cache:
        return False

    try:
        dmg_meta = json.loads(dmg_json_path.read_text(encoding="utf-8"))
        aea_meta = json.loads(aea_json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False

    dmg_sha = str(dmg_meta.get("sha256") or "").lower()
    aea_sha = str(aea_meta.get("sha256") or "").lower()
    recorded_aea_sha = str(dmg_meta.get("aea_sha256") or "").lower()
    if (
        not HEX64_RE.fullmatch(dmg_sha)
        or not HEX64_RE.fullmatch(aea_sha)
        or recorded_aea_sha != aea_sha
        or dmg_meta.get("size") != dmg_path.stat().st_size
    ):
        return False

    if sha256_file(dmg_path) != dmg_sha:
        return False

    aea_path.unlink()
    return True


def _safe_delete_decrypted_dmgs(shared_ipsw_dir: Path, dmg_paths: list[Path]) -> list[str]:
    """Delete decrypted .dmg files strictly inside out/ipsw/ after userdata-root.img is verified."""
    ipsw_res = shared_ipsw_dir.resolve()
    removed: list[str] = []
    seen: set[Path] = set()
    for p in dmg_paths:
        if p in seen or not p.is_file() or p.is_symlink():
            continue
        seen.add(p)
        try:
            rel = p.resolve().relative_to(ipsw_res)
        except ValueError:
            continue
        p.unlink()
        removed.append(rel.as_posix())
    return removed


def _resolve_manifest_header_path(
    *,
    top: Path,
    device_dir_rel: str | None,
    manifest_header_rel: str,
    label: str,
) -> Path:
    """Resolve manifest_header_rel against device_dir_rel first, then workspace root."""
    if device_dir_rel:
        cand = top / device_dir_rel / manifest_header_rel
        if cand.exists() or cand.is_symlink():
            return ensure_within_workspace(cand, top, label)
    cand_ws = top / manifest_header_rel
    if cand_ws.exists() or cand_ws.is_symlink():
        return ensure_within_workspace(cand_ws, top, label)
    raise BuildExecutionError(
        f"VerifiedRoot manifest header '{manifest_header_rel}' not found for {label}"
    )


def _build_userdata_env(
    *,
    top: Path,
    legacy_tree: Path,
    legacy_device: Path,
    unixnu_out: Path,
    adapter_cfg: dict[str, Any],
    ud_cfg: dict[str, Any],
    jobs: int,
) -> dict[str, str]:
    """Build clean subprocess environment for userdata steps (zero leaked secrets)."""
    caller_segs = [s for s in os.environ.get("PATH", "").split(os.pathsep) if s]
    fallback_dirs = [
        d for d in (*_APPEND_FALLBACK_PATH_DIRS, *_PREPEND_KEG_PATH_DIRS) if Path(d).is_dir()
    ]
    ordered_path: list[str] = []
    for seg in [*caller_segs, *fallback_dirs]:
        if seg not in ordered_path:
            ordered_path.append(seg)

    scrub_exact = {"UNIXNU_LAB_USER", "UNIXNU_LAB_PASSWORD", "UNI_PKG_USER_STDIN"}
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("XNU_") and k not in scrub_exact
    }
    env["PATH"] = os.pathsep.join(ordered_path)
    env["LC_ALL"] = "C"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    pycache_dir = legacy_tree.parent / ".cache" / "pycache"
    pycache_dir.mkdir(parents=True, exist_ok=True)
    env["PYTHONPYCACHEPREFIX"] = str(pycache_dir)
    env["JOBS"] = str(jobs)
    env["UNI_JOBS"] = str(jobs)
    env["UNIXNU_ROOT"] = str(legacy_tree)
    env["UNIXNU_DEVICE"] = str(legacy_device)
    env["UNIXNU_OUT"] = str(unixnu_out)

    if sys.platform == "darwin" and not env.get("SSL_CERT_FILE"):
        for ca_cand in _DARWIN_CA_BUNDLE_CANDIDATES:
            if Path(ca_cand).is_file():
                env["SSL_CERT_FILE"] = ca_cand
                break

    for k, v in (ud_cfg.get("extra_env") or {}).items():
        env[k] = _substitute_placeholders(str(v), legacy_tree=legacy_tree, top=top)

    for k, v in (adapter_cfg.get("env") or {}).items():
        if k.startswith("UNIXNU_") and k not in env:
            env[k] = _substitute_placeholders(str(v), legacy_tree=legacy_tree, top=top)

    return env


def _resolve_ipsw_disk_image(
    *,
    legacy_tree: Path,
    unixnu_base: list[str],
    unixnu_common: list[str],
    component: str,
    env: dict[str, str],
    log_dir: Path,
    logger: Logger,
) -> tuple[dict[str, Path | None], float]:
    """Resolve an IPSW member to a plain decrypted disk image across subprocess boundary."""
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", component)
    scripts_dir = legacy_tree / "scripts"
    log_path = log_dir / f"ipsw-resolve-{slug}.log"

    if (scripts_dir / "unixnu" / "ipsw.py").is_file() and (scripts_dir / "unixnu" / "cli.py").is_file():
        _, elapsed = _run_logged_step(
            step_name=f"ipsw-resolve-{slug}",
            cmd=[
                sys.executable,
                "-B",
                "-c",
                _SUBPROCESS_RESOLVE_DISK_IMAGE,
                str(scripts_dir),
                component,
                *unixnu_common,
            ],
            cwd=legacy_tree,
            env=env,
            log_path=log_path,
            logger=logger,
        )
        for raw_line in reversed(log_path.read_text(encoding="utf-8", errors="replace").splitlines()):
            stripped = raw_line.strip()
            if not stripped.startswith("{"):
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and obj.get("__uni_disk_image__") is True:
                dmg = Path(obj["dmg"])
                if not dmg.is_file():
                    raise BuildExecutionError(
                        f"ipsw-resolve-{slug} returned missing disk image '{dmg.name}'"
                    )
                return (
                    {
                        "dmg": dmg,
                        "aea": Path(obj["aea"]) if obj.get("aea") else None,
                        "dmg_json": Path(obj["dmg_json"]) if obj.get("dmg_json") else None,
                        "aea_json": Path(obj["aea_json"]) if obj.get("aea_json") else None,
                    },
                    elapsed,
                )
        raise BuildExecutionError(
            f"ipsw-resolve-{slug} exited 0 without returning a disk image record (see '{log_path.name}')"
        )

    # Fallback path for minimal/mock unixnu entrypoints without scripts/unixnu/ipsw.py
    _, elapsed = _run_logged_step(
        step_name=f"ipsw-fetch-{slug}",
        cmd=[*unixnu_base, "ipsw", *unixnu_common, "fetch", component],
        cwd=legacy_tree,
        env=env,
        log_path=log_path,
        logger=logger,
    )
    fetched: Path | None = None
    for raw_line in reversed(log_path.read_text(encoding="utf-8", errors="replace").splitlines()):
        cand_text = raw_line.strip()
        if not cand_text:
            continue
        cand_p = Path(cand_text)
        if cand_p.is_file():
            fetched = cand_p
            break
    if fetched is None:
        raise BuildExecutionError(
            f"ipsw-fetch-{slug} exited 0 without returning an existing image file (see '{log_path.name}')"
        )
    aea_p: Path | None = None
    aea_j: Path | None = None
    if fetched.suffix == ".aea":
        aea_p = fetched
        cand_aj = aea_p.with_suffix(aea_p.suffix + ".json")
        if cand_aj.is_file():
            aea_j = cand_aj
        fetched, dec_elapsed = _decrypt_aea_via_subprocess(
            legacy_tree=legacy_tree,
            aea_path=fetched,
            env=env,
            log_path=log_dir / f"ipsw-decrypt-{slug}.log",
            logger=logger,
        )
        elapsed += dec_elapsed
    else:
        cand_aea = fetched.with_suffix(fetched.suffix + ".aea")
        if cand_aea.is_file():
            aea_p = cand_aea
        cand_aj = fetched.with_suffix(fetched.suffix + ".aea.json")
        if cand_aj.is_file():
            aea_j = cand_aj
    cand_dj = fetched.with_suffix(fetched.suffix + ".json")
    return (
        {
            "dmg": fetched,
            "aea": aea_p,
            "dmg_json": cand_dj if cand_dj.is_file() else None,
            "aea_json": aea_j,
        },
        elapsed,
    )


def run_legacy_userdata_build(
    *,
    top: Path,
    out_dir: Path,
    effective_config_path: Path,
    dry_run: bool = False,
    jobs: int | None = None,
    partition_gib: int | None = None,
    compress: bool | None = None,
    delete_aea_after: bool = False,
    delete_decrypted_after: bool = False,
    logger: Logger | None = None,
) -> dict[str, Any]:
    """Execute or dry-run the declarative userdata build pipeline."""
    log_obj = logger if logger is not None else Logger()
    eff = json.loads(effective_config_path.read_text(encoding="utf-8"))
    ud_cfg = eff.get("userdata") or {}
    if not ud_cfg:
        raise BuildExecutionError(
            "Target has no declarative [userdata] configuration; "
            "configure [product.releases.<rel>.userdata] before running `m userdata`"
        )
    pkg_cfg = eff.get("package") or {}
    adapter_cfg = (eff.get("kernel") or {}).get("legacy_adapter") or {}

    eff_jobs = resolve_jobs(jobs)

    # Resolve partition_gib: CLI > config (optional)
    eff_partition_gib: int | None = None
    if partition_gib is not None:
        if isinstance(partition_gib, bool) or not isinstance(partition_gib, int) or partition_gib <= 0:
            raise SchemaError(f"Invalid --partition-gib '{partition_gib}': must be a positive integer")
        eff_partition_gib = partition_gib
    elif ud_cfg.get("default_partition_gib") is not None:
        eff_partition_gib = int(ud_cfg["default_partition_gib"])

    reserve_mib = int(ud_cfg.get("reserve_mib", DEFAULT_RESERVE_MIB))
    guard_blocks = int(ud_cfg.get("guard_blocks", DEFAULT_GUARD_BLOCKS))
    eff_compress = bool(ud_cfg.get("compress", False)) if compress is None else bool(compress)

    if eff_compress and not dry_run and shutil.which("zstd") is None:
        raise BuildExecutionError("m userdata --compress requires 'zstd' in PATH")

    # Inherit non-overridden staging hints cleanly from package / legacy_adapter
    eff_legacy_root = ud_cfg.get("legacy_root") or pkg_cfg.get("legacy_root")
    eff_device_dir_rel = (
        ud_cfg.get("device_dir_rel")
        or pkg_cfg.get("device_dir_rel")
        or adapter_cfg.get("device_dir_rel")
        or (eff.get("device") or {}).get("device_dir")
    )
    eff_os_arg = ud_cfg.get("os_arg") or pkg_cfg.get("os_arg")
    eff_os_profile_rel = ud_cfg.get("os_profile_rel") or pkg_cfg.get("os_profile_rel")

    merged_symlink_maps = dict(pkg_cfg.get("symlink_maps") or {})
    merged_symlink_maps.update(ud_cfg.get("symlink_maps") or {})
    merged_cow_dirs = list(ud_cfg.get("cow_dirs") or [])
    merged_dev_sdc = {
        k: list(v) for k, v in (pkg_cfg.get("device_symlink_dir_contents") or {}).items()
    }
    for k, v in (ud_cfg.get("device_symlink_dir_contents") or {}).items():
        merged_dev_sdc[k] = list(v)
    merged_local_modules = dict(pkg_cfg.get("local_modules") or {})
    merged_local_modules.update(ud_cfg.get("local_modules") or {})

    # Validate all declared VerifiedRoot policy headers up front (even on --dry-run)
    raw_objects = ud_cfg.get("objects") or []
    resolved_objects: list[dict[str, Any]] = []
    for idx, obj in enumerate(raw_objects):
        hdr_path = _resolve_manifest_header_path(
            top=top,
            device_dir_rel=eff_device_dir_rel,
            manifest_header_rel=obj["manifest_header_rel"],
            label=f"userdata.objects[{idx}].manifest_header_rel",
        )
        hdr_info = parse_manifest_header(hdr_path)
        resolved_objects.append(
            {
                "name": obj["name"],
                "ipsw_member": obj["ipsw_member"],
                "manifest_header_rel": rel_posix(hdr_path, top),
                "manifest_header_abs": hdr_path,
                "expected_image_sha256": hdr_info["image_sha256"],
                "expected_table_sha256": hdr_info["table_sha256"],
                "trusted_key_sha256": hdr_info["trusted_key_sha256"],
            }
        )

    # Validate output directory layout (symlink-safe)
    ud_root = out_dir / "userdata"
    _refuse_symlink(ud_root, "out/.../userdata")
    ud_root.mkdir(parents=True, exist_ok=True)
    for sub in ("logs", ".cache", "firmware-cache", "unixnu-out", "vroot"):
        p = ud_root / sub
        _refuse_symlink(p, f"userdata/{sub}")
        p.mkdir(parents=True, exist_ok=True)

    ud_logs = ud_root / "logs"
    firmware_cache = ud_root / "firmware-cache"
    ud_unixnu_out = ud_root / "unixnu-out"
    vroot_dir = ud_root / "vroot"

    shared_ipsw_dir = top / "out" / "ipsw"
    _refuse_symlink(top / "out", "out")
    _refuse_symlink(shared_ipsw_dir, "out/ipsw")
    shared_ipsw_dir.mkdir(parents=True, exist_ok=True)
    _safe_symlink(shared_ipsw_dir, ud_unixnu_out / "ipsw")

    legacy_tree = ud_root / "legacy-tree"
    legacy_device = ud_root / "legacy-device"

    planned_steps: list[str] = []
    for obj in resolved_objects:
        planned_steps.append(f"resolve-ipsw:{obj['ipsw_member']}")
        planned_steps.append(f"verify-vroot:{obj['name']}")
    planned_steps.append("unixnu-userdata")
    if eff_partition_gib is not None:
        planned_steps.append(f"validate-partition:{eff_partition_gib}gib")
    if eff_compress:
        planned_steps.append("compress-zstd")
    planned_steps.append("publish-userdata")
    if delete_decrypted_after:
        planned_steps.append("delete-decrypted-dmgs")

    plan_summary: dict[str, Any] = {
        "schema_version": 1,
        "dry_run": dry_run,
        "target": (eff.get("target") or {}).get("canonical"),
        "os_arg": eff_os_arg,
        "partition_gib": eff_partition_gib,
        "reserve_mib": reserve_mib,
        "guard_blocks": guard_blocks,
        "compress": eff_compress,
        "delete_aea_after": bool(delete_aea_after),
        "delete_decrypted_after": bool(delete_decrypted_after),
        "jobs": eff_jobs,
        "objects": [
            {
                "name": o["name"],
                "ipsw_member": o["ipsw_member"],
                "manifest_header": o["manifest_header_rel"],
                "expected_image_sha256": o["expected_image_sha256"],
                "expected_table_sha256": o["expected_table_sha256"],
                "trusted_key_sha256": o["trusted_key_sha256"],
            }
            for o in resolved_objects
        ],
        "planned_steps": planned_steps,
        "userdata_root": rel_posix(ud_root, top),
    }

    if dry_run:
        plan_path = ud_logs / "userdata-plan.json"
        write_json_clean(plan_path, plan_summary, top)
        return plan_summary

    # Stage isolated legacy-tree/ and legacy-device/ (real unixnu & device scripts, zero .git/.gitmodules)
    stage_view: dict[str, Any] = {
        "legacy_root": eff_legacy_root,
        "device_dir_rel": eff_device_dir_rel,
        "os_arg": eff_os_arg,
        "os_profile_rel": eff_os_profile_rel,
        "symlink_maps": merged_symlink_maps,
        "cow_dirs": merged_cow_dirs,
        "device_symlink_dir_contents": merged_dev_sdc,
    }
    patch_search_bases: list[Path] = []
    prod_dev_rel = (eff.get("device") or {}).get("device_dir")
    if prod_dev_rel:
        patch_search_bases.append(ensure_within_workspace(top / prod_dev_rel, top, "device.device_dir"))
    if eff_device_dir_rel:
        dev_abs = ensure_within_workspace(top / eff_device_dir_rel, top, "userdata.device_dir_rel")
        if dev_abs not in patch_search_bases:
            patch_search_bases.append(dev_abs)
    patch_search_bases.append(top)

    _assemble_package_legacy_tree(
        top=top,
        legacy_tree=legacy_tree,
        firmware_cache=firmware_cache,
        adapter_cfg=adapter_cfg,
        pkg_cfg=stage_view,
        patch_search_bases=patch_search_bases,
    )
    if eff_device_dir_rel:
        _assemble_package_legacy_device(
            top=top,
            legacy_device=legacy_device,
            legacy_tree=legacy_tree,
            firmware_cache=firmware_cache,
            device_dir_rel=eff_device_dir_rel,
            adapter_cfg=adapter_cfg,
            pkg_cfg=stage_view,
        )

    unixnu_entry = legacy_tree / "unixnu"
    if not unixnu_entry.is_file():
        raise BuildExecutionError("Legacy 'unixnu' entrypoint missing inside staged legacy-tree")

    env = _build_userdata_env(
        top=top,
        legacy_tree=legacy_tree,
        legacy_device=legacy_device,
        unixnu_out=ud_unixnu_out,
        adapter_cfg=adapter_cfg,
        ud_cfg=ud_cfg,
        jobs=eff_jobs,
    )

    unixnu_base = [sys.executable, "-B", str(unixnu_entry)]
    unixnu_common: list[str] = [
        "-D",
        str(legacy_device),
        "--out",
        str(ud_unixnu_out),
        "-j",
        str(eff_jobs),
    ]
    if eff_os_arg:
        unixnu_common.extend(["--os", str(eff_os_arg)])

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
    for mod_key, ws_rel in sorted(merged_local_modules.items()):
        src_abs = ensure_within_workspace(top / ws_rel, top, f"userdata.local_modules.{mod_key}")
        safe_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", mod_key)
        staged_mod = _stage_clean_symlink_dir(
            src_abs, ud_root / "local-modules" / safe_slug, top, f"userdata.local_modules.{mod_key}"
        )
        unixnu_common.extend(["--local-module", f"{mod_key}={staged_mod}"])
        seen_local_modules.add(mod_key)

    # Auto-wire SoC platform_path so unixnu Context never attempts a network fetch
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
                plat_abs, ud_root / "socs" / soc_keys[0], top, f"soc:{soc_keys[0]}"
            )
            for sk in soc_keys:
                mod_k = f"soc:{sk}"
                if mod_k not in seen_local_modules:
                    unixnu_common.extend(["--local-module", f"{mod_k}={staged_soc}"])
                    seen_local_modules.add(mod_k)

    refer_dir = legacy_tree / "refer"
    if refer_dir.is_dir():
        for ref_child in sorted(refer_dir.iterdir()):
            if ref_child.name.startswith("."):
                continue
            mod_k = f"refer:{ref_child.name}"
            if mod_k not in seen_local_modules and ref_child.is_dir():
                unixnu_common.extend(["--local-module", f"{mod_k}={ref_child}"])
                seen_local_modules.add(mod_k)

    steps_executed: list[dict[str, Any]] = []
    verified_objects: list[dict[str, Any]] = []
    object_cli_args: list[str] = []
    resolved_dmgs: list[Path] = []
    deleted_aeas: list[str] = []

    # Resolve IPSW members, optionally reclaim .aea after verification, generate & verify hashes.bin
    for obj in resolved_objects:
        info, elapsed_ipsw = _resolve_ipsw_disk_image(
            legacy_tree=legacy_tree,
            unixnu_base=unixnu_base,
            unixnu_common=unixnu_common,
            component=obj["ipsw_member"],
            env=env,
            log_dir=ud_logs,
            logger=log_obj,
        )
        steps_executed.append(
            {"step": f"resolve-ipsw:{obj['ipsw_member']}", "status": "ok", "elapsed_s": round(elapsed_ipsw, 2)}
        )
        dmg_path = info["dmg"]
        assert dmg_path is not None
        resolved_dmgs.append(dmg_path)

        if delete_aea_after:
            if _safe_delete_aea_if_verified(
                shared_ipsw_dir=shared_ipsw_dir,
                dmg_path=dmg_path,
                aea_path=info["aea"],
                dmg_json_path=info["dmg_json"],
                aea_json_path=info["aea_json"],
            ):
                assert info["aea"] is not None
                deleted_aeas.append(info["aea"].name)
                log_obj.info(f"reclaimed verified AEA archive '{info['aea'].name}' (sidecars preserved)")

        safe_obj = re.sub(r"[^A-Za-z0-9_.-]+", "_", obj["name"])
        hashes_out = vroot_dir / f"{safe_obj}.hashes.bin"
        t0 = time.monotonic()
        log_obj.step(f"vroot-hashes {obj['name']} ({obj['ipsw_member']})")
        vrec = generate_and_verify_vroot_hashes(
            object_name=obj["name"],
            dmg_path=dmg_path,
            manifest_header_path=obj["manifest_header_abs"],
            hashes_out_path=hashes_out,
            dmg_json_path=info["dmg_json"],
            legacy_tree=legacy_tree,
            env=env,
            log_path=ud_logs / f"vroot-{safe_obj}.log",
            logger=log_obj,
        )
        v_elapsed = time.monotonic() - t0
        steps_executed.append(
            {"step": f"verify-vroot:{obj['name']}", "status": "ok", "elapsed_s": round(v_elapsed, 2)}
        )
        log_obj.pass_(
            f"vroot {obj['name']}: {vrec['blocks']} blocks, "
            f"table={vrec['table_sha256'][:12]} (cached={vrec['cached']})"
        )
        verified_objects.append(
            {
                "name": obj["name"],
                "ipsw_member": obj["ipsw_member"],
                "manifest_header": obj["manifest_header_rel"],
                "image_bytes": vrec["image_bytes"],
                "blocks": vrec["blocks"],
                "hashes_bytes": vrec["hashes_bytes"],
                "image_sha256": vrec["image_sha256"],
                "table_sha256": vrec["table_sha256"],
                "trusted_key_sha256": vrec["trusted_key_sha256"],
                "cached": vrec["cached"],
            }
        )
        object_cli_args.extend(["--object", f"{obj['name']}={hashes_out}"])

    # Invoke legacy `unixnu build userdata` across subprocess boundary
    ud_cmd = [*unixnu_base, "build", *unixnu_common, *object_cli_args, "userdata"]
    _, elapsed_ud = _run_logged_step(
        step_name="unixnu-userdata",
        cmd=ud_cmd,
        cwd=legacy_tree,
        env=env,
        log_path=ud_logs / "unixnu-userdata.log",
        logger=log_obj,
    )
    steps_executed.append({"step": "unixnu-userdata", "status": "ok", "elapsed_s": round(elapsed_ud, 2)})

    # Locate staged userdata-root.img and userdata-root.json
    unixnu_work = _find_staged_unixnu_work_dir(ud_unixnu_out, legacy_device, stage_view, eff)
    staged_img = unixnu_work / "userdata" / "userdata-root.img"
    staged_json = unixnu_work / "userdata" / "userdata-root.json"
    if not staged_img.is_file():
        cands = sorted(ud_unixnu_out.rglob("userdata-root.img"))
        if len(cands) == 1 and cands[0].is_file():
            staged_img = cands[0]
            staged_json = staged_img.with_suffix(".json")
    if not staged_img.is_file():
        raise BuildExecutionError(
            "unixnu build userdata exited 0 without producing userdata-root.img"
        )

    with staged_img.open("rb") as fh:
        magic = fh.read(len(SHNGROOT_MAGIC))
    if magic != SHNGROOT_MAGIC:
        raise BuildExecutionError(
            f"Produced userdata-root.img has invalid header magic {magic!r} (expected {SHNGROOT_MAGIC!r})"
        )

    root_bytes = staged_img.stat().st_size
    raw_report: dict[str, Any] = {}
    if staged_json.is_file():
        try:
            raw_report = json.loads(staged_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raw_report = {}
    if isinstance(raw_report.get("image_bytes"), int) and raw_report["image_bytes"] != root_bytes:
        raise BuildExecutionError(
            f"userdata-root.json image_bytes ({raw_report['image_bytes']}) does not match "
            f"userdata-root.img size ({root_bytes})"
        )

    # Validate partition budget and compute max_data_gib
    budget: dict[str, int] | None = None
    if eff_partition_gib is not None:
        budget = compute_partition_budget(
            partition_gib=eff_partition_gib,
            root_image_bytes=root_bytes,
            guard_blocks=guard_blocks,
            reserve_mib=reserve_mib,
        )
        steps_executed.append({"step": f"validate-partition:{eff_partition_gib}gib", "status": "ok"})
        log_obj.pass_(
            f"partition budget ({eff_partition_gib} GiB): root={root_bytes} B, "
            f"max_data_gib={budget['max_data_gib']} GiB"
        )

    # Verify staged image SHA-256 against userdata-root.json BEFORE publishing (never publish unverified image)
    raw_expected_sha = raw_report.get("image_sha256")
    if not isinstance(raw_expected_sha, str) or not HEX64_RE.fullmatch(raw_expected_sha.lower()):
        raise BuildExecutionError(
            "userdata-root.json is missing a valid 64-hex image_sha256; refusing to publish userdata-root.img"
        )
    img_sha = sha256_file(staged_img)
    if raw_expected_sha.lower() != img_sha:
        raise BuildExecutionError(
            f"userdata-root.img SHA-256 mismatch against userdata-root.json: "
            f"expected {raw_expected_sha.lower()}, got {img_sha}"
        )

    # Publish outputs under out/.../userdata/ (atomic move for userdata-root.img -> 0 extra disk!)
    pub_img = ud_root / "userdata-root.img"
    _refuse_symlink(pub_img, "userdata/userdata-root.img")
    os.replace(staged_img, pub_img)

    outputs: dict[str, dict[str, Any]] = {
        "userdata-root.img": {
            "path": rel_posix(pub_img, top),
            "sha256": img_sha,
            "bytes": root_bytes,
        }
    }

    pub_zst = ud_root / "userdata-root.img.zst"
    if eff_compress:
        _refuse_symlink(pub_zst, "userdata/userdata-root.img.zst")
        zst_tmp = ud_root / ".userdata-root.img.zst.tmp"
        zst_tmp.unlink(missing_ok=True)
        try:
            _, elapsed_zst = _run_logged_step(
                step_name="compress-zstd",
                cmd=["zstd", "-T0", "-3", "--sparse", "-f", str(pub_img), "-o", str(zst_tmp)],
                cwd=ud_root,
                env=env,
                log_path=ud_logs / "compress-zstd.log",
                logger=log_obj,
            )
            os.replace(zst_tmp, pub_zst)
        except BaseException:
            zst_tmp.unlink(missing_ok=True)
            raise
        steps_executed.append(
            {"step": "compress-zstd", "status": "ok", "elapsed_s": round(elapsed_zst, 2)}
        )
        zst_sha = sha256_file(pub_zst)
        outputs["userdata-root.img.zst"] = {
            "path": rel_posix(pub_zst, top),
            "sha256": zst_sha,
            "bytes": pub_zst.stat().st_size,
        }
    elif pub_zst.exists() and not pub_zst.is_symlink():
        pub_zst.unlink()

    # Sanitize and write userdata-root.json (zero host paths!)
    sanitized_report: dict[str, Any] = {
        "schema_version": 1,
        "target": (eff.get("target") or {}).get("canonical"),
        "image_bytes": root_bytes,
        "image_sha256": img_sha,
        "manifest_sha256": raw_report.get("manifest_sha256"),
        "windows": raw_report.get("windows") or [],
        "objects": raw_report.get("objects") or [],
        "verified_objects": verified_objects,
        "userdata_bytes": raw_report.get("userdata_bytes"),
        "partition_budget": budget,
        "max_data_gib": budget["max_data_gib"] if budget is not None else None,
        "compressed": eff_compress,
        "source": raw_report.get("source"),
        "hardware_tested": bool(raw_report.get("hardware_tested", False)),
        "flash_command": f"fastboot flash userdata {rel_posix(pub_img, top)}",
        "outputs": outputs,
    }
    pub_json = ud_root / "userdata-root.json"
    _refuse_symlink(pub_json, "userdata/userdata-root.json")
    write_json_clean(pub_json, sanitized_report, top)
    json_sha = sha256_file(pub_json)

    # Write SHA256SUMS covering published artifacts
    checksum_entries: list[tuple[str, str]] = [
        ("userdata-root.img", img_sha),
        ("userdata-root.json", json_sha),
    ]
    if "userdata-root.img.zst" in outputs:
        checksum_entries.append(("userdata-root.img.zst", outputs["userdata-root.img.zst"]["sha256"]))
    checksum_entries.sort(key=lambda kv: kv[0])
    pub_sums = ud_root / "SHA256SUMS"
    _refuse_symlink(pub_sums, "userdata/SHA256SUMS")
    atomic_write_text(
        pub_sums,
        "".join(f"{digest}  {fname}\n" for fname, digest in checksum_entries),
    )

    deleted_dmgs: list[str] = []
    if delete_decrypted_after:
        deleted_dmgs = _safe_delete_decrypted_dmgs(shared_ipsw_dir, resolved_dmgs)
        steps_executed.append({"step": "delete-decrypted-dmgs", "status": "ok"})
        if deleted_dmgs:
            log_obj.info(f"reclaimed decrypted DMG(s): {', '.join(deleted_dmgs)}")

    result_plan: dict[str, Any] = {
        **plan_summary,
        "dry_run": False,
        "partition_budget": budget,
        "max_data_gib": budget["max_data_gib"] if budget is not None else None,
        "verified_objects": verified_objects,
        "deleted_aea_archives": deleted_aeas,
        "deleted_decrypted_dmgs": deleted_dmgs,
        "steps_executed": steps_executed,
        "outputs": {
            **outputs,
            "userdata-root.json": {
                "path": rel_posix(pub_json, top),
                "sha256": json_sha,
                "bytes": pub_json.stat().st_size,
            },
            "SHA256SUMS": {
                "path": rel_posix(pub_sums, top),
                "sha256": sha256_file(pub_sums),
                "bytes": pub_sums.stat().st_size,
            },
        },
    }
    write_json_clean(ud_logs / "userdata-plan.json", result_plan, top)
    return result_plan


def _strict_positive_int_arg(label: str):
    def _parse(raw: str) -> int:
        try:
            return parse_strict_positive_int(raw, label=label)
        except SchemaError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from exc
    return _parse


def _build_cli_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="uni-legacy-userdata",
        description="Declarative userdata build adapter for YouNiXNU",
    )
    p.add_argument("--top", default=None, help="Workspace root (defaults to UNI_TOP)")
    p.add_argument("--out-dir", default=None, help="Target output dir (defaults to UNI_OUT_DIR)")
    p.add_argument(
        "--effective-config",
        default=None,
        help="Path to effective-config.json (defaults to UNI_EFFECTIVE_CONFIG)",
    )
    p.add_argument("-j", "--jobs", type=_strict_positive_int_arg("--jobs"), default=None, help="Parallel jobs")
    p.add_argument(
        "--partition-gib",
        type=_strict_positive_int_arg("--partition-gib"),
        default=None,
        help="Target userdata partition size in GiB",
    )
    p.add_argument("--compress", action="store_true", default=False, help="Compress output with zstd")
    p.add_argument("--no-compress", action="store_true", default=False, help="Do not compress output")
    p.add_argument("--delete-aea-after", action="store_true", default=False, help="Delete .aea after .dmg verification")
    p.add_argument("--delete-decrypted-after", action="store_true", default=False, help="Delete decrypted .dmg after build")
    p.add_argument("--dry-run", action="store_true", default=False, help="Plan and validate headers without building")
    p.add_argument("--no-color", action="store_true", default=False, help="Disable ANSI color")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_cli_parser()
    args = parser.parse_args(argv)
    logger = Logger(no_color=bool(args.no_color))
    try:
        if args.compress and args.no_compress:
            raise SchemaError("--compress and --no-compress cannot be combined")
        top_raw = args.top or os.environ.get("UNI_TOP")
        out_raw = args.out_dir or os.environ.get("UNI_OUT_DIR")
        eff_raw = args.effective_config or os.environ.get("UNI_EFFECTIVE_CONFIG")
        if not top_raw or not out_raw or not eff_raw:
            raise SchemaError(
                "Missing required UNI_TOP, UNI_OUT_DIR, or UNI_EFFECTIVE_CONFIG"
            )
        eff_compress = True if args.compress else (False if args.no_compress else None)
        eff_dry_run = bool(args.dry_run or os.environ.get("UNI_LEGACY_USERDATA_DRY_RUN") == "1")
        run_legacy_userdata_build(
            top=Path(top_raw).resolve(),
            out_dir=Path(out_raw).resolve(),
            effective_config_path=Path(eff_raw).resolve(),
            dry_run=eff_dry_run,
            jobs=args.jobs,
            partition_gib=args.partition_gib,
            compress=eff_compress,
            delete_aea_after=bool(args.delete_aea_after),
            delete_decrypted_after=bool(args.delete_decrypted_after),
            logger=logger,
        )
        return 0
    except UniError as exc:
        logger.error(f"uni-legacy-userdata: {exc}")
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
