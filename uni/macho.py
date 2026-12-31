# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Pure-Python 64-bit little-endian Mach-O parser and L4 equivalence comparator."""

from __future__ import annotations

import hashlib
import plistlib
import struct
from pathlib import Path
from typing import Any

from .errors import EquivalenceError

MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 0x0000000C
N_STAB = 0xE0
LC_SYMTAB = 0x02
LC_UNIXTHREAD = 0x05
LC_SEGMENT_64 = 0x19
LC_MAIN = 0x80000028

_ZEROFILL_SECTION_TYPES = frozenset({0x01, 0x0C, 0x12})

_MACH_HEADER_64_FMT = "<IIIIIIII"
_MACH_HEADER_64_SIZE = struct.calcsize(_MACH_HEADER_64_FMT)  # 32
_LOAD_CMD_FMT = "<II"
_LOAD_CMD_SIZE = struct.calcsize(_LOAD_CMD_FMT)  # 8
_SEGMENT_64_FMT = "<II16sQQQQIIII"
_SEGMENT_64_SIZE = struct.calcsize(_SEGMENT_64_FMT)  # 72
_SECTION_64_FMT = "<16s16sQQIIIIIIII"
_SECTION_64_SIZE = struct.calcsize(_SECTION_64_FMT)  # 80
_SYMTAB_FMT = "<IIIIII"
_SYMTAB_SIZE = struct.calcsize(_SYMTAB_FMT)  # 24
_NLIST_64_FMT = "<IBBHQ"
_NLIST_64_SIZE = struct.calcsize(_NLIST_64_FMT)  # 16
_ENTRY_POINT_FMT = "<IIQQ"
_ENTRY_POINT_SIZE = struct.calcsize(_ENTRY_POINT_FMT)  # 24


def _decode_cstr16(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def _extract_prelink_bundle_ids(raw_slice: bytes, label: str) -> tuple[list[str], str]:
    trimmed = raw_slice.rstrip(b"\x00").strip()
    if not trimmed:
        return [], "empty"
    if trimmed.startswith(b"bplist00"):
        raise EquivalenceError(
            f"{label}: __PRELINK_INFO uses binary plist format; expected XML plist"
        )
    if not (trimmed.startswith(b"<?xml") or trimmed.startswith(b"<plist") or trimmed.startswith(b"<!DOCTYPE")):
        raise EquivalenceError(
            f"{label}: __PRELINK_INFO is not a valid XML plist"
        )
    try:
        plist = plistlib.loads(trimmed, fmt=plistlib.FMT_XML)
    except Exception as exc:
        raise EquivalenceError(f"{label}: failed to parse __PRELINK_INFO XML plist: {exc}") from exc

    entries: Any
    if isinstance(plist, dict):
        entries = plist.get("_PrelinkInfoDictionary")
        if entries is None:
            return [], "xml"
    elif isinstance(plist, list):
        entries = plist
    else:
        raise EquivalenceError(f"{label}: unexpected __PRELINK_INFO root type {type(plist).__name__}")

    if not isinstance(entries, list):
        raise EquivalenceError(f"{label}: _PrelinkInfoDictionary is not a list")

    bundle_ids: set[str] = set()
    for item in entries:
        if isinstance(item, dict):
            bid = item.get("CFBundleIdentifier")
            if isinstance(bid, str) and bid:
                bundle_ids.add(bid)
    return sorted(bundle_ids), "xml"


def _sanitize_symbol_sample(name: str) -> str:
    """Ensure path-like strings in symbol diffs never leak host directories."""
    if "/" in name:
        return "<path>/" + name.rsplit("/", 1)[-1]
    return name


def _read_symtab_info(
    data: bytes, symoff: int, nsyms: int, stroff: int, strsize: int, label: str
) -> tuple[list[str], int, int, int, int, str]:
    sym_end = symoff + nsyms * _NLIST_64_SIZE
    str_end = stroff + strsize
    if sym_end > len(data) or str_end > len(data):
        raise EquivalenceError(f"{label}: LC_SYMTAB extends past end of Mach-O file")
    strtab = data[stroff:str_end]
    names: set[str] = set()
    entries: list[tuple[str, int, int, int, int]] = []
    defined_count = 0
    external_count = 0
    stab_count = 0
    non_stab_count = 0
    for idx in range(nsyms):
        off = symoff + idx * _NLIST_64_SIZE
        n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(_NLIST_64_FMT, data, off)
        if n_type & N_STAB:
            stab_count += 1
            continue
        non_stab_count += 1
        if n_type & 0x01:
            external_count += 1
        if (n_type & 0x0E) != 0:
            defined_count += 1
        sym_name = ""
        if 0 < n_strx < len(strtab):
            nul = strtab.find(b"\x00", n_strx)
            raw_name = strtab[n_strx:] if nul == -1 else strtab[n_strx:nul]
            if raw_name:
                sym_name = raw_name.decode("utf-8", errors="replace")
                names.add(sym_name)
        entries.append((sym_name, n_type, n_sect, n_desc, n_value))
    entries.sort()
    entry_hasher = hashlib.sha256()
    for sym_name, n_type, n_sect, n_desc, n_value in entries:
        entry_hasher.update(
            f"{sym_name}\t{n_type:02x}\t{n_sect:02x}\t{n_desc:04x}\t{n_value:016x}\n".encode("utf-8")
        )
    return sorted(names), non_stab_count, stab_count, defined_count, external_count, entry_hasher.hexdigest()


def parse_macho_64(data: bytes, label: str) -> tuple[dict[str, Any], set[str]]:
    """Parse a 64-bit little-endian Mach-O binary into a JSON-safe summary plus symbol set."""
    if len(data) < _MACH_HEADER_64_SIZE:
        raise EquivalenceError(f"{label}: file too small ({len(data)} B) for 64-bit Mach-O header")

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from(
        _MACH_HEADER_64_FMT, data, 0
    )
    if magic != MH_MAGIC_64:
        raise EquivalenceError(
            f"{label}: unsupported Mach-O magic {hex(magic)} (expected MH_MAGIC_64 {hex(MH_MAGIC_64)})"
        )
    cmd_end_limit = _MACH_HEADER_64_SIZE + sizeofcmds
    if cmd_end_limit > len(data):
        raise EquivalenceError(f"{label}: Mach-O load commands extend past end of file")

    segments: list[dict[str, Any]] = []
    symtab_summary: dict[str, Any] | None = None
    symbol_set: set[str] = set()
    prelink_bundle_ids: list[str] | None = None
    prelink_plist_format: str | None = None
    saw_prelink_info = False
    entrypoints: list[dict[str, Any]] = []

    cursor = _MACH_HEADER_64_SIZE
    for idx in range(ncmds):
        if cursor + _LOAD_CMD_SIZE > cmd_end_limit:
            raise EquivalenceError(f"{label}: truncated load command #{idx}")
        cmd, cmdsize = struct.unpack_from(_LOAD_CMD_FMT, data, cursor)
        if cmdsize < _LOAD_CMD_SIZE or cursor + cmdsize > cmd_end_limit:
            raise EquivalenceError(f"{label}: invalid cmdsize {cmdsize} at load command #{idx}")

        if cmd == LC_SEGMENT_64:
            if cmdsize < _SEGMENT_64_SIZE:
                raise EquivalenceError(f"{label}: truncated LC_SEGMENT_64 at load command #{idx}")
            (
                _c,
                _cs,
                raw_segname,
                vmaddr,
                vmsize,
                fileoff,
                filesize,
                maxprot,
                initprot,
                nsects,
                seg_flags,
            ) = struct.unpack_from(_SEGMENT_64_FMT, data, cursor)
            segname = _decode_cstr16(raw_segname)
            if fileoff + filesize > len(data):
                raise EquivalenceError(
                    f"{label}: LC_SEGMENT_64 '{segname}' file range ({fileoff}+{filesize}) extends past EOF ({len(data)})"
                )
            sec_cursor = cursor + _SEGMENT_64_SIZE
            if sec_cursor + nsects * _SECTION_64_SIZE > cursor + cmdsize:
                raise EquivalenceError(f"{label}: LC_SEGMENT_64 '{segname}' sections exceed cmdsize")

            section_names: list[str] = []
            section_metas: list[dict[str, Any]] = []
            prelink_info_section: tuple[int, int] | None = None
            for s_idx in range(nsects):
                s_off = sec_cursor + s_idx * _SECTION_64_SIZE
                (
                    raw_sectname,
                    _raw_s_segname,
                    s_addr,
                    s_size,
                    s_fileoff,
                    _s_align,
                    _s_reloff,
                    _s_nreloc,
                    s_flags,
                    _r1,
                    _r2,
                    _r3,
                ) = struct.unpack_from(_SECTION_64_FMT, data, s_off)
                sectname = _decode_cstr16(raw_sectname)
                sec_type = s_flags & 0xFF
                if sec_type not in _ZEROFILL_SECTION_TYPES and s_size > 0:
                    if s_fileoff + s_size > len(data):
                        raise EquivalenceError(
                            f"{label}: section '{segname}.{sectname}' file range ({s_fileoff}+{s_size}) extends past EOF ({len(data)})"
                        )
                section_names.append(sectname)
                section_metas.append(
                    {
                        "name": sectname,
                        "addr": hex(s_addr),
                        "size": s_size,
                        "offset": s_fileoff,
                        "flags": hex(s_flags),
                    }
                )
                if segname == "__PRELINK_INFO" and sectname == "__info":
                    prelink_info_section = (s_fileoff, s_size)

            segments.append(
                {
                    "name": segname,
                    "vmaddr": hex(vmaddr),
                    "vmsize": vmsize,
                    "fileoff": fileoff,
                    "filesize": filesize,
                    "maxprot": maxprot,
                    "initprot": initprot,
                    "flags": seg_flags,
                    "sections": section_names,
                    "section_details": section_metas,
                }
            )

            if segname == "__PRELINK_INFO":
                if saw_prelink_info:
                    raise EquivalenceError(f"{label}: duplicate __PRELINK_INFO segment")
                saw_prelink_info = True
                if prelink_info_section is not None:
                    p_off, p_size = prelink_info_section
                else:
                    p_off, p_size = fileoff, filesize
                if p_off + p_size > len(data):
                    raise EquivalenceError(f"{label}: __PRELINK_INFO extends past EOF")
                prelink_bundle_ids, prelink_plist_format = _extract_prelink_bundle_ids(
                    data[p_off : p_off + p_size], label
                )

        elif cmd == LC_SYMTAB:
            if symtab_summary is not None:
                raise EquivalenceError(f"{label}: duplicate LC_SYMTAB load command")
            if cmdsize < _SYMTAB_SIZE:
                raise EquivalenceError(f"{label}: truncated LC_SYMTAB at load command #{idx}")
            _c, _cs, symoff, nsyms, stroff, strsize = struct.unpack_from(_SYMTAB_FMT, data, cursor)
            sorted_names, non_stab_count, stab_count, defined_count, external_count, entries_sha = _read_symtab_info(
                data, symoff, nsyms, stroff, strsize, label
            )
            symbol_set = set(sorted_names)
            sym_hasher = hashlib.sha256()
            for name in sorted_names:
                sym_hasher.update(name.encode("utf-8"))
                sym_hasher.update(b"\n")
            symtab_summary = {
                "nsyms": nsyms,
                "non_stab_count": non_stab_count,
                "stab_count": stab_count,
                "strsize": strsize,
                "defined_count": defined_count,
                "external_count": external_count,
                "unique_symbol_count": len(sorted_names),
                "symbol_names_sha256": sym_hasher.hexdigest(),
                "entries_sha256": entries_sha,
            }

        elif cmd == LC_MAIN:
            if cmdsize < _ENTRY_POINT_SIZE:
                raise EquivalenceError(f"{label}: truncated LC_MAIN at load command #{idx}")
            _c, _cs, entryoff, stacksize = struct.unpack_from(_ENTRY_POINT_FMT, data, cursor)
            entrypoints.append({"cmd": "LC_MAIN", "entryoff": hex(entryoff), "stacksize": stacksize})

        elif cmd == LC_UNIXTHREAD:
            payload_sha = hashlib.sha256(data[cursor + _LOAD_CMD_SIZE : cursor + cmdsize]).hexdigest()
            entrypoints.append({"cmd": "LC_UNIXTHREAD", "size": cmdsize, "state_sha256": payload_sha})

        cursor += cmdsize

    if not segments:
        raise EquivalenceError(f"{label}: Mach-O binary has zero LC_SEGMENT_64 commands")

    summary: dict[str, Any] = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "magic": hex(magic),
        "cputype": hex(cputype),
        "cpusubtype": hex(cpusubtype),
        "filetype": filetype,
        "flags": hex(flags),
        "ncmds": ncmds,
        "segment_count": len(segments),
        "segments": segments,
        "symtab": symtab_summary,
        "entrypoints": entrypoints,
        "prelink_plist_format": prelink_plist_format,
        "prelink_bundle_count": len(prelink_bundle_ids) if prelink_bundle_ids is not None else None,
        "prelink_bundle_ids": prelink_bundle_ids,
    }
    return summary, symbol_set


def compare_macho_64(
    baseline_path: Path,
    candidate_path: Path,
    *,
    baseline_label: str,
    candidate_label: str,
    field_prefix: str = "l4",
    require_prelink_info: bool = True,
    require_symtab: bool = True,
) -> dict[str, Any]:
    """Compare two 64-bit Mach-O files for byte identity and strict structural equivalence."""
    if not baseline_path.is_file():
        raise EquivalenceError(f"L4 baseline Mach-O not found: '{baseline_label}'")
    if not candidate_path.is_file():
        raise EquivalenceError(f"L4 candidate Mach-O not found: '{candidate_label}'")

    base_summary, base_syms = parse_macho_64(baseline_path.read_bytes(), baseline_label)
    cand_summary, cand_syms = parse_macho_64(candidate_path.read_bytes(), candidate_label)

    byte_identical = base_summary["sha256"] == cand_summary["sha256"]
    checks: list[dict[str, Any]] = []

    def _add_check(name: str, old_v: Any, new_v: Any, diff_obj: Any = None) -> None:
        equal = old_v == new_v
        checks.append(
            {
                "field": f"{field_prefix}.{name}",
                "equal": equal,
                "old_value": old_v,
                "new_value": new_v,
                "diff": None if equal else (diff_obj if diff_obj is not None else {"old_value": old_v, "new_value": new_v}),
            }
        )

    # 1. Mach-O header identity (including flags)
    for hdr_k in ("magic", "cputype", "cpusubtype", "filetype", "flags"):
        _add_check(f"header.{hdr_k}", base_summary[hdr_k], cand_summary[hdr_k])

    # 2. LC_SEGMENT_64 structure (order, names, vmaddr, vmsize, fileoff, filesize, prot, flags, section details)
    base_segs = base_summary["segments"]
    cand_segs = cand_summary["segments"]
    base_seg_names = [s["name"] for s in base_segs]
    cand_seg_names = [s["name"] for s in cand_segs]
    _add_check("segments.names", base_seg_names, cand_seg_names)

    if base_seg_names == cand_seg_names:
        for b_seg, c_seg in zip(base_segs, cand_segs):
            sname = b_seg["name"]
            for sk in ("vmaddr", "vmsize", "fileoff", "filesize", "initprot", "maxprot", "flags", "sections", "section_details"):
                _add_check(f"segment.{sname}.{sk}", b_seg[sk], c_seg[sk])

    # 3. Entrypoints (LC_MAIN / LC_UNIXTHREAD) when present on either side
    if base_summary["entrypoints"] or cand_summary["entrypoints"]:
        _add_check("entrypoints", base_summary["entrypoints"], cand_summary["entrypoints"])

    # 4. LC_SYMTAB counts, symbol names, and full non-STAB nlist entry digest
    # Prelinked MH_FILESET kernels legitimately omit LC_SYMTAB; skip requiring it when both
    # sides are MH_FILESET without LC_SYMTAB, while failing if only one side carries LC_SYMTAB.
    b_sym = base_summary["symtab"]
    c_sym = cand_summary["symtab"]
    both_fileset = (
        base_summary["filetype"] == MH_FILESET and cand_summary["filetype"] == MH_FILESET
    )
    effective_require_symtab = require_symtab and not both_fileset
    if (b_sym is None) != (c_sym is None):
        checks.append(
            {
                "field": f"{field_prefix}.symtab.present",
                "equal": False,
                "old_value": b_sym is not None,
                "new_value": c_sym is not None,
                "diff": {"reason": "LC_SYMTAB presence mismatch between baseline and candidate"},
            }
        )
    elif b_sym is None and c_sym is None:
        if effective_require_symtab:
            checks.append(
                {
                    "field": f"{field_prefix}.symtab.present",
                    "equal": False,
                    "old_value": False,
                    "new_value": False,
                    "diff": {"reason": "LC_SYMTAB is required on both baseline and candidate"},
                }
            )
    else:
        assert b_sym is not None and c_sym is not None
        sym_keys = ["non_stab_count", "defined_count", "external_count"]
        if b_sym["stab_count"] == 0 and c_sym["stab_count"] == 0:
            sym_keys = ["nsyms", "strsize", *sym_keys]
        for sk in sym_keys:
            _add_check(f"symtab.{sk}", b_sym[sk], c_sym[sk])
        added_syms = sorted(cand_syms - base_syms)
        removed_syms = sorted(base_syms - cand_syms)
        syms_equal = (not added_syms) and (not removed_syms)
        checks.append(
            {
                "field": f"{field_prefix}.symtab.symbols",
                "equal": syms_equal,
                "old_value": b_sym["symbol_names_sha256"],
                "new_value": c_sym["symbol_names_sha256"],
                "diff": None
                if syms_equal
                else {
                    "added_count": len(added_syms),
                    "removed_count": len(removed_syms),
                    "added_sample": [_sanitize_symbol_sample(s) for s in added_syms[:20]],
                    "removed_sample": [_sanitize_symbol_sample(s) for s in removed_syms[:20]],
                },
            }
        )
        _add_check(
            "symtab.entries_sha256",
            b_sym["entries_sha256"],
            c_sym["entries_sha256"],
        )

    # 5. __PRELINK_INFO bundle IDs (required for prelinked kernel.macho)
    b_pre = base_summary["prelink_bundle_ids"]
    c_pre = cand_summary["prelink_bundle_ids"]
    if require_prelink_info and (b_pre is None or c_pre is None):
        checks.append(
            {
                "field": f"{field_prefix}.prelink_info.present",
                "equal": False,
                "old_value": b_pre is not None,
                "new_value": c_pre is not None,
                "diff": {"reason": "__PRELINK_INFO segment is required on both baseline and candidate"},
            }
        )
    elif b_pre is not None or c_pre is not None:
        _add_check(
            "prelink_info.plist_format",
            base_summary["prelink_plist_format"],
            cand_summary["prelink_plist_format"],
        )
        b_set = set(b_pre or [])
        c_set = set(c_pre or [])
        added_ids = sorted(c_set - b_set)
        removed_ids = sorted(b_set - c_set)
        pre_equal = (b_pre is not None) and (c_pre is not None) and (b_pre == c_pre)
        checks.append(
            {
                "field": f"{field_prefix}.prelink_info.bundle_ids",
                "equal": pre_equal,
                "old_value": len(b_pre) if b_pre is not None else None,
                "new_value": len(c_pre) if c_pre is not None else None,
                "diff": None
                if pre_equal
                else {
                    "baseline_present": b_pre is not None,
                    "candidate_present": c_pre is not None,
                    "added": added_ids,
                    "removed": removed_ids,
                },
            }
        )

    first_diff = next((c for c in checks if not c["equal"]), None)
    structural_equivalent = first_diff is None
    if byte_identical and structural_equivalent:
        classification = "byte_identical"
    elif structural_equivalent:
        classification = "structural_equivalent"
    else:
        classification = "diff"

    return {
        "status": "passed" if classification in ("byte_identical", "structural_equivalent") else "failed",
        "classification": classification,
        "byte_identical": byte_identical,
        "structural_equivalent": structural_equivalent,
        "baseline": base_summary,
        "candidate": cand_summary,
        "checks": checks,
        "first_diff": first_diff,
    }
