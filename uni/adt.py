# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Pure-Python Apple Device Tree (ADT) parser, summary extractor, and normalizer."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

from .errors import BuildExecutionError

MAX_ADT_DEPTH = 64


@dataclass(frozen=True)
class AdtProperty:
    name: str
    value_offset: int
    value_length: int
    raw_value: bytes


@dataclass
class AdtNode:
    name: str
    path: str
    properties: list[AdtProperty] = field(default_factory=list)
    children: list[AdtNode] = field(default_factory=list)

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()


def _parse_node(
    blob: bytes, offset: int, parent_path: str, *, depth: int = 0
) -> tuple[AdtNode, int]:
    if depth > MAX_ADT_DEPTH:
        raise BuildExecutionError(
            f"ADT binary exceeds maximum nesting depth ({MAX_ADT_DEPTH})"
        )
    if offset + 8 > len(blob):
        raise BuildExecutionError("ADT binary truncated while reading node header")
    num_props, num_children = struct.unpack_from("<II", blob, offset)
    offset += 8

    props: list[AdtProperty] = []
    seen_prop_names: set[str] = set()
    node_name: str | None = None
    for _ in range(num_props):
        if offset + 36 > len(blob):
            raise BuildExecutionError("ADT binary truncated while reading property header")
        raw_name, raw_len = struct.unpack_from("<32sI", blob, offset)
        offset += 36
        prop_len = raw_len & 0x7FFFFFFF
        if offset + prop_len > len(blob):
            raise BuildExecutionError("ADT binary truncated while reading property payload")
        prop_name = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        if not prop_name:
            raise BuildExecutionError("ADT property has empty name")
        if prop_name in seen_prop_names:
            raise BuildExecutionError(
                f"ADT node under '{parent_path or '/'}' has duplicate property '{prop_name}'"
            )
        seen_prop_names.add(prop_name)
        val_offset = offset
        val = blob[val_offset : val_offset + prop_len]
        props.append(
            AdtProperty(
                name=prop_name,
                value_offset=val_offset,
                value_length=prop_len,
                raw_value=val,
            )
        )
        if prop_name == "name":
            node_name = val.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        offset = val_offset + prop_len + (-prop_len % 4)

    if not node_name:
        raise BuildExecutionError("ADT node missing required 'name' property")
    if "/" in node_name:
        raise BuildExecutionError(f"ADT node name must not contain '/': '{node_name}'")

    path = f"{parent_path}/{node_name}" if parent_path else f"/{node_name}"
    node = AdtNode(name=node_name, path=path, properties=props)
    seen_child_paths: set[str] = set()
    for _ in range(num_children):
        child, offset = _parse_node(blob, offset, path, depth=depth + 1)
        if child.path in seen_child_paths:
            raise BuildExecutionError(
                f"ADT has duplicate sibling node path '{child.path}'"
            )
        seen_child_paths.add(child.path)
        node.children.append(child)
    return node, offset


def parse_adt(blob: bytes) -> AdtNode:
    """Parse a binary Apple Device Tree blob into a structured node tree."""
    root, end_offset = _parse_node(blob, 0, "", depth=0)
    if end_offset != len(blob):
        raise BuildExecutionError(
            f"ADT binary has {len(blob) - end_offset} trailing unparsed byte(s)"
        )
    return root


def collect_adt_summary(blob: bytes) -> dict[str, Any]:
    """Return canonical node count, sorted node paths, and /device-tree/chosen property order."""
    root = parse_adt(blob)
    nodes = list(root.walk())
    node_paths = sorted(n.path for n in nodes)
    chosen_node = next((n for n in nodes if n.path == "/device-tree/chosen"), None)
    chosen_props = [p.name for p in chosen_node.properties] if chosen_node else []
    total_props = sum(len(n.properties) for n in nodes)
    return {
        "adt_bytes": len(blob),
        "adt_node_count": len(nodes),
        "adt_node_paths": node_paths,
        "adt_chosen_properties": chosen_props,
        "adt_total_properties": total_props,
    }


def normalize_adt(
    blob: bytes, normalize_paths: list[str]
) -> tuple[bytes, list[dict[str, Any]]]:
    """Zero explicitly declared dynamic ADT property paths and record each normalization."""
    if not normalize_paths:
        return blob, []

    root = parse_adt(blob)
    nodes_by_path = {n.path: n for n in root.walk()}
    buf = bytearray(blob)
    applied: list[dict[str, Any]] = []
    seen_targets: set[str] = set()

    for full_prop_path in normalize_paths:
        if full_prop_path in seen_targets:
            continue
        seen_targets.add(full_prop_path)
        node_path, _, prop_name = full_prop_path.rpartition("/")
        node = nodes_by_path.get(node_path)
        if node is None:
            raise BuildExecutionError(
                f"ADT normalization failed: node '{node_path}' not found for '{full_prop_path}'"
            )
        prop = next((p for p in node.properties if p.name == prop_name), None)
        if prop is None:
            raise BuildExecutionError(
                f"ADT normalization failed: property '{prop_name}' not found under '{node_path}'"
            )
        buf[prop.value_offset : prop.value_offset + prop.value_length] = bytes(
            prop.value_length
        )
        applied.append(
            {
                "path": full_prop_path,
                "bytes": prop.value_length,
                "rule": "zero_bytes",
            }
        )

    return bytes(buf), applied
