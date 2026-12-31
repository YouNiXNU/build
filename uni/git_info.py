# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Manifest XML inspection, Git repository state inspection, and tool version capture."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .discovery import rel_posix, sha256_file
from .errors import UniError

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
DEFAULT_SUBPROCESS_TIMEOUT = 120.0

GIT_ISOLATION_UNSET_VARS = (
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_PREFIX",
    "GIT_CEILING_DIRECTORIES",
    "GIT_EXTERNAL_DIFF",
    "GIT_DIFF_OPTS",
    "GIT_ATTR_SOURCE",
)


def build_isolated_git_env(
    empty_home: Path, *, ceiling_dir: Path | None = None
) -> dict[str, str]:
    """Return an isolated environment for git invocations immune to host/user git config."""
    env = os.environ.copy()
    for k in GIT_ISOLATION_UNSET_VARS:
        env.pop(k, None)
    env["LC_ALL"] = "C"
    env["HOME"] = str(empty_home)
    env["XDG_CONFIG_HOME"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_ATTR_NOSYSTEM"] = "1"
    if ceiling_dir is not None:
        env["GIT_CEILING_DIRECTORIES"] = str(ceiling_dir.resolve())
    return env


def get_subprocess_timeout() -> float:
    raw = os.environ.get("UNI_SUBPROCESS_TIMEOUT")
    if not raw or not raw.strip():
        return DEFAULT_SUBPROCESS_TIMEOUT
    try:
        val = float(raw.strip())
        if val > 0:
            return val
    except ValueError:
        pass
    return DEFAULT_SUBPROCESS_TIMEOUT


def _run_cmd(args: list[str], cwd: Path | None = None) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=get_subprocess_timeout(),
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        raise UniError(f"Command timed out: {args[0]}") from exc
    except OSError as exc:
        return 127, "", str(exc)


def _run_cmd_bytes(
    args: list[str], cwd: Path | None = None, *, env: dict[str, str] | None = None
) -> tuple[int, bytes, bytes]:
    try:
        proc = subprocess.run(
            args,
            cwd=str(cwd) if cwd else None,
            env=env,
            capture_output=True,
            timeout=get_subprocess_timeout(),
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        raise UniError(f"Command timed out: {args[0]}") from exc
    except OSError:
        return 127, b"", b""


def _is_git_repo_root(repo_path: Path) -> bool:
    if not repo_path.is_dir():
        return False
    if not (repo_path / ".git").exists():
        return False
    rc, out, _ = _run_cmd(["git", "-C", str(repo_path), "rev-parse", "--show-toplevel"])
    if rc != 0:
        return False
    try:
        return Path(out.strip()).resolve() == repo_path.resolve()
    except OSError:
        return False


def find_enclosing_git_repo(path: Path, top: Path) -> str | None:
    """Locate the enclosing Git repository root inside workspace `top` for any path."""
    top_res = top.resolve()
    cur = path.resolve()
    if cur.is_file() or cur.is_symlink():
        cur = cur.parent
    try:
        cur.relative_to(top_res)
    except ValueError:
        return None
    while cur != top_res:
        if _is_git_repo_root(cur):
            return cur.relative_to(top_res).as_posix()
        cur = cur.parent
    return None


def _parse_porcelain_z(raw: bytes) -> tuple[list[str], list[str], list[str], list[str]]:
    """Parse `git status --porcelain=v1 -z --untracked-files=all` with zero C-quoting bugs."""
    staged: list[str] = []
    unstaged: list[str] = []
    untracked: list[str] = []
    all_entries: list[str] = []

    tokens = raw.split(b"\x00")
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        idx += 1
        if not tok:
            continue
        if len(tok) < 4:
            continue
        x = chr(tok[0])
        y = chr(tok[1])
        path_str = tok[3:].decode("utf-8", errors="surrogateescape")
        orig_path: str | None = None
        if x in ("R", "C") or y in ("R", "C"):
            if idx < len(tokens):
                orig_path = tokens[idx].decode("utf-8", errors="surrogateescape")
                idx += 1
        display = f"{orig_path} -> {path_str}" if orig_path is not None else path_str
        all_entries.append(f"{x}{y} {display}")
        if x == "?" and y == "?":
            untracked.append(path_str)
        else:
            if x != " ":
                staged.append(display)
            if y != " ":
                unstaged.append(display)
    return staged, unstaged, untracked, all_entries


def _list_ignored_files(repo_path: Path) -> list[str]:
    rc, raw, _ = _run_cmd_bytes(
        [
            "git",
            "-C",
            str(repo_path),
            "ls-files",
            "--others",
            "--ignored",
            "--exclude-standard",
            "-z",
        ]
    )
    if rc != 0 or not raw:
        return []
    return sorted(
        tok.decode("utf-8", errors="surrogateescape")
        for tok in raw.split(b"\x00")
        if tok
    )


def _list_gitlink_paths(repo_path: Path) -> set[str]:
    """Return tracked submodule (mode 160000) paths, which are legitimately empty when uninitialized."""
    rc, raw, _ = _run_cmd_bytes(["git", "-C", str(repo_path), "ls-files", "--stage", "-z"])
    if rc != 0 or not raw:
        return set()
    gitlinks: set[str] = set()
    for entry in raw.split(b"\x00"):
        if not entry or not entry.startswith(b"160000 "):
            continue
        tab_idx = entry.find(b"\t")
        if tab_idx != -1:
            gitlinks.add(entry[tab_idx + 1 :].decode("utf-8", errors="surrogateescape"))
    return gitlinks


def _find_empty_dirs(root: Path, *, ignore_paths: set[str] | None = None) -> list[str]:
    ignored = ignore_paths or set()
    empty: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        filenames = [f for f in filenames if f != ".git"]
        cur = Path(dirpath)
        if cur != root and not dirnames and not filenames:
            rel = cur.relative_to(root).as_posix()
            if rel not in ignored:
                empty.append(rel)
    return sorted(empty)


def _hash_untracked_path(hasher: "hashlib._Hash", repo_path: Path, rel: str) -> None:
    fpath = repo_path / rel.rstrip("/")
    if fpath.is_symlink():
        hasher.update(f"UL\t{rel}\t{os.readlink(fpath)}\n".encode("utf-8", errors="surrogateescape"))
    elif fpath.is_dir():
        # Untracked directory (including nested git repo like `?? subrepo/`)
        for dp, dnames, fnames in os.walk(fpath, topdown=True, followlinks=False):
            dnames[:] = sorted(d for d in dnames if d != ".git")
            fnames = sorted(f for f in fnames if f != ".git")
            cur = Path(dp)
            rel_d = cur.relative_to(repo_path).as_posix()
            hasher.update(f"UD\t{rel_d}\n".encode("utf-8", errors="surrogateescape"))
            for fn in fnames:
                sub = cur / fn
                sub_rel = sub.relative_to(repo_path).as_posix()
                if sub.is_symlink():
                    hasher.update(f"UL\t{sub_rel}\t{os.readlink(sub)}\n".encode("utf-8", errors="surrogateescape"))
                elif sub.is_file():
                    is_exec = "1" if (sub.stat().st_mode & 0o111) else "0"
                    hasher.update(f"UF\t{sub_rel}\t{is_exec}\t{sha256_file(sub)}\n".encode("utf-8", errors="surrogateescape"))
    elif fpath.is_file():
        is_exec = "1" if (fpath.stat().st_mode & 0o111) else "0"
        hasher.update(f"UF\t{rel}\t{is_exec}\t{sha256_file(fpath)}\n".encode("utf-8", errors="surrogateescape"))


def compute_worktree_content_fingerprint(repo_path: Path) -> dict[str, Any]:
    """Content fingerprint of a source repo (HEAD + dirty diff + untracked/ignored/empty dirs), never touching mtimes."""
    if _is_git_repo_root(repo_path):
        rc_h, out_h, _ = _run_cmd(["git", "-C", str(repo_path), "rev-parse", "--verify", "HEAD"])
        head = out_h.strip() if rc_h == 0 and SHA40_RE.match(out_h.strip()) else None

        rc_s, raw_s, _ = _run_cmd_bytes(
            [
                "git",
                "-c",
                "core.fileMode=true",
                "-C",
                str(repo_path),
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=all",
            ]
        )
        staged, unstaged, untracked, all_entries = _parse_porcelain_z(raw_s if rc_s == 0 else b"")
        ignored_files = _list_ignored_files(repo_path)
        empty_dirs = _find_empty_dirs(repo_path, ignore_paths=_list_gitlink_paths(repo_path))

        is_dirty = bool(staged or unstaged or untracked or ignored_files or empty_dirs or head is None)
        if not is_dirty:
            return {"is_git_repo": True, "head": head, "dirty": False, "dirty_sha256": None}

        hasher = hashlib.sha256()
        hasher.update((head or "UNBORN").encode("utf-8") + b"\n")
        with tempfile.TemporaryDirectory(prefix="uni-git-diff-") as empty_home_str:
            diff_env = build_isolated_git_env(Path(empty_home_str))
            if head is not None:
                _, diff_bytes, _ = _run_cmd_bytes(
                    [
                        "git",
                        "-c",
                        "core.fileMode=true",
                        "-C",
                        str(repo_path),
                        "diff",
                        "--no-ext-diff",
                        "--no-textconv",
                        "--binary",
                        "HEAD",
                    ],
                    env=diff_env,
                )
                hasher.update(b"DIFF_HEAD\n" + diff_bytes + b"\n")
            else:
                _, diff_c, _ = _run_cmd_bytes(
                    [
                        "git",
                        "-c",
                        "core.fileMode=true",
                        "-C",
                        str(repo_path),
                        "diff",
                        "--no-ext-diff",
                        "--no-textconv",
                        "--cached",
                        "--binary",
                    ],
                    env=diff_env,
                )
                _, diff_w, _ = _run_cmd_bytes(
                    [
                        "git",
                        "-c",
                        "core.fileMode=true",
                        "-C",
                        str(repo_path),
                        "diff",
                        "--no-ext-diff",
                        "--no-textconv",
                        "--binary",
                    ],
                    env=diff_env,
                )
                hasher.update(b"DIFF_CACHED\n" + diff_c + b"\nDIFF_WORK\n" + diff_w + b"\n")

        for line in sorted(all_entries):
            hasher.update(f"ST\t{line}\n".encode("utf-8", errors="surrogateescape"))
        for urel in sorted(untracked):
            _hash_untracked_path(hasher, repo_path, urel)
        for irel in ignored_files:
            hasher.update(f"IGN\t{irel}\n".encode("utf-8", errors="surrogateescape"))
            _hash_untracked_path(hasher, repo_path, irel)
        for ed in empty_dirs:
            hasher.update(f"ED\t{ed}\n".encode("utf-8", errors="surrogateescape"))
        return {
            "is_git_repo": True,
            "head": head,
            "dirty": True,
            "dirty_sha256": hasher.hexdigest(),
        }

    # Non-git source directory: hash all dirs (incl. empty dirs), files (incl. exec bit), symlinks, excluding .git
    hasher = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(repo_path, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        filenames = sorted(f for f in filenames if f != ".git")
        cur = Path(dirpath)
        for dname in dirnames:
            full_d = cur / dname
            rel_d = full_d.relative_to(repo_path).as_posix()
            if full_d.is_symlink():
                hasher.update(f"L\t{rel_d}\t{os.readlink(full_d)}\n".encode("utf-8", errors="surrogateescape"))
            else:
                hasher.update(f"D\t{rel_d}\n".encode("utf-8", errors="surrogateescape"))
        for name in filenames:
            full = cur / name
            rel = full.relative_to(repo_path).as_posix()
            if full.is_symlink():
                hasher.update(f"L\t{rel}\t{os.readlink(full)}\n".encode("utf-8", errors="surrogateescape"))
            elif full.is_file():
                is_exec = "1" if (full.stat().st_mode & 0o111) else "0"
                hasher.update(f"F\t{rel}\t{is_exec}\t{sha256_file(full)}\n".encode("utf-8", errors="surrogateescape"))
    return {
        "is_git_repo": False,
        "head": None,
        "dirty": True,
        "dirty_sha256": hasher.hexdigest(),
    }


def inspect_git_repo(repo_path: Path, rel_path: str) -> dict[str, Any]:
    """Return commit, branch, and dirty/staged/unstaged/untracked/ignored/empty_dir status for a repo."""
    if not repo_path.is_dir():
        return {
            "path": rel_path,
            "present": False,
            "is_git_repo": False,
            "actual_commit": None,
            "branch": None,
            "dirty": False,
            "dirty_diff_sha256": None,
            "staged": [],
            "unstaged": [],
            "untracked": [],
            "ignored_files": [],
            "empty_dirs": [],
        }

    if not _is_git_repo_root(repo_path):
        return {
            "path": rel_path,
            "present": True,
            "is_git_repo": False,
            "actual_commit": None,
            "branch": None,
            "dirty": True,
            "dirty_diff_sha256": None,
            "staged": [],
            "unstaged": [],
            "untracked": [],
            "ignored_files": [],
            "empty_dirs": [],
        }

    rc_head, out_head, _ = _run_cmd(["git", "-C", str(repo_path), "rev-parse", "--verify", "HEAD"])
    actual_commit = out_head.strip() if rc_head == 0 and SHA40_RE.match(out_head.strip()) else None

    rc_br, out_br, _ = _run_cmd(
        ["git", "-C", str(repo_path), "symbolic-ref", "--short", "HEAD"]
    )
    branch = out_br.strip() if rc_br == 0 else ("UNBORN" if actual_commit is None else "DETACHED")

    rc_st, raw_st, _ = _run_cmd_bytes(
        [
            "git",
            "-c",
            "core.fileMode=true",
            "-C",
            str(repo_path),
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
        ]
    )
    staged, unstaged, untracked, _ = _parse_porcelain_z(raw_st if rc_st == 0 else b"")
    ignored_files = _list_ignored_files(repo_path)
    empty_dirs = _find_empty_dirs(repo_path, ignore_paths=_list_gitlink_paths(repo_path))

    dirty = bool(staged or unstaged or untracked or ignored_files or empty_dirs or actual_commit is None)
    dirty_diff_sha256: str | None = None
    if dirty:
        fp = compute_worktree_content_fingerprint(repo_path)
        dirty_diff_sha256 = fp.get("dirty_sha256")

    return {
        "path": rel_path,
        "present": True,
        "is_git_repo": True,
        "actual_commit": actual_commit,
        "branch": branch,
        "dirty": dirty,
        "dirty_diff_sha256": dirty_diff_sha256,
        "staged": staged,
        "unstaged": unstaged,
        "untracked": untracked,
        "ignored_files": ignored_files,
        "empty_dirs": empty_dirs,
    }


def _validate_manifest_project_path(proj_path: str, top: Path, source_label: str) -> str:
    if proj_path.startswith("/") or proj_path.startswith("~") or "\\" in proj_path:
        raise UniError(f"{source_label}: invalid project path '{proj_path}'")
    if proj_path in (".", "") or any(part in (".", "..") for part in proj_path.split("/")):
        raise UniError(f"{source_label}: project path escapes workspace: '{proj_path}'")
    resolved = (top / proj_path).resolve()
    try:
        resolved.relative_to(top.resolve())
    except ValueError as exc:
        raise UniError(f"{source_label}: project path '{proj_path}' escapes workspace") from exc
    return proj_path


def _parse_manifest_xml(
    xml_path: Path,
    source_label: str,
    projects: dict[str, dict[str, Any]],
    *,
    top: Path,
    manifests_root: Path,
    visited: set[Path],
    default_revision: str | None = None,
    default_project_paths: set[str] | None = None,
    default_project_names: set[str] | None = None,
    manifest_overrides: list[dict[str, str]] | None = None,
) -> str | None:
    real_xml = xml_path.resolve()
    if real_xml in visited:
        raise UniError(f"{source_label}: cyclic manifest <include> detected")
    visited.add(real_xml)

    try:
        tree = ET.parse(xml_path)
    except ET.ParseError as exc:
        raise UniError(f"{source_label}: malformed manifest XML: {exc}") from exc
    root = tree.getroot()

    def_el = root.find("default")
    if def_el is not None and "revision" in def_el.attrib:
        default_revision = def_el.attrib["revision"]

    manifests_root_res = manifests_root.resolve()
    for inc in root.findall("include"):
        inc_name = inc.attrib.get("name")
        if not inc_name:
            raise UniError(f"{source_label}: <include> missing required 'name' attribute")
        if inc_name.startswith("/") or "\\" in inc_name or any(p in (".", "..") for p in inc_name.split("/")):
            raise UniError(f"{source_label}: <include name='{inc_name}'> escapes manifests directory")
        inc_path = (xml_path.parent / inc_name).resolve()
        try:
            inc_path.relative_to(manifests_root_res)
        except ValueError as exc:
            raise UniError(f"{source_label}: <include name='{inc_name}'> escapes manifests directory") from exc
        if not inc_path.is_file():
            raise UniError(f"{source_label}: included manifest '{inc_name}' not found")
        default_revision = _parse_manifest_xml(
            inc_path,
            f"{source_label}:{inc_name}",
            projects,
            top=top,
            manifests_root=manifests_root,
            visited=visited,
            default_revision=default_revision,
            default_project_paths=default_project_paths,
            default_project_names=default_project_names,
            manifest_overrides=manifest_overrides,
        )

    is_local = manifest_overrides is not None
    for ext_el in root.findall("extend-project"):
        ename = ext_el.attrib.get("name")
        epath = ext_el.attrib.get("path")
        if is_local and (
            (ename and default_project_names is not None and ename in default_project_names)
            or (epath and default_project_paths is not None and epath in default_project_paths)
        ):
            manifest_overrides.append(
                {
                    "kind": "local_manifest_extend_project",
                    "source": source_label,
                    "target": epath or ename or "<unknown>",
                }
            )

    for rem in root.findall("remove-project"):
        rname = rem.attrib.get("name")
        if rname:
            if is_local and default_project_names is not None and rname in default_project_names:
                manifest_overrides.append(
                    {
                        "kind": "local_manifest_remove_project",
                        "source": source_label,
                        "target": rname,
                    }
                )
            for p_path in [k for k, v in projects.items() if v.get("manifest_name") == rname]:
                del projects[p_path]

    for proj in root.findall("project"):
        name = proj.attrib.get("name")
        raw_path = proj.attrib.get("path") or name
        if not raw_path:
            continue
        path = _validate_manifest_project_path(raw_path, top, source_label)
        rev = proj.attrib.get("revision") or default_revision

        if is_local and (
            (default_project_paths is not None and path in default_project_paths)
            or (default_project_names is not None and name and name in default_project_names)
        ):
            manifest_overrides.append(
                {
                    "kind": "local_manifest_repin_project",
                    "source": source_label,
                    "target": path,
                }
            )

        projects[path] = {
            "path": path,
            "manifest_name": name,
            "source": source_label,
            "expected_revision": rev,
            "expected_commit": rev if (rev and SHA40_RE.match(rev)) else None,
        }

    return default_revision


def _is_pure_manifest_container(
    dir_path: Path, top: Path, manifest_paths: set[str]
) -> bool:
    """Return True iff dir_path is a non-git parent directory whose children are all manifest repos."""
    if not dir_path.is_dir() or dir_path.is_symlink() or _is_git_repo_root(dir_path):
        return False
    children = list(dir_path.iterdir())
    if not children:
        return False
    for child in children:
        if child.is_symlink() or not child.is_dir():
            return False
        child_rel = rel_posix(child, top)
        if child_rel in manifest_paths and _is_git_repo_root(child):
            continue
        if _is_pure_manifest_container(child, top, manifest_paths):
            continue
        return False
    return True


def inspect_workspace_repos(
    top: Path,
    *,
    extra_participating_paths: list[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Inspect .repo/manifests, default.xml, local_manifests/*.xml, and all participating repos."""
    manifests_dir = top / ".repo" / "manifests"
    local_manifests_dir = top / ".repo" / "local_manifests"

    manifest_projects: dict[str, dict[str, Any]] = {}
    default_xml = manifests_dir / "default.xml"
    default_rev: str | None = None
    if default_xml.is_file():
        default_rev = _parse_manifest_xml(
            default_xml,
            "default.xml",
            manifest_projects,
            top=top,
            manifests_root=manifests_dir,
            visited=set(),
        )

    default_project_paths = set(manifest_projects.keys())
    default_project_names = {
        v["manifest_name"] for v in manifest_projects.values() if v.get("manifest_name")
    }
    manifest_overrides: list[dict[str, str]] = []
    local_manifest_files: list[str] = []

    if local_manifests_dir.is_dir():
        for xml_file in sorted(local_manifests_dir.glob("*.xml")):
            if not xml_file.is_file():
                continue
            label = f"local_manifests/{xml_file.name}"
            local_manifest_files.append(label)
            _parse_manifest_xml(
                xml_file,
                label,
                manifest_projects,
                top=top,
                manifests_root=local_manifests_dir,
                visited=set(),
                default_revision=default_rev,
                default_project_paths=default_project_paths,
                default_project_names=default_project_names,
                manifest_overrides=manifest_overrides,
            )

    manifest_git = inspect_git_repo(manifests_dir, ".repo/manifests")
    manifest_info: dict[str, Any] = {
        "present": manifests_dir.is_dir(),
        "path": ".repo/manifests",
        "default_xml_present": default_xml.is_file(),
        "commit": manifest_git["actual_commit"],
        "branch": manifest_git["branch"],
        "dirty": manifest_git["dirty"],
        "staged": manifest_git["staged"],
        "unstaged": manifest_git["unstaged"],
        "untracked": manifest_git["untracked"],
        "ignored_files": manifest_git["ignored_files"],
        "empty_dirs": manifest_git["empty_dirs"],
        "local_manifests": local_manifest_files,
        "manifest_overrides": manifest_overrides,
    }

    manifest_path_set = set(manifest_projects.keys())
    ordered_paths: list[str] = list(manifest_projects.keys())
    for p in extra_participating_paths:
        if not p:
            continue
        p_abs = top / p
        enclosing = find_enclosing_git_repo(p_abs, top) if p_abs.exists() else None
        if enclosing is None and p_abs.is_dir() and _is_pure_manifest_container(p_abs, top, manifest_path_set):
            continue
        candidate = enclosing or p
        if candidate == ".repo/manifests" or candidate.startswith(".repo/"):
            continue
        if candidate not in ordered_paths:
            ordered_paths.append(candidate)

    for base in ("device", "hardware", "external"):
        base_dir = top / base
        if not base_dir.is_dir():
            continue
        for dirpath, dirnames, _filenames in os.walk(base_dir, topdown=True, followlinks=False):
            cur = Path(dirpath)
            if ".git" in dirnames or (cur / ".git").exists():
                if _is_git_repo_root(cur):
                    rp = rel_posix(cur, top)
                    if rp not in ordered_paths:
                        ordered_paths.append(rp)
                    dirnames[:] = []
                    continue
            dirnames[:] = sorted(d for d in dirnames if d != ".git")

    repos_out: list[dict[str, Any]] = []
    for rp in sorted(set(ordered_paths)):
        meta = manifest_projects.get(rp)
        git_state = inspect_git_repo(top / rp, rp)
        expected_commit = meta["expected_commit"] if meta else None
        expected_rev = meta["expected_revision"] if meta else None
        actual_commit = git_state["actual_commit"]
        if expected_commit is not None and actual_commit is not None and git_state["present"]:
            matches: bool | None = expected_commit == actual_commit
        elif expected_commit is not None and not git_state["present"]:
            matches = False
        else:
            matches = None

        source = meta["source"] if meta else ("manual_clone" if git_state["is_git_repo"] else "workspace_dir")
        repos_out.append(
            {
                "path": rp,
                "source": source,
                "from_manifest": meta is not None,
                "manifest_name": meta["manifest_name"] if meta else None,
                "expected_revision": expected_rev,
                "expected_commit": expected_commit,
                "actual_commit": actual_commit,
                "commit_matches_expected": matches,
                "present": git_state["present"],
                "is_git_repo": git_state["is_git_repo"],
                "branch": git_state["branch"],
                "dirty": git_state["dirty"],
                "dirty_diff_sha256": git_state["dirty_diff_sha256"],
                "staged": git_state["staged"],
                "unstaged": git_state["unstaged"],
                "untracked": git_state["untracked"],
                "ignored_files": git_state["ignored_files"],
                "empty_dirs": git_state["empty_dirs"],
            }
        )

    return manifest_info, repos_out


def _sanitize_version_line(line: str, top: Path) -> str:
    cleaned = line.strip()
    top_str = str(top.resolve())
    if top_str in cleaned:
        cleaned = cleaned.replace(top_str, "<workspace>")
    home_str = str(Path.home().resolve())
    if home_str in cleaned:
        cleaned = cleaned.replace(home_str, "<home>")
    user = os.environ.get("USER") or os.environ.get("LOGNAME") or ""
    if len(user) >= 3:
        try:
            home_parent = Path.home().resolve().parent.as_posix()
            if home_parent and home_parent != "/":
                tok = f"{home_parent}/{user}/"
                if tok in cleaned:
                    cleaned = cleaned.replace(tok, f"{home_parent}/<user>/")
        except RuntimeError:
            pass
    return cleaned


def collect_tool_versions(top: Path) -> dict[str, str | None]:
    """Capture versions of standard build tools without exposing host paths."""
    probes: list[tuple[str, list[str]]] = [
        ("python3", ["python3", "--version"]),
        ("git", ["git", "--version"]),
        ("repo", ["repo", "--version"]),
        ("make", ["make", "--version"]),
        ("dtc", ["dtc", "--version"]),
        ("clang", ["clang", "--version"]),
        ("patch", ["patch", "--version"]),
    ]
    versions: dict[str, str | None] = {}
    for name, cmd in probes:
        if shutil.which(cmd[0]) is None:
            versions[name] = None
            continue
        rc, out, err = _run_cmd(cmd)
        text = (out or err).strip()
        if rc == 0 and text:
            first_line = text.splitlines()[0]
            versions[name] = _sanitize_version_line(first_line, top)
        else:
            versions[name] = None
    return versions
