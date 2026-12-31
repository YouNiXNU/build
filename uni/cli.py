# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Command-line interface for build/bin/uni."""

from __future__ import annotations

import argparse
import os
import shlex
import sys
import time
from pathlib import Path

from .build_cmds import (
    format_printconfig,
    get_build_var,
    run_clean,
    run_dtb,
    run_kernel,
    run_kernel_prep,
    run_nothing,
)
from .discovery import find_workspace_top
from .equivalence import run_verify_equivalence
from .errors import SchemaError, UniError
from .legacy_kernel import parse_strict_positive_int, resolve_jobs
from .log import Logger, supports_color
from .resolver import list_available_targets, resolve_target


def _emit_shell_env(resolved) -> str:
    env_map = {
        "UNI_TARGET": resolved.canonical_target,
        "UNI_TARGET_PRODUCT": resolved.product_name,
        "UNI_TARGET_RELEASE": resolved.release_id,
        "UNI_TARGET_VARIANT": resolved.canonical_variant,
        "UNI_TARGET_VARIANT_NS": resolved.variant_namespace,
        "UNI_TARGET_VARIANT_NAME": resolved.variant_name,
        "UNI_TARGET_DEVICE": resolved.device.codename,
        "UNI_TARGET_VENDOR": resolved.device.vendor,
        "UNI_TARGET_SOC": resolved.device.device_cfg["device"]["soc"],
        "UNI_TARGET_OUT_DIR": resolved.out_dir_rel,
    }
    return "\n".join(
        f"export {k}={shlex.quote(v)}" for k, v in env_map.items()
    )


def _positive_int(raw: str) -> int:
    try:
        return parse_strict_positive_int(raw, label="--jobs")
    except SchemaError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _parser_color_kwargs(raw_argv: list[str]) -> dict[str, bool]:
    if sys.version_info < (3, 14):
        return {}
    no_color_flag = "--no-color" in raw_argv
    return {"color": supports_color(sys.stdout, no_color=no_color_flag)}


def _normalize_build_argv(argv: list[str]) -> list[str]:
    """Allow build options (-j/--jobs, -q, -v, --no-color, --unique-chip-id) after positional goals."""
    if "build" not in argv:
        return argv
    b_idx = argv.index("build")
    head = argv[: b_idx + 1]
    tail = argv[b_idx + 1 :]
    opts: list[str] = []
    pos: list[str] = []
    value_flags = {"--top", "--target", "--unique-chip-id", "-j", "--jobs"}
    bool_flags = {"--no-color", "-q", "--quiet", "-v", "--verbose", "-h", "--help"}
    idx = 0
    while idx < len(tail):
        tok = tail[idx]
        if tok == "--":
            pos.extend(tail[idx:])
            break
        if tok in value_flags:
            opts.append(tok)
            if idx + 1 < len(tail):
                opts.append(tail[idx + 1])
                idx += 2
            else:
                idx += 1
        elif tok in bool_flags:
            opts.append(tok)
            idx += 1
        elif (
            tok.startswith(("--top=", "--target=", "--unique-chip-id=", "--jobs="))
            or (tok.startswith("-j") and len(tok) > 2)
        ):
            opts.append(tok)
            idx += 1
        else:
            pos.append(tok)
            idx += 1
    return [*head, *opts, *pos]


def _build_parser(raw_argv: list[str] | None = None) -> argparse.ArgumentParser:
    color_kw = _parser_color_kwargs(raw_argv or [])
    parser = argparse.ArgumentParser(
        prog="uni",
        description="YouNiXNU declarative configuration and build tool",
        **color_kw,
    )
    parser.add_argument(
        "--top",
        default=None,
        help="Workspace root directory (defaults to UNI_TOP or inferred from build/ location)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        default=False,
        help="Disable ANSI color output",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=False,
        help="Reduce non-essential output",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        default=False,
        help="Enable verbose diagnostic output",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_lunch = sub.add_parser("lunch", help="Validate or list build targets", **color_kw)
    p_lunch.add_argument("--top", dest="sub_top", default=None, help=argparse.SUPPRESS)
    p_lunch.add_argument("--no-color", dest="sub_no_color", action="store_true", default=False, help=argparse.SUPPRESS)
    p_lunch.add_argument("--list", action="store_true", help="List available valid targets")
    p_lunch.add_argument(
        "--shell-env",
        action="store_true",
        help="Emit shell export lines on stdout for envsetup.sh",
    )
    p_lunch.add_argument("target", nargs="?", help="<product>-<release>-<variant>")

    p_build = sub.add_parser("build", help="Run one or more build goals", **color_kw)
    p_build.add_argument("--top", dest="sub_top", default=None, help=argparse.SUPPRESS)
    p_build.add_argument("--no-color", dest="sub_no_color", action="store_true", default=False, help="Disable ANSI color output")
    p_build.add_argument("-q", "--quiet", dest="sub_quiet", action="store_true", default=False, help="Reduce non-essential output")
    p_build.add_argument("-v", "--verbose", dest="sub_verbose", action="store_true", default=False, help="Enable verbose output")
    p_build.add_argument("-j", "--jobs", type=_positive_int, default=None, help="Parallel build jobs (>= 1)")
    p_build.add_argument("--target", default=None, help="<product>-<release>-<variant> (defaults to $UNI_TARGET)")
    p_build.add_argument(
        "--unique-chip-id",
        default=None,
        help="Optional hex chip seed passed to ADT generator during 'dtb'",
    )
    p_build.add_argument(
        "goals",
        nargs="+",
        choices=["nothing", "dtb", "kernel-prep", "kernel", "clean"],
        help="Build goal(s) to execute",
    )

    p_pc = sub.add_parser("printconfig", help="Print resolved configuration summary", **color_kw)
    p_pc.add_argument("--top", dest="sub_top", default=None, help=argparse.SUPPRESS)
    p_pc.add_argument("--no-color", dest="sub_no_color", action="store_true", default=False, help=argparse.SUPPRESS)
    p_pc.add_argument("--target", default=None, help="<product>-<release>-<variant> (defaults to $UNI_TARGET)")

    p_gv = sub.add_parser("get-build-var", help="Query a single build variable", **color_kw)
    p_gv.add_argument("--top", dest="sub_top", default=None, help=argparse.SUPPRESS)
    p_gv.add_argument("--no-color", dest="sub_no_color", action="store_true", default=False, help=argparse.SUPPRESS)
    p_gv.add_argument("--target", default=None, help="<product>-<release>-<variant> (defaults to $UNI_TARGET)")
    p_gv.add_argument("var", help="Variable name (e.g. TARGET_DEVICE, OUT_DIR)")

    p_verify = sub.add_parser("verify", help="Verification subcommands", **color_kw)
    vsub = p_verify.add_subparsers(dest="verify_cmd", required=True)
    p_eq = vsub.add_parser("equivalence", help="Verify L1-L4 equivalence against baseline", **color_kw)
    p_eq.add_argument("--top", dest="sub_top", default=None, help=argparse.SUPPRESS)
    p_eq.add_argument("--no-color", dest="sub_no_color", action="store_true", default=False, help="Disable ANSI color output")
    p_eq.add_argument("-q", "--quiet", dest="sub_quiet", action="store_true", default=False, help="Reduce non-essential output")
    p_eq.add_argument("-v", "--verbose", dest="sub_verbose", action="store_true", default=False, help="Enable verbose output")
    p_eq.add_argument("--target", default=None, help="<product>-<release>-<variant> (defaults to $UNI_TARGET)")
    p_eq.add_argument("--baseline", default=None, help="Path to main reference baseline JSON")
    p_eq.add_argument("--l2-baseline", default=None, help="Path to L2 source-tree baseline JSON")
    p_eq.add_argument("--l2-stage", default="post_patches", help="Stage key inside L2 baseline (default: post_patches)")
    p_eq.add_argument("--l4-baseline", default=None, help="Path to L4 baseline prelinked kernel.macho")
    p_eq.add_argument("--l4-raw-baseline", default=None, help="Optional path to L4 baseline raw unstripped kernel Mach-O")
    p_eq.add_argument(
        "--levels",
        default="l1,l2,l3",
        help="Comma-separated levels to verify (non-empty subset of l1,l2,l3,l4; default: l1,l2,l3)",
    )
    p_eq.add_argument(
        "--allow-dev",
        action="store_true",
        help="Allow dirty worktree / unpinned repos / local overrides (marks report non-formal)",
    )
    p_eq.add_argument("--report", default=None, help="Optional output path for equivalence report JSON")
    p_eq.add_argument(
        "--allow-external-report",
        action="store_true",
        help="Allow --report path outside workspace root",
    )

    return parser


def _require_target_arg(arg_val: str | None) -> str:
    target = arg_val or os.environ.get("UNI_TARGET")
    if not target:
        raise UniError("No target specified (pass --target or run 'lunch <product>-<release>-<variant>')")
    return target


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser(raw_argv)
    args = parser.parse_args(_normalize_build_argv(raw_argv))
    explicit_top = getattr(args, "sub_top", None) or args.top
    no_color = bool(args.no_color or getattr(args, "sub_no_color", False))
    quiet = bool(args.quiet or getattr(args, "sub_quiet", False))
    verbose = bool(args.verbose or getattr(args, "sub_verbose", False))
    logger = Logger(no_color=no_color, quiet=quiet, verbose=verbose)

    try:
        top: Path = find_workspace_top(explicit_top)

        if args.command == "lunch":
            if args.list and args.shell_env:
                raise UniError("lunch: --list and --shell-env cannot be combined")
            if args.list:
                # Plain machine-readable stdout (zero ANSI)
                for t in list_available_targets(top):
                    print(t)
                return 0
            if not args.target:
                raise UniError("lunch requires <product>-<release>-<variant> (or --list)")
            resolved = resolve_target(top, args.target)
            if args.shell_env:
                # Plain shell-eval stdout (zero ANSI)
                print(_emit_shell_env(resolved))
            else:
                print(format_printconfig(resolved))
            return 0

        if args.command == "printconfig":
            resolved = resolve_target(top, _require_target_arg(args.target))
            print(format_printconfig(resolved))
            return 0

        if args.command == "get-build-var":
            # Plain single-value stdout (zero ANSI)
            resolved = resolve_target(top, _require_target_arg(args.target))
            print(get_build_var(resolved, args.var))
            return 0

        if args.command == "build":
            eff_jobs = resolve_jobs(args.jobs)
            resolved = resolve_target(top, _require_target_arg(args.target))
            total_started = time.monotonic()
            phase_timings: list[tuple[str, float]] = []
            try:
                for goal in args.goals:
                    step_started = time.monotonic()
                    if goal == "nothing":
                        logger.step(f"nothing {resolved.canonical_target}")
                        res = run_nothing(resolved)
                        logger.info(f"provenance: {res['provenance']}")
                        logger.info(f"effective-config: {res['effective_config']}")
                        logger.info(f"artifact-manifest: {res['artifact_manifest']}")
                    elif goal == "dtb":
                        logger.step(f"dtb {resolved.canonical_target}")
                        res = run_dtb(resolved, unique_chip_id=args.unique_chip_id)
                        d = res["details"]
                        logger.pass_(
                            f"dtb: hardware_dtb={d['hardware_dtb_sha256'][:12]} ({d['hardware_dtb_bytes']} B), "
                            f"adt_norm={d['adt_normalized_sha256'][:12]} ({d['adt_node_count']} nodes)"
                        )
                    elif goal == "kernel-prep":
                        logger.step(f"kernel-prep {resolved.canonical_target}")
                        res = run_kernel_prep(resolved)
                        p = res["source_prep"]
                        logger.pass_(
                            f"kernel-prep: source_tree={p['source_tree_sha256'][:12]} "
                            f"({p['entry_count']} entries, cache_hit={p['cache_hit']})"
                        )
                    elif goal == "kernel":
                        logger.step(f"kernel {resolved.canonical_target} (-j{eff_jobs})")
                        res = run_kernel(resolved, jobs=eff_jobs, logger=logger)
                        if res.get("output_log"):
                            logger.info(f"output log: {res['output_log']}")
                        if res.get("dry_run"):
                            logger.warn(f"kernel dry-run completed ({resolved.canonical_target})")
                        else:
                            logger.pass_(
                                f"kernel: {resolved.canonical_target} ({len(res['artifacts'])} artifacts)"
                            )
                    elif goal == "clean":
                        logger.step(f"clean {resolved.canonical_target}")
                        res = run_clean(resolved)
                        logger.pass_(f"clean: {res['cleaned']}")
                    phase_timings.append((goal, time.monotonic() - step_started))
            except UniError as exc:
                total_elapsed = time.monotonic() - total_started
                for label, dur in phase_timings:
                    logger.phase_item(label, dur, ok=True)
                logger.error(str(exc))
                logger.banner_failed(total_elapsed)
                return exc.exit_code

            total_elapsed = time.monotonic() - total_started
            for label, dur in phase_timings:
                logger.phase_item(label, dur, ok=True)
            logger.info(f"phases={len(phase_timings)}, output={resolved.out_dir_rel}")
            logger.banner_success(total_elapsed)
            return 0

        if args.command == "verify" and args.verify_cmd == "equivalence":
            resolved = resolve_target(top, _require_target_arg(args.target))
            levels = [lvl.strip().lower() for lvl in args.levels.split(",") if lvl.strip()]
            res = run_verify_equivalence(
                resolved,
                levels=levels,
                baseline_arg=args.baseline,
                l2_baseline_arg=args.l2_baseline,
                l2_stage=args.l2_stage,
                l4_baseline_arg=args.l4_baseline,
                l4_raw_baseline_arg=args.l4_raw_baseline,
                allow_dev=args.allow_dev,
                report_arg=args.report,
                allow_external_report=args.allow_external_report,
            )
            rep = res["report"]
            mode = "formal" if rep["formal_acceptance"] else "dev-override"
            logger.pass_(f"verify equivalence: {resolved.canonical_target} ({mode})")
            for lvl in levels:
                logger.info(f"  {lvl}: {rep['levels'][lvl]['status']}")
            logger.info(f"  report: {res['report_path']}")
            return 0

        raise SchemaError(f"Unsupported command '{args.command}'")

    except UniError as exc:
        logger.error(f"uni: {exc}")
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
