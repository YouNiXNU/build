# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Structured terminal logging with Red/Orange/Green/Blue [TAG] formatting and TTY/NO_COLOR gating."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import IO, Mapping

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

RED = "\033[31m"
BANNER_RED = "\033[0;31m"
GREEN = "\033[32m"
BANNER_GREEN = "\033[0;32m"
YELLOW = "\033[33m"
BLUE = "\033[94m"
ORANGE_256 = "\033[38;5;208m"
ACCENT_256 = "\033[38;5;216m"

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_ERROR_ANCHORS = (
    "error:",
    "fatal error:",
    "ERROR:",
    "panic:",
    "Traceback (most recent call last):",
)
_ERROR_ANCHORS_LOWER = tuple(a.lower() for a in _ERROR_ANCHORS)
_CANCEL_NOISE_SUBSTRS = (
    "ninja: build stopped: subcommand failed.",
    "make: *** wait:",
)


def strip_ansi(text: str) -> str:
    """Remove ANSI CSI escape sequences for plain log files and non-TTY output."""
    return _ANSI_CSI_RE.sub("", text)


def supports_color(
    stream: IO[str],
    *,
    no_color: bool = False,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True only when ANSI color output is appropriate for stream and environment."""
    if no_color:
        return False
    environ = os.environ if env is None else env
    if "NO_COLOR" in environ:
        return False
    term = environ.get("TERM", "")
    if not term or term == "dumb":
        return False
    isatty = getattr(stream, "isatty", None)
    if not callable(isatty):
        return False
    try:
        return bool(isatty())
    except OSError:
        return False


def supports_256_color(env: Mapping[str, str] | None = None) -> bool:
    """Return True when terminal advertises 256-color or truecolor support."""
    environ = os.environ if env is None else env
    colorterm = environ.get("COLORTERM", "").lower()
    if "truecolor" in colorterm or "24bit" in colorterm:
        return True
    term = environ.get("TERM", "").lower()
    return "256color" in term or "direct" in term


def supports_utf8(stream: IO[str]) -> bool:
    """Return True when stream encoding supports UTF-8 status glyphs."""
    enc = getattr(stream, "encoding", None) or ""
    return "utf" in enc.lower()


def format_duration(seconds: float) -> str:
    """Format elapsed seconds cleanly (<60s -> 12.4s, <1h -> 1m42s, >=1h -> 1h02m03s)."""
    sec = max(0.0, float(seconds))
    if sec < 60.0:
        return f"{sec:.1f}s"
    total = int(sec)
    if total < 3600:
        return f"{total // 60}m{total % 60:02d}s"
    hours = total // 3600
    rem = total % 3600
    return f"{hours}h{rem // 60:02d}m{rem % 60:02d}s"


def colorize_subprocess_line(line: str, *, use_color: bool, use_256: bool) -> str:
    """Apply line-level Red/Orange/Green/Blue styling to subprocess output when color is enabled."""
    if not use_color:
        return strip_ansi(line)
    plain = strip_ansi(line)
    orange = ORANGE_256 if use_256 else YELLOW
    if plain.startswith("[ERROR]") or plain.startswith("[FAILED]"):
        return f"{RED}{plain}{RESET}"
    if plain.startswith("[WARN]"):
        tag_end = len("[WARN]")
        return f"{orange}{plain[:tag_end]}{RESET}{plain[tag_end:]}"
    if plain.startswith("[PASS]") or plain.startswith("[OK]"):
        tag_end = plain.index("]") + 1
        return f"{GREEN}{plain[:tag_end]}{RESET}{plain[tag_end:]}"
    lower = plain.lower()
    if plain.startswith("FAILED:") or "fatal error:" in lower or "error:" in lower:
        return f"{RED}{plain}{RESET}"
    if "warning:" in lower:
        return f"{orange}{plain}{RESET}"
    if plain.startswith("[") and "]" in plain:
        end = plain.index("]") + 1
        return f"{BLUE}{plain[:end]}{RESET}{plain[end:]}"
    return plain


def extract_failure_block(
    text: str,
    *,
    max_context: int = 8,
    fallback_lines: int = 40,
) -> str:
    """Extract focused FAILED:/error-anchor blocks (or final lines) from a build log."""
    lines = text.splitlines()
    if not lines:
        return ""

    failed_blocks: list[list[str]] = []
    idx = 0
    while idx < len(lines):
        if lines[idx].startswith("FAILED:"):
            block = [lines[idx]]
            j = idx + 1
            while j < len(lines) and len(block) <= max_context:
                if lines[j].startswith("FAILED:"):
                    break
                block.append(lines[j])
                j += 1
            if not all(any(noise in ln for noise in _CANCEL_NOISE_SUBSTRS) for ln in block[1:]):
                failed_blocks.append(block)
            idx = j
        else:
            idx += 1

    if failed_blocks:
        extracted = "\n".join("\n".join(b) for b in failed_blocks)
    else:
        anchor_indices = [
            i for i, ln in enumerate(lines)
            if any(anchor in ln.lower() for anchor in _ERROR_ANCHORS_LOWER)
        ]
        if anchor_indices:
            selected: set[int] = set()
            for ai in anchor_indices[-3:]:
                for k in range(max(0, ai - 1), min(len(lines), ai + max_context + 1)):
                    selected.add(k)
            extracted = "\n".join(lines[i] for i in sorted(selected))
        else:
            extracted = "\n".join(lines[-fallback_lines:])

    if "\x1b" in extracted and not extracted.endswith(RESET):
        extracted += RESET
    return extracted


def rotate_logs(log_dir: Path, prefix: str = "uni-output_", keep: int = 8) -> None:
    """Keep at most `keep` newest log files matching prefix inside log_dir."""
    if not log_dir.is_dir() or keep < 1:
        return
    matches = sorted(
        (p for p in log_dir.glob(f"{prefix}*.log") if p.is_file() and not p.is_symlink()),
        key=lambda p: (p.stat().st_mtime_ns, p.name),
    )
    excess = len(matches) - keep
    for old in matches[: max(0, excess)]:
        try:
            old.unlink()
        except OSError:
            pass


class Logger:
    """Unified [TAG] terminal logger with strict TTY/NO_COLOR/stream discipline."""

    def __init__(
        self,
        *,
        no_color: bool = False,
        quiet: bool = False,
        verbose: bool = False,
        stdout: IO[str] | None = None,
        stderr: IO[str] | None = None,
        env: Mapping[str, str] | None = None,
        log_file: IO[str] | None = None,
    ) -> None:
        self.stdout = sys.stdout if stdout is None else stdout
        self.stderr = sys.stderr if stderr is None else stderr
        self.quiet = quiet
        self.verbose = verbose
        self.log_file = log_file
        self.out_color = supports_color(self.stdout, no_color=no_color, env=env)
        self.err_color = supports_color(self.stderr, no_color=no_color, env=env)
        self.use_256 = supports_256_color(env=env)
        self.out_utf8 = supports_utf8(self.stdout)
        self.err_utf8 = supports_utf8(self.stderr)

    @property
    def orange(self) -> str:
        return ORANGE_256 if self.use_256 else YELLOW

    @property
    def accent(self) -> str:
        return ACCENT_256 if self.use_256 else YELLOW

    def _record_plain(self, line: str) -> None:
        if self.log_file is not None:
            self.log_file.write(strip_ansi(line) + "\n")
            self.log_file.flush()

    def _emit(
        self,
        stream: IO[str],
        use_color: bool,
        tag: str,
        color_code: str,
        message: str,
        *,
        color_body: bool = False,
    ) -> None:
        plain = f"[{tag}] {message}"
        self._record_plain(plain)
        if use_color:
            if color_body:
                rendered = f"{color_code}[{tag}] {message}{RESET}"
            else:
                rendered = f"{color_code}[{tag}]{RESET} {message}"
        else:
            rendered = plain
        stream.write(rendered + "\n")
        stream.flush()

    def info(self, message: str) -> None:
        if self.quiet:
            self._record_plain(f"[INFO] {message}")
            return
        self._emit(self.stdout, self.out_color, "INFO", BLUE, message)

    def debug(self, message: str) -> None:
        if not self.verbose:
            return
        self._emit(self.stdout, self.out_color, "INFO", DIM, message)

    def step(self, message: str) -> None:
        if self.quiet:
            self._record_plain(f"[STEP] {message}")
            return
        self._emit(self.stdout, self.out_color, "STEP", BLUE, message)

    def pass_(self, message: str) -> None:
        self._emit(self.stdout, self.out_color, "PASS", GREEN, message)

    def ok(self, message: str) -> None:
        self._emit(self.stdout, self.out_color, "OK", GREEN, message)

    def warn(self, message: str) -> None:
        self._emit(self.stderr, self.err_color, "WARN", self.orange, message)

    def error(self, message: str) -> None:
        self._emit(self.stderr, self.err_color, "ERROR", RED, message, color_body=True)

    def failed(self, message: str) -> None:
        self._emit(self.stderr, self.err_color, "FAILED", RED, message, color_body=True)

    def phase_item(self, label: str, elapsed_s: float, *, ok: bool = True) -> None:
        dur = format_duration(elapsed_s)
        stream = self.stdout if ok else self.stderr
        use_color = self.out_color if ok else self.err_color
        glyph = "●" if (self.out_utf8 if ok else self.err_utf8) else "*"
        plain = f"  {glyph} {label} ({dur})"
        self._record_plain(plain)
        if self.quiet and ok:
            return
        if use_color:
            if ok:
                rendered = f"  {GREEN}{glyph}{RESET} {self.accent}{label}{RESET} {GREEN}({dur}){RESET}"
            else:
                rendered = f"  {RED}{glyph} {label} ({dur}){RESET}"
        else:
            rendered = plain
        stream.write(rendered + "\n")
        stream.flush()

    def banner_success(self, elapsed_s: float) -> None:
        dur = format_duration(elapsed_s)
        text = f"#### build completed successfully ({dur}) ####"
        self._record_plain(text)
        if self.quiet:
            return
        rendered = f"{BANNER_GREEN}{text}{RESET}" if self.out_color else text
        self.stdout.write("\n" + rendered + "\n")
        self.stdout.flush()

    def banner_failed(self, elapsed_s: float) -> None:
        dur = format_duration(elapsed_s)
        text = f"#### failed to build some targets ({dur}) ####"
        self._record_plain(text)
        rendered = f"{BANNER_RED}{text}{RESET}" if self.err_color else text
        self.stderr.write("\n" + rendered + "\n")
        self.stderr.flush()

    def failure_block(self, raw_log: str) -> None:
        block = extract_failure_block(raw_log)
        if not block:
            return
        for raw_line in block.splitlines():
            self._record_plain(raw_line)
            styled = colorize_subprocess_line(
                raw_line, use_color=self.err_color, use_256=self.use_256
            )
            self.stderr.write(styled + "\n")
        self.stderr.flush()
