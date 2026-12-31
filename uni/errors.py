# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
"""Structured error hierarchy for the YouNiXNU build tool."""

from __future__ import annotations


class UniError(Exception):
    """Base error for all expected build-system failures."""

    exit_code: int = 1

    def __init__(self, message: str, *, exit_code: int | None = None) -> None:
        super().__init__(message)
        if exit_code is not None:
            self.exit_code = exit_code


class TargetSyntaxError(UniError):
    """Invalid <product>-<release>-<variant> syntax or identifier."""

    exit_code = 2


class DiscoveryError(UniError):
    """Workspace discovery failure (missing or duplicate definitions)."""

    exit_code = 3


class SchemaError(UniError):
    """TOML schema validation error (unknown key, wrong type, forbidden field)."""

    exit_code = 4


class VariantError(UniError):
    """Variant ambiguity, inheritance violation, conflict, or forbidden override."""

    exit_code = 5


class CapabilityError(UniError):
    """Requested configuration is not enabled by build/capabilities.toml."""

    exit_code = 6


class PolicyError(UniError):
    """Release policy violation or invalid policy file."""

    exit_code = 7


class PatchError(UniError):
    """Patch series validation or application error."""

    exit_code = 8


class BuildExecutionError(UniError):
    """Missing build prerequisites or failing build step."""

    exit_code = 9


class EquivalenceError(UniError):
    """L1-L3 equivalence verification failure or formal acceptance gate violation."""

    exit_code = 10
