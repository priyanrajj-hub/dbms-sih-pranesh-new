"""Registry of built-in ecosystem parser plugins."""

from __future__ import annotations

from sbomforge_core.parsers.base import ParserPlugin
from sbomforge_core.parsers.go import GO_PARSERS
from sbomforge_core.parsers.java import JAVA_PARSERS
from sbomforge_core.parsers.javascript import JAVASCRIPT_PARSERS
from sbomforge_core.parsers.python import PYTHON_PARSERS

BUILTIN_PARSERS: list[ParserPlugin] = [
    *PYTHON_PARSERS,
    *JAVASCRIPT_PARSERS,
    *JAVA_PARSERS,
    *GO_PARSERS,
]


def get_parsers() -> list[ParserPlugin]:
    """Return built-in parser plugins sorted highest priority first."""
    return sorted(BUILTIN_PARSERS, key=lambda p: p.priority, reverse=True)
