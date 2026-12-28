"""Registry of built-in ecosystem parser plugins across all 9 supported ecosystems."""

from __future__ import annotations

from sbomforge_core.parsers.base import ParserPlugin
from sbomforge_core.parsers.cpp import CPP_PARSERS
from sbomforge_core.parsers.dotnet import DOTNET_PARSERS
from sbomforge_core.parsers.go import GO_PARSERS
from sbomforge_core.parsers.java import JAVA_PARSERS
from sbomforge_core.parsers.javascript import JAVASCRIPT_PARSERS
from sbomforge_core.parsers.php import PHP_PARSERS
from sbomforge_core.parsers.python import PYTHON_PARSERS
from sbomforge_core.parsers.ruby import RUBY_PARSERS
from sbomforge_core.parsers.rust import RUST_PARSERS

BUILTIN_PARSERS: list[ParserPlugin] = [
    *PYTHON_PARSERS,
    *JAVASCRIPT_PARSERS,
    *JAVA_PARSERS,
    *GO_PARSERS,
    *RUST_PARSERS,
    *DOTNET_PARSERS,
    *PHP_PARSERS,
    *RUBY_PARSERS,
    *CPP_PARSERS,
]


def get_parsers() -> list[ParserPlugin]:
    """Return built-in parser plugins sorted highest priority first."""
    return sorted(BUILTIN_PARSERS, key=lambda p: p.priority, reverse=True)
