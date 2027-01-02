"""Shared zero-dependency text helpers (redacted code excerpts & LLM think-tag stripping) to keep core DAG acyclic."""

from __future__ import annotations

import re
from collections.abc import Callable

_THINK_TAG_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL | re.IGNORECASE)
_EXCERPT_SECRET_HINT_RE = re.compile(
    r"(?i)(?:api_?key|secret|token|pass(?:word|wd)?|pwd|client_?secret|private_?key|auth_?token)\s*[:=]"
)
_EXCERPT_QUOTED_RE = re.compile(r"""(["'])(?:(?=(\\?))\2.){6,}?\1""")


def extract_think_tag(text: str) -> str | None:
    """Return content inside `<think>...</think>` if present."""
    m = _THINK_TAG_RE.search(text)
    return m.group(1).strip() if m else None


def strip_think_tags(text: str) -> str:
    """Remove `<think>...</think>` reasoning blocks emitted by reasoning LLMs before JSON parsing."""
    return _THINK_TAG_RE.sub("", text).strip()


def format_code_excerpt(
    lines: list[str],
    line_no: int | None,
    *,
    radius: int = 2,
    redact_line: bool = False,
    secret_res: list[tuple[str, str, re.Pattern[str]]] | None = None,
    extra_redactor: Callable[[str], str] | None = None,
) -> str:
    """Build a redacted line-numbered excerpt around a flagged line with zero circular imports."""
    if not lines:
        return ""
    clamped = min(len(lines), max(1, line_no or 1))
    lo = max(1, clamped - radius)
    hi = min(len(lines), clamped + radius)
    out: list[str] = []
    for i in range(lo, hi + 1):
        is_hit = i == clamped
        txt = lines[i - 1]
        if extra_redactor is not None:
            txt = extra_redactor(txt)
        for _sr, _st, spat in secret_res or []:
            txt = spat.sub(lambda m: m.group(0).replace(m.group(1), "<REDACTED>"), txt)
        if (redact_line and is_hit) or _EXCERPT_SECRET_HINT_RE.search(txt):
            txt = _EXCERPT_QUOTED_RE.sub(lambda m: f"{m.group(1)}<REDACTED>{m.group(1)}", txt)
        out.append(f"{'>' if is_hit else ' '}{i:4d} | {txt[:180]}")
    return "\n".join(out)
