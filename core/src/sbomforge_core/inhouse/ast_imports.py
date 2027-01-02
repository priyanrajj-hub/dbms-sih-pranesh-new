"""AST-based undeclared import detector for Python (`ast`) and JS/TS (`tree-sitter`)."""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from typing import Any

import tree_sitter as ts
import tree_sitter_javascript as tsjs
import tree_sitter_typescript as tsts
from packaging.utils import canonicalize_name

from sbomforge_core.config import SbomForgeConfig
from sbomforge_core.models import (
    Component,
    Confidence,
    Evidence,
    Origin,
    Scope,
)
from sbomforge_core.parsers.base import make_purl

_MAX_SOURCE_BYTES = 2 * 1024 * 1024

# Common Python top-level import name -> canonical PyPI distribution name
_PY_IMPORT_TO_PYPI: dict[str, str] = {
    "yaml": "pyyaml",
    "cv2": "opencv-python",
    "pil": "pillow",
    "sklearn": "scikit-learn",
    "bs4": "beautifulsoup4",
    "dateutil": "python-dateutil",
    "dotenv": "python-dotenv",
    "jwt": "pyjwt",
    "crypto": "pycryptodome",
    "cryptodome": "pycryptodome",
    "serial": "pyserial",
    "usb": "pyusb",
    "magic": "python-magic",
    "psycopg2": "psycopg2-binary",
    "dns": "dnspython",
    "jose": "python-jose",
    "multipart": "python-multipart",
    "google": "google-api-core",
    "attr": "attrs",
    "git": "gitpython",
    "zmq": "pyzmq",
    "wx": "wxpython",
    "tk": "tkinter",
    "websocket": "websocket-client",
    "nacl": "pynacl",
    "OpenSSL": "pyopenssl",
    "openssl": "pyopenssl",
    "cyclonedx": "cyclonedx-python-lib",
    "packageurl": "packageurl-python",
}

_NODE_BUILTINS: frozenset[str] = frozenset({
    "assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants",
    "crypto", "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http",
    "http2", "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process",
    "punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys",
    "test", "timers", "tls", "trace_events", "tty", "url", "util", "v8", "vm", "wasi",
    "worker_threads", "zlib",
})

_JS_EXTS = {".js", ".jsx", ".mjs", ".cjs"}
_TS_EXTS = {".ts", ".mts", ".cts"}
_TSX_EXTS = {".tsx"}

_PARSERS: dict[str, ts.Parser] = {}


def _get_ts_parser(kind: str) -> ts.Parser:
    if kind not in _PARSERS:
        if kind == "js":
            lang = ts.Language(tsjs.language())
        elif kind == "tsx":
            lang = ts.Language(tsts.language_tsx())
        else:
            lang = ts.Language(tsts.language_typescript())
        _PARSERS[kind] = ts.Parser(lang)
    return _PARSERS[kind]


def _local_python_modules(root: Path, files: list[Path]) -> set[str]:
    """Collect local top-level Python module/package names so internal imports aren't flagged."""
    locals_set: set[str] = set()
    for fpath in files:
        if fpath.suffix != ".py":
            continue
        rel = fpath.relative_to(root)
        parts = rel.parts
        if len(parts) == 1:
            locals_set.add(fpath.stem.lower())
        else:
            # e.g. src/my_pkg/... or pkg/__init__.py
            locals_set.add(parts[0].lower())
            if parts[0].lower() in {"src", "lib", "app", "core", "cli", "api", "tests"} and len(parts) >= 2:
                locals_set.add(Path(parts[1]).stem.lower())
            if fpath.name == "__init__.py" and len(parts) >= 2:
                locals_set.add(parts[-2].lower())
    return locals_set


def _extract_python_imports(path: Path) -> list[tuple[str, int]]:
    try:
        if path.stat().st_size > _MAX_SOURCE_BYTES:
            return []
        source = path.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(source, filename=str(path))
    except (OSError, SyntaxError, ValueError):
        return []

    found: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top:
                    found.append((top, node.lineno))
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                continue  # relative import
            if node.module:
                top = node.module.split(".", 1)[0]
                if top:
                    found.append((top, node.lineno))
    return found


def _strip_js_string(node: ts.Node) -> str | None:
    if node.type == "string":
        for ch in node.children:
            if ch.type == "string_fragment":
                return ch.text.decode("utf-8", errors="ignore")
        txt = node.text.decode("utf-8", errors="ignore").strip()
        if len(txt) >= 2 and txt[0] in {"'", '"', "`"} and txt[-1] == txt[0]:
            return txt[1:-1]
    elif node.type == "template_string" and all(ch.type != "template_substitution" for ch in node.children):
        # Only static template strings without interpolation
        return node.text.decode("utf-8", errors="ignore").strip("`")
    return None


def _js_pkg_name(spec: str) -> str | None:
    s = spec.strip()
    if not s or s.startswith((".", "/", "#", "node:", "http://", "https://", "data:", "virtual:", "@/", "~/")):
        return None
    base = s.split("/", 2)
    if s.startswith("@"):
        return f"{base[0]}/{base[1]}" if len(base) >= 2 else None
    pkg = base[0]
    if pkg in _NODE_BUILTINS:
        return None
    return pkg


def _extract_js_ts_imports(path: Path) -> list[tuple[str, int]]:
    try:
        if path.stat().st_size > _MAX_SOURCE_BYTES:
            return []
        raw = path.read_bytes()
    except OSError:
        return []

    ext = path.suffix.lower()
    kind = "js" if ext in _JS_EXTS else ("tsx" if ext in _TSX_EXTS else "ts")
    parser = _get_ts_parser(kind)
    tree = parser.parse(raw)

    found: list[tuple[str, int]] = []
    stack: list[ts.Node] = [tree.root_node]
    while stack:
        node = stack.pop()
        ntype = node.type
        if ntype in {"import_statement", "export_statement"}:
            src_node = node.child_by_field_name("source")
            if src_node is not None:
                spec = _strip_js_string(src_node)
                if spec:
                    found.append((spec, node.start_point[0] + 1))
        elif ntype == "call_expression":
            fn_node = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if fn_node is not None and args_node is not None:
                fn_kind = fn_node.type
                fn_text = fn_node.text.decode("utf-8", errors="ignore") if fn_kind == "identifier" else ""
                if fn_kind == "import" or fn_text == "require":
                    for arg in args_node.named_children:
                        spec = _strip_js_string(arg)
                        if spec:
                            found.append((spec, node.start_point[0] + 1))
                        break
        # Continue walking children in source order
        for ch in reversed(node.children):
            stack.append(ch)
    return found


def detect_undeclared_imports(
    root: Path,
    files: list[Path],
    declared_components: list[Component],
    config: SbomForgeConfig,
) -> tuple[list[Component], list[dict[str, Any]]]:
    """
    Find Python and JS/TS imports absent from all manifests/lockfiles.

    Returns (unmanaged_components, undeclared_import_records).
    """
    declared_py: set[str] = set()
    declared_npm: set[str] = set()
    for comp in declared_components:
        if comp.ecosystem == "pypi":
            norm = canonicalize_name(comp.name)
            declared_py.add(norm)
            declared_py.add(norm.replace("-", "_"))
            # Also add reverse aliases
            for imp_alias, pypi_name in _PY_IMPORT_TO_PYPI.items():
                if canonicalize_name(pypi_name) == norm:
                    declared_py.add(imp_alias.lower())
        elif comp.ecosystem == "npm":
            full = f"{comp.namespace}/{comp.name}" if comp.namespace else comp.name
            declared_npm.add(full.lower())
            declared_npm.add(comp.name.lower())

    stdlib_py = {m.lower() for m in sys.stdlib_module_names}
    local_py = _local_python_modules(root, files)

    unmanaged_by_key: dict[str, Component] = {}
    records: list[dict[str, Any]] = []

    for fpath in files:
        rel_posix = fpath.relative_to(root).as_posix()
        ext = fpath.suffix.lower()

        # Skip test files for undeclared noise? Keep tests scanned only if not vendored; skip vendor dirs
        parts_low = {p.lower() for p in fpath.relative_to(root).parts[:-1]}
        if parts_low & {"vendor", "third_party", "third-party", "vendored"}:
            continue

        if ext == ".py":
            for mod_name, line_no in _extract_python_imports(fpath):
                low = mod_name.lower()
                if low in stdlib_py or low in local_py or low.startswith("_"):
                    continue
                if config.is_internal_name(mod_name):
                    continue
                mapped = _PY_IMPORT_TO_PYPI.get(low, low)
                norm = canonicalize_name(mapped)
                if norm in declared_py or low in declared_py or norm.replace("-", "_") in declared_py:
                    continue
                key = f"unmanaged:pypi:{norm}"
                records.append({
                    "ecosystem": "pypi",
                    "import_name": mod_name,
                    "candidate_package": norm,
                    "file": rel_posix,
                    "line": line_no,
                })
                if key not in unmanaged_by_key:
                    unmanaged_by_key[key] = Component(
                        key=key,
                        name=norm,
                        version=None,
                        ecosystem="pypi",
                        purl=make_purl("pypi", norm),
                        origin=Origin.UNMANAGED,
                        scope=Scope.UNKNOWN,
                        is_direct=True,
                        evidence=[
                            Evidence(
                                file=rel_posix,
                                method="ast_import",
                                detail=f"Python AST import '{mod_name}' not declared in manifests",
                                line=line_no,
                            )
                        ],
                        confidence=Confidence.LOW,
                        incomplete=True,
                        properties={"import_name": mod_name},
                    )
                else:
                    comp = unmanaged_by_key[key]
                    if len(comp.evidence) < 10 and all(e.file != rel_posix for e in comp.evidence):
                        comp.evidence.append(
                            Evidence(
                                file=rel_posix,
                                method="ast_import",
                                detail=f"Python AST import '{mod_name}' not declared in manifests",
                                line=line_no,
                            )
                        )

        elif ext in (_JS_EXTS | _TS_EXTS | _TSX_EXTS):
            for spec, line_no in _extract_js_ts_imports(fpath):
                pkg = _js_pkg_name(spec)
                if not pkg:
                    continue
                ns: str | None = None
                name = pkg
                if pkg.startswith("@") and "/" in pkg:
                    ns, name = pkg.split("/", 1)
                if config.is_internal_name(name, ns):
                    continue
                if pkg.lower() in declared_npm:
                    continue
                key = f"unmanaged:npm:{pkg.lower()}"
                records.append({
                    "ecosystem": "npm",
                    "import_name": spec,
                    "candidate_package": pkg,
                    "file": rel_posix,
                    "line": line_no,
                })
                if key not in unmanaged_by_key:
                    unmanaged_by_key[key] = Component(
                        key=key,
                        name=name,
                        namespace=ns,
                        version=None,
                        ecosystem="npm",
                        purl=make_purl("npm", name, namespace=ns),
                        origin=Origin.UNMANAGED,
                        scope=Scope.UNKNOWN,
                        is_direct=True,
                        evidence=[
                            Evidence(
                                file=rel_posix,
                                method="ast_import",
                                detail=f"JS/TS AST import '{spec}' not declared in manifests",
                                line=line_no,
                            )
                        ],
                        confidence=Confidence.LOW,
                        incomplete=True,
                        properties={"import_name": spec},
                    )
                else:
                    comp = unmanaged_by_key[key]
                    if len(comp.evidence) < 10 and all(e.file != rel_posix for e in comp.evidence):
                        comp.evidence.append(
                            Evidence(
                                file=rel_posix,
                                method="ast_import",
                                detail=f"JS/TS AST import '{spec}' not declared in manifests",
                                line=line_no,
                            )
                        )

    return sorted(unmanaged_by_key.values(), key=lambda c: c.key), records
