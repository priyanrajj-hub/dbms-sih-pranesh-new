"""Top-level scanning orchestrator — single entry point for CLI and API."""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

from sbomforge_core import __version__
from sbomforge_core.config import SbomForgeConfig, load_config
from sbomforge_core.deep import run_deep_resolution
from sbomforge_core.deep_ai_audit import run_deep_ai_code_audit
from sbomforge_core.detect import read_git_info, walk_project_files
from sbomforge_core.inhouse.ast_imports import detect_undeclared_imports
from sbomforge_core.inhouse.first_party import detect_first_party_modules
from sbomforge_core.inhouse.vendored import detect_vendored_libraries
from sbomforge_core.models import (
    SEVERITY_RANK,
    CompletenessIssue,
    Component,
    Confidence,
    DependencyEdge,
    Evidence,
    Origin,
    ScanMetadata,
    ScanResult,
    Scope,
    Severity,
)
from sbomforge_core.parsers import get_parsers
from sbomforge_core.parsers.base import ParseContext, ParseResult, make_purl
from sbomforge_core.policy import evaluate_policy
from sbomforge_core.repo_intel import run_repo_intel
from sbomforge_core.resolve import merge_parse_results
from sbomforge_core.security_scan import run_security_scan
from sbomforge_core.storage import Storage
from sbomforge_core.taint_audit import run_taint_and_api_audit
from sbomforge_core.validate import evaluate_ntia_minimum_elements
from sbomforge_core.vuln.kev_epss import enrich_kev_epss
from sbomforge_core.vuln.osv import check_vulnerabilities_osv

ProgressCallback = Callable[[str, str], None]


def scan_project(
    path: str | Path,
    *,
    config_path: Path | None = None,
    config_override: SbomForgeConfig | None = None,
    deep: bool = False,
    enable_inhouse: bool = True,
    run_sast: bool = True,
    deep_ai: bool = False,
    ai_config: dict[str, str] | None = None,
    use_external_scanners: bool = True,
    check_vulns: bool = False,
    offline: bool = False,
    fail_on: Severity | None = None,
    storage: Storage | None = None,
    progress: ProgressCallback | None = None,
) -> ScanResult:
    """
    Scan a project directory and return a canonical ScanResult.

    Default mode never executes any code from the scanned repository.
    """
    t0 = time.perf_counter()
    root = Path(path).resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(f"Scan target is not a directory: {root}")

    def _emit(stage: str, msg: str) -> None:
        if progress:
            progress(stage, msg)

    _emit("config", "Loading configuration and discovering files")
    config = config_override or load_config(root, config_path)
    files = walk_project_files(root, config.exclude_paths)
    file_set = set(files)
    git_info = read_git_info(root)

    _emit("parse", f"Parsing manifests and lockfiles ({len(files)} files discovered)")
    parsers = get_parsers()
    parse_results: list[tuple[Path, ParseResult]] = []
    files_scanned: list[str] = []
    ecosystems: set[str] = set()
    root_name = root.name
    root_version: str | None = None
    root_license: str | None = None

    for fpath in files:
        for plugin in parsers:
            if plugin.match(fpath):
                try:
                    res = plugin.parse(
                        ParseContext(
                            project_root=root,
                            file_path=fpath,
                            config=config,
                            all_files=file_set,
                        )
                    )
                except Exception as exc:
                    rel = fpath.relative_to(root).as_posix()
                    res = ParseResult(
                        ecosystem=plugin.ecosystem,
                        is_lockfile=plugin.is_lockfile,
                        issues=[
                            CompletenessIssue(
                                file=rel,
                                ecosystem=plugin.ecosystem,
                                reason=f"Parser '{plugin.name}' failed: {exc}",
                                severity="error",
                            )
                        ],
                    )
                rel_path = fpath.relative_to(root)
                parse_results.append((rel_path, res))
                files_scanned.append(rel_path.as_posix())
                if res.components or res.issues:
                    ecosystems.add(res.ecosystem)
                # Prefer root-level manifest/lockfile name & version
                if len(rel_path.parts) == 1:
                    if res.root_name and (root_name == root.name or not res.is_lockfile):
                        root_name = res.root_name
                    if res.root_version and not root_version:
                        root_version = res.root_version
                    if res.root_license and not root_license:
                        root_license = res.root_license
                break  # highest-priority matching parser handles each file

    root_props: dict[str, str] = {}
    if git_info.commit:
        root_props["git_commit"] = git_info.commit
    if git_info.remote_url:
        root_props["git_remote"] = git_info.remote_url

    root_component = Component(
        key=f"root:{root_name}@{root_version or 'local'}",
        name=root_name,
        version=root_version,
        ecosystem="generic",
        purl=make_purl("generic", root_name, root_version),
        origin=Origin.FIRST_PARTY,
        scope=Scope.RUNTIME,
        is_direct=True,
        licenses=[root_license] if root_license else [],
        supplier=config.supplier if config.supplier != "NOASSERTION" else None,
        evidence=[Evidence(file=".", method="git_module" if git_info.commit else "manifest", detail="Project root")],
        confidence=Confidence.HIGH,
        incomplete=False,
        properties=root_props,
    )

    _emit("resolve", "Merging dependency graph and enforcing first-party isolation")
    components, edges, issues, lockfiles_used, manifests_only = merge_parse_results(
        parse_results,
        root_component,
        config,
    )

    undeclared_imports: list[dict[str, object]] = []
    if enable_inhouse:
        _emit("inhouse", "Detecting first-party modules, vendored assets, and undeclared AST imports")
        existing_keys = {c.key for c in components}

        fp_modules = detect_first_party_modules(root, files, config, git_info)
        for mod in fp_modules:
            if mod.key not in existing_keys:
                components.append(mod)
                existing_keys.add(mod.key)
                edges.append(DependencyEdge(parent=root_component.key, child=mod.key, scope=Scope.RUNTIME))

        vendored = detect_vendored_libraries(root, files)
        for vc in vendored:
            if vc.key not in existing_keys:
                components.append(vc)
                existing_keys.add(vc.key)
                edges.append(DependencyEdge(parent=root_component.key, child=vc.key, scope=Scope.RUNTIME))

        # Pass current declared + first-party components so AST only flags truly unmanaged imports
        unmanaged, undeclared_imports = detect_undeclared_imports(root, files, components, config)
        for uc in unmanaged:
            if uc.key not in existing_keys:
                components.append(uc)
                existing_keys.add(uc.key)
                edges.append(DependencyEdge(parent=root_component.key, child=uc.key, scope=Scope.UNKNOWN))
        if unmanaged:
            issues.append(
                CompletenessIssue(
                    file="(source AST)",
                    ecosystem="multi",
                    reason=f"Detected {len(unmanaged)} import(s) not declared in any manifest/lockfile.",
                    severity="warning",
                )
            )

        components.sort(key=lambda c: (c.ecosystem, c.namespace or "", c.name, c.version or ""))

    deep_ms: float | None = None
    if deep:
        _emit("deep", "Running sandboxed native resolvers (--deep)")
        deep_comps, deep_issues, deep_ms = run_deep_resolution(root)
        existing_keys = {c.key for c in components}
        for dc in deep_comps:
            if dc.key not in existing_keys:
                components.append(dc)
                existing_keys.add(dc.key)
                edges.append(DependencyEdge(parent=root_component.key, child=dc.key, scope=dc.scope))
        issues.extend(deep_issues)
        components.sort(key=lambda c: (c.ecosystem, c.namespace or "", c.name, c.version or ""))

    duration_ms = (time.perf_counter() - t0) * 1000.0
    incomplete = bool(manifests_only) or any(c.incomplete for c in components) or any(
        i.severity == "error" for i in issues
    )

    metadata = ScanMetadata(
        tool_name="SBOMForge",
        tool_version=__version__,
        author=config.author,
        supplier=config.supplier,
        organization=config.organization,
        root_name=root_name,
        root_version=root_version,
        root_path=str(root),
        ecosystems_detected=sorted(ecosystems),
        files_scanned=sorted(set(files_scanned)),
        lockfiles_used=lockfiles_used,
        manifests_only=manifests_only,
        git=git_info,
        deep_mode=deep,
        incomplete=incomplete,
        completeness_issues=issues,
        duration_ms=round(duration_ms, 2),
        extra={"deep_ms": deep_ms} if deep_ms is not None else {},
    )

    scan = ScanResult(
        metadata=metadata,
        root_component=root_component,
        components=components,
        edges=edges,
        undeclared_imports=undeclared_imports,
    )

    if run_sast:
        _emit("sast", "Running static SAST, redacted secret, and Dockerfile/Compose checks")
        scan.security = run_security_scan(root, files)
        _emit("intel", "Discovering deployments (Vercel/Netlify/Firebase/etc.), leak artifacts, and config errors")
        intel_summary, intel_findings = run_repo_intel(root, files, existing_findings=scan.security.findings)
        scan.repo_intel = intel_summary
        if intel_findings:
            scan.security.findings.extend(intel_findings)
        _emit("taint", "Tracing AST source-to-sink call chains, API auth guards, and agent configs")
        taint_findings = run_taint_and_api_audit(
            root,
            files,
            existing_findings=scan.security.findings,
            use_external_tools=use_external_scanners,
        )
        if taint_findings:
            scan.security.findings.extend(taint_findings)
        if deep_ai and ai_config:
            _emit("ai_deep", f"Running multi-phase LLM code audit ({ai_config.get('model') or 'configured model'})")
            ai_findings, ai_meta = run_deep_ai_code_audit(
                root,
                files,
                scan.security.findings,
                provider=ai_config.get("provider", ""),
                base_url=ai_config.get("base_url", ""),
                model=ai_config.get("model", ""),
                api_key=ai_config.get("api_key", ""),
            )
            scan.metadata.extra["deep_ai_audit"] = ai_meta
            if ai_findings:
                scan.security.findings.extend(ai_findings)
        scan.security.findings.sort(
            key=lambda f: (
                -SEVERITY_RANK.get(f.severity, 0),
                0 if f.category in {"taint", "ai_deep"} else (1 if f.category == "api" else 2),
                f.file,
                f.line or 0,
            )
        )

    if check_vulns:
        _emit("vulns", "Checking third-party PURLs against OSV.dev" + (" (offline cache)" if offline else ""))
        vuln_summary, vuln_ms = check_vulnerabilities_osv(scan, storage=storage, offline=offline)
        if vuln_summary.findings:
            ti = enrich_kev_epss(vuln_summary, storage=storage, offline=offline)
            scan.metadata.extra["threat_intel"] = ti
        scan.vulnerabilities = vuln_summary
        scan.metadata.extra["vuln_lookup_ms"] = vuln_ms
    elif offline:
        scan.vulnerabilities.offline = True

    _emit("policy", "Evaluating licence policy, severity thresholds, and NTIA minimum elements")
    scan.policy = evaluate_policy(scan, config.policy, fail_on_override=fail_on)
    scan.ntia = evaluate_ntia_minimum_elements(scan)
    return scan
