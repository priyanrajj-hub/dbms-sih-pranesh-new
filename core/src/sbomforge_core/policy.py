"""SPDX licence allow/deny policy engine and vulnerability severity threshold gate."""

from __future__ import annotations

from license_expression import ExpressionError, get_spdx_licensing

from sbomforge_core.config import PolicyConfig
from sbomforge_core.models import (
    SEVERITY_RANK,
    Origin,
    PolicyResult,
    PolicyViolation,
    ScanResult,
    Severity,
)

_SPDX = get_spdx_licensing()


def _extract_license_keys(raw_lic: str) -> set[str]:
    try:
        expr = _SPDX.parse(raw_lic, validate=False)
        if expr is not None:
            return {k.lower() for k in _SPDX.license_keys(expr)}
    except ExpressionError:
        pass
    return {raw_lic.strip().lower()}


def evaluate_policy(
    scan: ScanResult,
    policy_cfg: PolicyConfig,
    *,
    fail_on_override: Severity | None = None,
) -> PolicyResult:
    """Evaluate licence allow/deny policy and severity threshold against a ScanResult."""
    threshold = fail_on_override if fail_on_override is not None else policy_cfg.fail_on_severity
    allow_set = {x.strip().lower() for x in policy_cfg.license_allow if x.strip()}
    deny_set = {x.strip().lower() for x in policy_cfg.license_deny if x.strip()}

    lic_violations: list[PolicyViolation] = []
    for comp in scan.components:
        if comp.origin == Origin.FIRST_PARTY:
            continue
        if not comp.licenses:
            continue
        seen_keys: set[str] = set()
        for raw in comp.licenses:
            if not raw or raw.strip().upper() == "NOASSERTION":
                continue
            seen_keys.update(_extract_license_keys(raw))

        for k in sorted(seen_keys):
            if k in deny_set:
                lic_violations.append(
                    PolicyViolation(
                        rule="license_deny",
                        component_key=comp.key,
                        component_name=f"{comp.namespace}/{comp.name}" if comp.namespace else comp.name,
                        component_version=comp.version,
                        detail=f"Denied SPDX license '{k}' detected.",
                    )
                )
        if allow_set and seen_keys and not (seen_keys <= allow_set):
            disallowed = sorted(seen_keys - allow_set)
            lic_violations.append(
                PolicyViolation(
                    rule="license_allow",
                    component_key=comp.key,
                    component_name=f"{comp.namespace}/{comp.name}" if comp.namespace else comp.name,
                    component_version=comp.version,
                    detail=f"License(s) not in allow list: {', '.join(disallowed)}.",
                )
            )

    sev_violations: list[PolicyViolation] = []
    if threshold is not None:
        min_rank = SEVERITY_RANK[threshold]
        for f in scan.vulnerabilities.findings:
            if SEVERITY_RANK[f.severity] >= min_rank:
                sev_violations.append(
                    PolicyViolation(
                        rule="severity_threshold",
                        component_key=f.component_key,
                        component_name=f.component_name,
                        component_version=f.component_version,
                        detail=f"{f.id} ({f.severity.value}) meets/exceeds threshold '{threshold.value}'.",
                    )
                )

    return PolicyResult(
        passed=not lic_violations and not sev_violations,
        fail_on_severity=threshold,
        license_violations=lic_violations,
        severity_violations=sev_violations,
    )
