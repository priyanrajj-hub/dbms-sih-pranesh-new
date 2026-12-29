"""Canonical internal data model for SBOMForge."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Scope(StrEnum):
    RUNTIME = "runtime"
    DEV = "dev"
    OPTIONAL = "optional"
    TEST = "test"
    BUILD = "build"
    UNKNOWN = "unknown"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Origin(StrEnum):
    THIRD_PARTY = "third_party"
    FIRST_PARTY = "first_party"
    VENDORED = "vendored"
    UNMANAGED = "unmanaged"


class VulnStatus(StrEnum):
    VULNERABLE = "vulnerable"
    NO_KNOWN_VULNERABILITIES = "no_known_vulnerabilities"
    NOT_CHECKED = "not_checked"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.UNKNOWN: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class HashInfo(BaseModel):
    algorithm: str  # e.g. SHA-256, SHA-512, SHA-1, MD5
    value: str  # lowercase hex digest


class Evidence(BaseModel):
    file: str  # POSIX path relative to scan root
    method: str  # lockfile | manifest | ast_import | vendored_header | jar_metadata | git_module | hash_match | deep_resolver
    detail: str = ""
    line: int | None = None


class Component(BaseModel):
    key: str  # canonical stable key within a scan (e.g. purl or ecosystem:namespace/name@version)
    name: str
    namespace: str | None = None
    version: str | None = None
    version_constraint: str | None = None
    ecosystem: str  # pypi | npm | maven | golang | cargo | nuget | composer | gem | conan | vcpkg | generic
    purl: str | None = None
    origin: Origin = Origin.THIRD_PARTY
    scope: Scope = Scope.UNKNOWN
    is_direct: bool | None = None
    licenses: list[str] = Field(default_factory=list)  # SPDX IDs/expressions or NOASSERTION
    supplier: str | None = None
    author: str | None = None
    description: str | None = None
    homepage: str | None = None
    download_url: str | None = None
    registry_url: str | None = None
    hashes: list[HashInfo] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    confidence: Confidence = Confidence.MEDIUM
    incomplete: bool = False
    properties: dict[str, str] = Field(default_factory=dict)

    @property
    def is_first_party(self) -> bool:
        return self.origin == Origin.FIRST_PARTY


class DependencyEdge(BaseModel):
    parent: str  # parent component key (or root component key)
    child: str  # child component key
    scope: Scope = Scope.UNKNOWN


class CompletenessIssue(BaseModel):
    file: str
    ecosystem: str
    reason: str
    severity: str = "warning"  # warning | error


class GitInfo(BaseModel):
    commit: str | None = None
    branch: str | None = None
    remote_url: str | None = None
    is_dirty: bool = False


class VulnerabilityFinding(BaseModel):
    id: str  # e.g. GHSA-... or CVE-...
    aliases: list[str] = Field(default_factory=list)
    component_key: str
    component_name: str
    component_version: str | None = None
    component_purl: str | None = None
    severity: Severity = Severity.UNKNOWN
    cvss_score: float | None = None
    in_kev: bool = False
    kev_date_added: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    summary: str = ""
    fixed_versions: list[str] = Field(default_factory=list)
    advisory_url: str | None = None
    modified: str | None = None
    source: str = "osv.dev"


class SecurityFinding(BaseModel):
    id: str
    rule_id: str
    category: str  # sast | taint | api | secret | iac | web | ai_deep | deployment | leak | bug
    severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.MEDIUM
    title: str
    description: str
    remediation: str
    file: str
    line: int | None = None
    cwe: str | None = None
    owasp: str | None = None
    snippet: str = ""
    context: str | None = None  # production | migration | test | fixture | ci | container | web
    call_chain: list[str] = Field(default_factory=list)
    data_flow: str | None = None
    verification: str | None = None  # ast_taint | verified_lines | needs_manual_review | external_tool | heuristic
    patch_suggestion: str | None = None


class SecuritySummary(BaseModel):
    checked: bool = False
    files_scanned: int = 0
    findings: list[SecurityFinding] = Field(default_factory=list)


class DeploymentTarget(BaseModel):
    platform: str  # vercel | netlify | firebase | cloudflare | fly | render | railway | gcp_appengine | heroku | nextjs | docker
    config_file: str
    name: str | None = None
    project_id: str | None = None
    urls: list[str] = Field(default_factory=list)
    details: list[str] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)


class ExposedArtifact(BaseModel):
    file: str
    kind: str  # env_file | private_key | database_dump | credential_file | infra_state | backup_file | auth_config
    severity: Severity = Severity.HIGH
    size_bytes: int = 0
    detail: str = ""


class RepoIntelSummary(BaseModel):
    checked: bool = False
    deployments: list[DeploymentTarget] = Field(default_factory=list)
    live_urls: list[str] = Field(default_factory=list)
    exposed_artifacts: list[ExposedArtifact] = Field(default_factory=list)
    config_errors: list[str] = Field(default_factory=list)
    leak_signals_count: int = 0
    high_entropy_hits: int = 0
    bug_error_hits: int = 0


class AITriageItem(BaseModel):
    finding_id: str
    title: str
    priority: int  # 1 = highest
    severity: Severity = Severity.MEDIUM
    summary: str
    remediation: str


class AITriageReport(BaseModel):
    provider: str  # ollama | openai_compat | deterministic-rules
    model: str
    generated_at: str
    overview: str
    items: list[AITriageItem] = Field(default_factory=list)
    note: str | None = None


class VulnerabilitySummary(BaseModel):
    checked: bool = False
    offline: bool = False
    checked_at: str | None = None
    skipped_first_party: int = 0
    skipped_no_purl: int = 0
    lookup_errors: list[str] = Field(default_factory=list)
    component_status: dict[str, VulnStatus] = Field(default_factory=dict)
    findings: list[VulnerabilityFinding] = Field(default_factory=list)


class PolicyViolation(BaseModel):
    rule: str  # license_deny | license_allow | severity_threshold
    component_key: str
    component_name: str
    component_version: str | None = None
    detail: str


class PolicyResult(BaseModel):
    passed: bool = True
    fail_on_severity: Severity | None = None
    license_violations: list[PolicyViolation] = Field(default_factory=list)
    severity_violations: list[PolicyViolation] = Field(default_factory=list)


class NTIAElementResult(BaseModel):
    element: str
    passed: bool
    coverage_pct: float
    detail: str
    missing_examples: list[str] = Field(default_factory=list)


class NTIAReport(BaseModel):
    passed: bool
    elements: list[NTIAElementResult] = Field(default_factory=list)


class ScanMetadata(BaseModel):
    tool_name: str = "SBOMForge"
    tool_version: str = "0.1.0"
    timestamp: str = Field(default_factory=lambda: datetime.now(UTC).isoformat().replace("+00:00", "Z"))
    author: str = "SBOMForge"
    supplier: str = "NOASSERTION"
    organization: str | None = None
    root_name: str = "project"
    root_version: str | None = None
    root_path: str = ""
    ecosystems_detected: list[str] = Field(default_factory=list)
    files_scanned: list[str] = Field(default_factory=list)
    lockfiles_used: list[str] = Field(default_factory=list)
    manifests_only: list[str] = Field(default_factory=list)
    git: GitInfo = Field(default_factory=GitInfo)
    deep_mode: bool = False
    incomplete: bool = False
    completeness_issues: list[CompletenessIssue] = Field(default_factory=list)
    duration_ms: float = 0.0
    extra: dict[str, Any] = Field(default_factory=dict)


class ScanResult(BaseModel):
    metadata: ScanMetadata
    root_component: Component
    components: list[Component] = Field(default_factory=list)
    edges: list[DependencyEdge] = Field(default_factory=list)
    vulnerabilities: VulnerabilitySummary = Field(default_factory=VulnerabilitySummary)
    security: SecuritySummary = Field(default_factory=SecuritySummary)
    repo_intel: RepoIntelSummary = Field(default_factory=RepoIntelSummary)
    ai_triage: AITriageReport | None = None
    policy: PolicyResult = Field(default_factory=PolicyResult)
    ntia: NTIAReport | None = None
    undeclared_imports: list[dict[str, Any]] = Field(default_factory=list)
