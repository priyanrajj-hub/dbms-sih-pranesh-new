# SBOMForge Architecture

## High-Level System Diagram

```mermaid
flowchart TD
    subgraph Clients["Interfaces"]
        CLI["cli/ (Typer CLI)"]
        WEB["web/ (React + TS + Vite + Tailwind)"]
        CI["action/ (GitHub Composite + GitLab CI)"]
    end

    subgraph Service["api/ (FastAPI v1, Non-Root)"]
        AUTH["X-API-Key (constant-time) + Rate Limit"]
        SAFE["Archive Hardening (zip-slip/bomb/symlink)\nSSRF-Safe HTTPS Git Clone"]
        ROUTES["/api/v1/scans, /events (SSE), /sbom, /vulnerabilities, /diff, /health"]
    end

    subgraph Engine["core/ (sbomforge_core — Single Source of Truth)"]
        DETECT["detect.py\nSafe walk + .git metadata reader"]
        PARSERS["parsers/\n9 ecosystems via ParserPlugin interface"]
        INHOUSE["inhouse/\nFirst-party modules, tree-sitter/ast imports, vendored & JAR"]
        RESOLVE["resolve.py\nLockfile precedence, dedupe, graph merge, first-party isolation"]
        OSV["vuln/osv.py\nBatch API (third-party PURLs ONLY) + SQLite TTL cache"]
        POLICY["policy.py\nSPDX allow/deny + severity gate"]
        EMIT["emit/\nCycloneDX 1.7/1.6, SPDX 2.3, VDR/VEX, CSV, HTML, Ed25519 sign"]
        VAL["validate.py\nOfficial strict schema validation + NTIA 7-element check"]
        DIFF["diff.py\nCross-format added/removed/upgraded"]
    end

    DB[("SQLite / PostgreSQL\n(SQLAlchemy 2.x)")]
    EXT["OSV.dev Public API\n(never receives first-party PURLs)"]

    CLI --> Engine
    CI --> CLI
    WEB -->|REST + SSE| AUTH
    AUTH --> SAFE --> ROUTES --> Engine
    OSV -->|HTTPS, opt-in, third-party only| EXT
    Engine --> DB
```

## Design Boundaries

1. **Single core engine:** All scanning, parsing, resolution, in-house detection, vulnerability lookup, policy evaluation, diffing, emitting, and validation live inside `core/src/sbomforge_core/`. `cli/` and `api/` are thin adapters.
2. **Uniform parser plugin contract:** Every manifest and lockfile parser implements `ParserPlugin` in `core/src/sbomforge_core/parsers/base.py`. Lockfiles carry priority `>= 75`, manifests `15–25`.
3. **Zero code execution by default:** Default scans parse text/XML/TOML/YAML/JSON/ZIP headers and ASTs statically without importing, running, or installing anything from the scanned repository. Optional `--deep` resolution is explicit CLI-only opt-in and is hardcoded `False` in the REST API.
4. **First-party isolation:** Components matching `sbomforge.yaml` `internal_namespaces`, `internal_registries`, workspace paths, or local `replace`/`PATH` directives are labeled `origin=first_party` and filtered out before any outbound OSV.dev request.
5. **Truthful unknowns:** Missing licences, suppliers, versions, or hashes are never invented (`NOASSERTION` or omitted per spec). Manifest-only specs with version ranges flag `incomplete=true`.
6. **Hard schema gate:** Every emitted CycloneDX (1.7/1.6 JSON/XML) and SPDX (2.3 JSON/tag-value) document is validated against the official specification schemas; failures abort with exit code `3`.
