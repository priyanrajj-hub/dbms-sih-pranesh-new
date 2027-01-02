"""Tests for in-house module detection, Python & JS/TS AST undeclared imports, and vendored detection."""

import zipfile
from pathlib import Path

from sbomforge_core.config import SbomForgeConfig
from sbomforge_core.inhouse.first_party import detect_first_party_modules
from sbomforge_core.models import Confidence, GitInfo, Origin
from sbomforge_core.scanner import scan_project


def test_inhouse_modules_ast_imports_and_vendored(tmp_path: Path) -> None:
    # Root Python + JS config
    (tmp_path / "sbomforge.yaml").write_text(
        'organization: "Acme Lab"\nsupplier: "Acme Lab"\ninternal_namespaces:\n  - "acme-"\n  - "@acme/"\n',
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "poly-app"\nversion = "0.1.0"\ndependencies = ["httpx==0.28.1"]\n',
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        '{"name": "poly-web", "version": "0.1.0", "dependencies": {"express": "4.21.2"}}\n',
        encoding="utf-8",
    )

    # First-party sub-service under services/
    svc = tmp_path / "services" / "auth-svc"
    svc.mkdir(parents=True)
    (svc / "pyproject.toml").write_text(
        '[project]\nname = "acme-auth-svc"\nversion = "1.0.0"\n',
        encoding="utf-8",
    )

    # Python source: 1 stdlib (ignored), 1 declared (ignored), 1 undeclared aliased (yaml -> pyyaml), 1 internal (ignored)
    src = tmp_path / "app"
    src.mkdir()
    (src / "main.py").write_text(
        "import os\nimport httpx\nimport yaml\nfrom acme_internal import helper\n",
        encoding="utf-8",
    )

    # TypeScript source: 1 builtin (ignored), 1 declared (ignored), 1 undeclared ES import + 1 CJS require
    web = tmp_path / "frontend"
    web.mkdir()
    (web / "index.ts").write_text(
        'import fs from "node:fs";\n'
        'import express from "express";\n'
        'import { debounce } from "lodash";\n'
        'const chalk = require("chalk");\n'
        'import localMod from "./local";\n',
        encoding="utf-8",
    )

    # Vendored minified JS banner + copyright dir + embedded JAR with pom.properties
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    (vendor / "jquery.min.js").write_text(
        "/*! jQuery v3.6.0 | SPDX-License-Identifier: MIT */\n!function(){};\n",
        encoding="utf-8",
    )
    copied = tmp_path / "third_party" / "tiny-math"
    copied.mkdir(parents=True)
    (copied / "math.c").write_text(
        "/* Copyright (c) 2024 Example Author\n * SPDX-License-Identifier: BSD-3-Clause\n */\nint add(int a,int b){return a+b;}\n",
        encoding="utf-8",
    )
    jar_path = tmp_path / "vendor" / "commons-codec-1.15.jar"
    with zipfile.ZipFile(jar_path, "w") as zf:
        zf.writestr(
            "META-INF/maven/commons-codec/commons-codec/pom.properties",
            "groupId=commons-codec\nartifactId=commons-codec\nversion=1.15\n",
        )

    scan = scan_project(tmp_path)
    by_name = {c.name: c for c in scan.components}

    # First-party sub-service detected with SHA-256 hash & git_module evidence
    assert "acme-auth-svc" in by_name
    fp = by_name["acme-auth-svc"]
    assert fp.origin == Origin.FIRST_PARTY
    assert fp.confidence == Confidence.HIGH
    assert any(h.algorithm == "SHA-256" for h in fp.hashes)
    assert fp.evidence[0].method == "git_module"

    # Undeclared AST imports detected accurately (and stdlib/declared/relative skipped)
    assert "pyyaml" in by_name
    assert by_name["pyyaml"].origin == Origin.UNMANAGED
    assert by_name["pyyaml"].evidence[0].method == "ast_import"
    assert "os" not in by_name
    assert "lodash" in by_name
    assert by_name["lodash"].origin == Origin.UNMANAGED
    assert "chalk" in by_name
    assert "fs" not in by_name
    assert "./local" not in by_name
    assert len(scan.undeclared_imports) == 3

    # Vendored assets & JAR detected with SHA-256 hashes & licenses
    assert "jquery" in by_name
    jq = by_name["jquery"]
    assert jq.origin == Origin.VENDORED
    assert jq.version == "3.6.0"
    assert "MIT" in jq.licenses
    assert any(h.algorithm == "SHA-256" for h in jq.hashes)

    assert "tiny-math" in by_name
    assert by_name["tiny-math"].origin == Origin.VENDORED
    assert "BSD-3-Clause" in by_name["tiny-math"].licenses

    assert "commons-codec" in by_name
    jar_comp = by_name["commons-codec"]
    assert jar_comp.origin == Origin.VENDORED
    assert jar_comp.version == "1.15"
    assert jar_comp.purl == "pkg:maven/commons-codec/commons-codec@1.15"
    assert jar_comp.evidence[0].method == "jar_metadata"


def test_first_party_pom_xml_identity_and_namespace_strip(tmp_path: Path) -> None:
    svc_ns = tmp_path / "services" / "billing"
    svc_ns.mkdir(parents=True)
    pom_ns = svc_ns / "pom.xml"
    pom_ns.write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        "<artifactId>billing-svc</artifactId>"
        "<version>2.3.1</version>"
        "</project>",
        encoding="utf-8",
    )

    svc_parent = tmp_path / "services" / "orders"
    svc_parent.mkdir(parents=True)
    pom_parent = svc_parent / "pom.xml"
    pom_parent.write_text(
        '<project xmlns="http://maven.apache.org/POM/4.0.0">'
        "<parent><groupId>com.acme</groupId><artifactId>root</artifactId><version>4.0.0</version></parent>"
        "<artifactId>orders-svc</artifactId>"
        "</project>",
        encoding="utf-8",
    )

    svc_bad = tmp_path / "modules" / "broken-java"
    svc_bad.mkdir(parents=True)
    pom_bad = svc_bad / "pom.xml"
    pom_bad.write_text("<project><broken", encoding="utf-8")

    found = detect_first_party_modules(tmp_path, [pom_ns, pom_parent, pom_bad], SbomForgeConfig(), GitInfo())
    by_name = {c.name: c for c in found}
    assert set(by_name) == {"billing-svc", "orders-svc", "broken-java"}
    assert by_name["billing-svc"].ecosystem == "maven"
    assert by_name["billing-svc"].version == "2.3.1"
    assert by_name["orders-svc"].ecosystem == "maven"
    assert by_name["orders-svc"].version == "4.0.0"
    assert by_name["broken-java"].ecosystem == "maven"


def test_uv_workspace_lockfile_covers_members_without_hiding_unrelated(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "ws-root"\nversion = "0.1.0"\n'
        '[tool.uv.workspace]\nmembers = ["pkg-a"]\n',
        encoding="utf-8",
    )
    (tmp_path / "uv.lock").write_text(
        'version = 1\n\n'
        '[[package]]\nname = "ws-root"\nsource = { virtual = "." }\n\n'
        '[[package]]\nname = "pkg-a"\nversion = "0.1.0"\nsource = { editable = "pkg-a" }\n'
        'dependencies = [{ name = "cyclonedx-python-lib" }, { name = "packageurl-python" }]\n\n'
        '[[package]]\nname = "cyclonedx-python-lib"\nversion = "11.14.0"\n\n'
        '[[package]]\nname = "packageurl-python"\nversion = "0.17.6"\n',
        encoding="utf-8",
    )
    pkg_a = tmp_path / "pkg-a"
    pkg_a.mkdir()
    (pkg_a / "pyproject.toml").write_text(
        '[project]\nname = "pkg-a"\nversion = "0.1.0"\n'
        'dependencies = ["cyclonedx-python-lib>=11.14,<12", "packageurl-python>=0.17,<0.18"]\n',
        encoding="utf-8",
    )
    (pkg_a / "app.py").write_text("import cyclonedx\nimport packageurl\n", encoding="utf-8")

    # Unrelated sub-directory manifest must STILL flag incomplete=True
    sub = tmp_path / "unrelated"
    sub.mkdir()
    (sub / "requirements.txt").write_text("httpx>=0.27\n", encoding="utf-8")

    scan = scan_project(tmp_path)
    cdx_rows = [c for c in scan.components if c.name == "cyclonedx-python-lib"]
    purl_rows = [c for c in scan.components if c.name == "packageurl-python"]
    assert len(cdx_rows) == 1 and cdx_rows[0].version == "11.14.0"
    assert len(purl_rows) == 1 and purl_rows[0].version == "0.17.6"
    assert not any(c.origin == Origin.UNMANAGED for c in scan.components)
    assert not any(i.file == "pkg-a/pyproject.toml" for i in scan.metadata.completeness_issues)
    assert any(i.file == "unrelated/requirements.txt" for i in scan.metadata.completeness_issues)
    assert scan.metadata.incomplete is True
