"""Unit tests for Rust, .NET, PHP, Ruby, and C/C++ parsers."""

from pathlib import Path

from sbomforge_core.models import Origin, Scope
from sbomforge_core.scanner import scan_project


def test_rust_cargo_lock_and_toml(tmp_path: Path) -> None:
    (tmp_path / "Cargo.lock").write_text(
        'version = 3\n\n'
        '[[package]]\nname = "demo-rs"\nversion = "0.1.0"\ndependencies = ["serde"]\n\n'
        '[[package]]\nname = "serde"\nversion = "1.0.215"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        'checksum = "' + "a" * 64 + '"\n'
        'dependencies = ["serde_derive"]\n\n'
        '[[package]]\nname = "serde_derive"\nversion = "1.0.215"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
        encoding="utf-8",
    )
    scan = scan_project(tmp_path)
    by_name = {c.name: c for c in scan.components}
    assert by_name["demo-rs"].origin == Origin.FIRST_PARTY
    assert by_name["serde"].purl == "pkg:cargo/serde@1.0.215"
    assert any(h.algorithm == "SHA-256" for h in by_name["serde"].hashes)
    assert (by_name["serde"].key, by_name["serde_derive"].key) in {(e.parent, e.child) for e in scan.edges}

    toml_dir = tmp_path / "manifest_only"
    toml_dir.mkdir()
    (toml_dir / "Cargo.toml").write_text(
        '[package]\nname = "unpinned-rs"\nversion = "0.1.0"\n\n'
        '[dependencies]\ntokio = "1.42"\n',
        encoding="utf-8",
    )
    mscan = scan_project(toml_dir)
    assert mscan.metadata.incomplete is True


def test_dotnet_packages_lock_and_csproj(tmp_path: Path) -> None:
    (tmp_path / "packages.lock.json").write_text(
        '{"version": 1, "dependencies": {"net8.0": {'
        '"Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.3", "contentHash": "'
        + "AQ=="
        + '", "dependencies": {"System.Buffers": "4.5.1"}},'
        '"System.Buffers": {"type": "Transitive", "resolved": "4.5.1"},'
        '"Acme.Shared": {"type": "Project"}}}}',
        encoding="utf-8",
    )
    scan = scan_project(tmp_path)
    by_name = {c.name: c for c in scan.components}
    assert by_name["Newtonsoft.Json"].purl == "pkg:nuget/Newtonsoft.Json@13.0.3"
    assert by_name["Newtonsoft.Json"].is_direct is True
    assert by_name["Acme.Shared"].origin == Origin.FIRST_PARTY
    assert (by_name["Newtonsoft.Json"].key, by_name["System.Buffers"].key) in {(e.parent, e.child) for e in scan.edges}

    csdir = tmp_path / "csproj_only"
    csdir.mkdir()
    (csdir / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>'
        '<PackageReference Include="Serilog" Version="4.2.0" />'
        '</ItemGroup></Project>',
        encoding="utf-8",
    )
    cscan = scan_project(csdir)
    assert cscan.metadata.incomplete is True
    assert any(c.name == "Serilog" and c.version == "4.2.0" for c in cscan.components)


def test_php_composer_lock_and_json(tmp_path: Path) -> None:
    (tmp_path / "composer.lock").write_text(
        '{"packages": [{"name": "monolog/monolog", "version": "3.8.0", "license": ["MIT"],'
        '"dist": {"url": "https://example.org/m.zip", "shasum": "' + "b" * 40 + '"},'
        '"require": {"php": ">=8.1", "psr/log": "^3.0"}},'
        '{"name": "psr/log", "version": "3.0.2", "license": ["MIT"]}],'
        '"packages-dev": [{"name": "phpunit/phpunit", "version": "11.5.0", "license": ["BSD-3-Clause"]}]}',
        encoding="utf-8",
    )
    scan = scan_project(tmp_path)
    by_name = {c.name: c for c in scan.components}
    assert by_name["monolog"].purl == "pkg:composer/monolog/monolog@3.8.0"
    assert by_name["monolog"].scope == Scope.RUNTIME
    assert by_name["phpunit"].scope == Scope.DEV
    assert any(h.algorithm == "SHA-1" for h in by_name["monolog"].hashes)
    assert (by_name["monolog"].key, by_name["log"].key) in {(e.parent, e.child) for e in scan.edges}


def test_ruby_gemfile_lock(tmp_path: Path) -> None:
    (tmp_path / "Gemfile.lock").write_text(
        "GEM\n"
        "  remote: https://rubygems.org/\n"
        "  specs:\n"
        "    rack (3.1.8)\n"
        "    sinatra (4.1.1)\n"
        "      rack (~> 3.0)\n"
        "\n"
        "PATH\n"
        "  remote: ./engines/internal_gem\n"
        "  specs:\n"
        "    internal_gem (0.2.0)\n"
        "\n"
        "DEPENDENCIES\n"
        "  sinatra (~> 4.1)\n"
        "  internal_gem!\n"
        "\n"
        "CHECKSUMS\n"
        f"  rack (3.1.8) sha256={'c' * 64}\n",
        encoding="utf-8",
    )
    scan = scan_project(tmp_path)
    by_name = {c.name: c for c in scan.components}
    assert by_name["sinatra"].is_direct is True
    assert by_name["rack"].is_direct is False
    assert any(h.algorithm == "SHA-256" for h in by_name["rack"].hashes)
    assert by_name["internal_gem"].origin == Origin.FIRST_PARTY
    assert (by_name["sinatra"].key, by_name["rack"].key) in {(e.parent, e.child) for e in scan.edges}


def test_cpp_conan_lock_and_vcpkg_json(tmp_path: Path) -> None:
    (tmp_path / "conan.lock").write_text(
        '{"version": "0.5", "requires": ["zlib/1.3.1#abc123"], "build_requires": ["cmake/3.31.0#def456"]}',
        encoding="utf-8",
    )
    scan = scan_project(tmp_path)
    by_name = {c.name: c for c in scan.components}
    assert by_name["zlib"].version == "1.3.1"
    assert by_name["zlib"].purl == "pkg:conan/zlib@1.3.1"
    assert by_name["cmake"].scope == Scope.BUILD

    vdir = tmp_path / "vcpkg_proj"
    vdir.mkdir()
    (vdir / "vcpkg.json").write_text(
        '{"name": "cpp-app", "version": "1.0.0", "dependencies": ["fmt", {"name": "openssl", "version>=": "3.3.0"}],'
        '"overrides": [{"name": "fmt", "version": "11.0.2"}]}',
        encoding="utf-8",
    )
    vscan = scan_project(vdir)
    vby = {c.name: c for c in vscan.components}
    assert vby["fmt"].version == "11.0.2"
    assert vby["openssl"].version is None
    assert vscan.metadata.incomplete is True
