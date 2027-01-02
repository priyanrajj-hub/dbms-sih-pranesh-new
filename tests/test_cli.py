"""CLI integration tests via Typer CliRunner."""

from pathlib import Path

from typer.testing import CliRunner

from sbomforge_cli.main import EXIT_OK, EXIT_USAGE, EXIT_VALIDATION_FAILED, app
from sbomforge_core.emit.sign import generate_ed25519_keypair, verify_sbom_bytes

runner = CliRunner()
UV_FIXTURE = Path(__file__).parent / "fixtures" / "python" / "uv_project"


def test_cli_scan_cyclonedx_and_validate(tmp_path: Path) -> None:
    out_cdx = tmp_path / "sbom.cdx.json"
    res = runner.invoke(app, ["scan", str(UV_FIXTURE), "--format", "cyclonedx", "--output", str(out_cdx)])
    assert res.exit_code == EXIT_OK, res.output
    assert out_cdx.is_file()

    vres = runner.invoke(app, ["validate", str(out_cdx)])
    assert vres.exit_code == EXIT_OK, vres.output


def test_cli_scan_spdx_tag_value_and_reports(tmp_path: Path) -> None:
    out_spdx = tmp_path / "sbom.spdx"
    out_html = tmp_path / "report.html"
    out_csv = tmp_path / "report.csv"
    res = runner.invoke(
        app,
        [
            "scan",
            str(UV_FIXTURE),
            "--format",
            "spdx",
            "--tag-value",
            "--output",
            str(out_spdx),
            "--html-report",
            str(out_html),
            "--csv-report",
            str(out_csv),
        ],
    )
    assert res.exit_code == EXIT_OK, res.output
    assert out_spdx.is_file() and out_html.is_file() and out_csv.is_file()
    vres = runner.invoke(app, ["validate", str(out_spdx)])
    assert vres.exit_code == EXIT_OK, vres.output


def test_cli_validate_fails_with_exit_3(tmp_path: Path) -> None:
    bad = tmp_path / "bad.cdx.json"
    bad.write_text('{"bomFormat":"CycloneDX","specVersion":"1.7","unexpected":1}', encoding="utf-8")
    res = runner.invoke(app, ["validate", str(bad)])
    assert res.exit_code == EXIT_VALIDATION_FAILED


def test_cli_invalid_path_exit_2(tmp_path: Path) -> None:
    res = runner.invoke(app, ["scan", str(tmp_path / "does-not-exist")])
    assert res.exit_code == EXIT_USAGE


def test_cli_sign_key_requires_output(tmp_path: Path) -> None:
    priv = tmp_path / "priv.pem"
    pub = tmp_path / "pub.pem"
    generate_ed25519_keypair(priv, pub)
    res = runner.invoke(app, ["scan", str(UV_FIXTURE), "--sign-key", str(priv)])
    assert res.exit_code == EXIT_USAGE
    assert "--sign-key requires --output" in res.output


def test_cli_sign_key_round_trip_raw_bytes(tmp_path: Path) -> None:
    priv = tmp_path / "priv.pem"
    pub = tmp_path / "pub.pem"
    out_cdx = tmp_path / "sbom.cdx.json"
    generate_ed25519_keypair(priv, pub)
    res = runner.invoke(
        app,
        ["scan", str(UV_FIXTURE), "--format", "cyclonedx", "--output", str(out_cdx), "--sign-key", str(priv)],
    )
    assert res.exit_code == EXIT_OK, res.output
    raw = out_cdx.read_bytes()
    assert b"\r\n" not in raw
    sig_env = out_cdx.with_suffix(out_cdx.suffix + ".sig.json").read_text(encoding="utf-8")
    assert verify_sbom_bytes(raw, sig_env, pub) is True
