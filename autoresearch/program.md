# SBOMForge Autoresearch Program (`autoresearch/program.md`)

Adapted from `https://github.com/karpathy/autoresearch` for CPU/software engineering performance & quality ratchets.

## Objective
- **Primary metric:** `large_scan_plus_cdx_emit_ms` (lower is better).
  - Target: **< 2,000 ms** on warm start, offline (no network), 2,000-component mixed `uv.lock` + `package-lock.json` fixture.
- **Secondary guardrails (must NOT regress):**
  - `large_scan_plus_cdx_emit_valid` = `PASS` (official CycloneDX 1.7 + SPDX 2.3 JSON Schema validation)
  - `medium_scan_plus_cdx_emit_ms` <= baseline
  - `pytest --cov=sbomforge_core`: `0` failures, coverage `>= 80%`
  - `ruff check core cli api tests scripts`: `0` errors
  - Lockfile coverage recall on Python (`uv.lock`) and JS (`package-lock.json`): `>= 95%`

## Locked Evaluator
- `scripts/benchmark.py` (`_build_scale_fixture`, `_precision_recall`, official schema validation) is **locked** during experiments — never weaken validation or shrink fixture size to chase a lower number.
- Record **every** run (`keep`, `discard`, or `crash`) in `autoresearch/results.tsv`.

## Simplicity & Keep/Discard Rule
- Form **one** testable hypothesis per experiment (profile before editing).
- **Keep** if primary metric improves with verified schema parity (or matches with simpler code).
- **Discard** (`git checkout` / revert the change) if equal-or-worse or if gain is noise-level (`< 2%`) relative to added complexity.
- Always run **warmup + 3 interleaved trials** and report median and max.
