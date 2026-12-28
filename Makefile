.PHONY: test lint benchmark self-sbom

PYTHON ?= .venv/Scripts/python
RUFF ?= .venv/Scripts/ruff

test:
	$(PYTHON) -m pytest --cov=core/src/sbomforge_core --cov-report=term-missing -v

lint:
	$(RUFF) check core cli api tests scripts

benchmark:
	$(PYTHON) scripts/benchmark.py

self-sbom:
	$(PYTHON) -m sbomforge_cli.main scan . --format cyclonedx --output docs/self-sbom/sbomforge.cdx.json --html-report docs/self-sbom/report.html --csv-report docs/self-sbom/report.csv
	$(PYTHON) -m sbomforge_cli.main scan . --format spdx --output docs/self-sbom/sbomforge.spdx.json
	$(PYTHON) -m sbomforge_cli.main scan . --format spdx --tag-value --output docs/self-sbom/sbomforge.spdx
