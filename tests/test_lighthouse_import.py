"""Tests for Chrome DevTools Lighthouse JSON report importer (authenticated & public pages)."""

from __future__ import annotations

import pytest

from sbomforge_core.web_lighthouse import parse_lighthouse_json


def test_parse_lighthouse_json_extracts_scores_vitals_and_security() -> None:
    sample = {
        "lighthouseVersion": "12.4.0",
        "finalDisplayedUrl": "https://aumscn.example.edu/portal/index.jsp",
        "categories": {
            "performance": {
                "score": 0.31,
                "auditRefs": [{"id": "largest-contentful-paint"}, {"id": "total-blocking-time"}],
            },
            "accessibility": {"score": 0.54, "auditRefs": [{"id": "image-alt"}]},
            "best-practices": {
                "score": 0.73,
                "auditRefs": [{"id": "no-vulnerable-libraries"}, {"id": "csp-xss"}],
            },
            "seo": {"score": 0.83, "auditRefs": []},
        },
        "audits": {
            "first-contentful-paint": {"score": 0.2, "displayValue": "4.2 s"},
            "largest-contentful-paint": {"score": 0.1, "title": "Largest Contentful Paint", "displayValue": "8.9 s"},
            "total-blocking-time": {"score": 0.3, "title": "Total Blocking Time", "displayValue": "1,240 ms"},
            "cumulative-layout-shift": {"score": 0.9, "displayValue": "0.02"},
            "image-alt": {"score": 0, "title": "Image elements do not have [alt] attributes"},
            "no-vulnerable-libraries": {
                "score": 0,
                "title": "Includes front-end JavaScript libraries with known security vulnerabilities",
                "details": {
                    "items": [
                        {
                            "detectedLib": {"text": "jQuery@1.11.3", "url": "https://cdn.example/jquery.min.js"},
                            "vulnCount": 3,
                            "highestSeverity": "Medium",
                        }
                    ]
                },
            },
            "csp-xss": {"score": 0, "title": "Ensure CSP is effective against XSS attacks"},
        },
    }
    res = parse_lighthouse_json(sample)
    assert res["url"] == "https://aumscn.example.edu/portal/index.jsp"
    assert res["lighthouse"]["engine"] == "lighthouse-json (v12.4.0)"
    assert res["lighthouse"]["performance"] == 31
    assert res["lighthouse"]["accessibility"] == 54
    assert res["lighthouse"]["best_practices"] == 73
    assert res["lighthouse"]["seo"] == 83
    assert res["vitals"]["LCP"] == "8.9 s"
    rules = {f["rule_id"] for f in res["security_findings"]}
    assert "LH-VULNERABLE-LIB" in rules
    assert "LH-CSP-XSS" in rules


def test_parse_lighthouse_json_rejects_invalid_payload() -> None:
    with pytest.raises(ValueError, match="missing categories/audits"):
        parse_lighthouse_json({"hello": "world"})
