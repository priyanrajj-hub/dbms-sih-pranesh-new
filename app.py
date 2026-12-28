"""Vercel FastAPI entrypoint reusing sbomforge_core and sbomforge_api without duplicating logic."""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
for rel in ("core/src", "api/src"):
    p = str(ROOT / rel)
    if p not in sys.path:
        sys.path.insert(0, p)

# Ensure writable ephemeral SQLite location on Vercel serverless if no PostgreSQL URL is set
if os.environ.get("VERCEL") and not os.environ.get("SBOMFORGE_DATABASE_URL"):
    os.environ["SBOMFORGE_DATABASE_URL"] = "sqlite:////tmp/sbomforge.db"  # noqa: S108

from fastapi.responses import FileResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402

from sbomforge_api.main import create_app  # noqa: E402

app = create_app()

# Serve built Vite SPA (web/dist) when running through this unified entrypoint
_DIST_DIR = ROOT / "web" / "dist"
if _DIST_DIR.is_dir():
    _assets = _DIST_DIR / "assets"
    if _assets.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_assets)), name="spa-assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        # Never swallow API routes or health
        if full_path.startswith("api/") or full_path == "health":
            return FileResponse(_DIST_DIR / "index.html", status_code=404)
        candidate = (_DIST_DIR / full_path).resolve(strict=False)
        try:
            candidate.relative_to(_DIST_DIR.resolve(strict=False))
            if full_path and candidate.is_file():
                return FileResponse(candidate)
        except ValueError:
            pass
        return FileResponse(_DIST_DIR / "index.html")
