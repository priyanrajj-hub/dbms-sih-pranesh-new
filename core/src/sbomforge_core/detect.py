"""Safe repository file discovery, exclusion handling, and git metadata reader."""

from __future__ import annotations

import os
import re
from pathlib import Path

from sbomforge_core.models import GitInfo

_DEFAULT_MAX_FILES = 50_000
_DEFAULT_MAX_DEPTH = 30
_REMOTE_URL_RE = re.compile(r"^\s*url\s*=\s*(.+?)\s*$")
_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")


def is_within_root(path: Path, root: Path) -> bool:
    """Check strictly whether resolved `path` stays inside resolved `root`."""
    try:
        path.resolve(strict=False).relative_to(root.resolve(strict=False))
        return True
    except ValueError:
        return False


def _is_excluded(rel_posix: str, parts: tuple[str, ...], excludes: list[str]) -> bool:
    for excl in excludes:
        norm = excl.strip().replace("\\", "/").strip("/")
        if not norm:
            continue
        if "/" in norm:
            if rel_posix == norm or rel_posix.startswith(norm + "/"):
                return True
        else:
            if norm in parts:
                return True
    return False


def walk_project_files(
    root: Path,
    exclude_paths: list[str],
    *,
    max_files: int = _DEFAULT_MAX_FILES,
    max_depth: int = _DEFAULT_MAX_DEPTH,
) -> list[Path]:
    """Safely enumerate regular files within `root` without following escaping symlinks."""
    resolved_root = root.resolve(strict=True)
    discovered: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        cur = Path(dirpath)
        rel_dir = cur.relative_to(resolved_root)
        depth = len(rel_dir.parts)
        if depth >= max_depth:
            dirnames[:] = []
        else:
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                child = cur / d
                if child.is_symlink():
                    continue
                child_rel = (rel_dir / d).as_posix()
                if _is_excluded(child_rel, (rel_dir / d).parts, exclude_paths):
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = cur / fname
            if fpath.is_symlink():
                continue
            if not is_within_root(fpath, resolved_root):
                continue
            rel_file = (rel_dir / fname).as_posix()
            if _is_excluded(rel_file, (rel_dir / fname).parts, exclude_paths):
                continue
            discovered.append(fpath)
            if len(discovered) >= max_files:
                return discovered
    return discovered


def _resolve_git_dir(root: Path) -> Path | None:
    dot_git = root / ".git"
    if dot_git.is_dir():
        return dot_git
    if dot_git.is_file():
        content = dot_git.read_text(encoding="utf-8", errors="ignore").strip()
        if content.startswith("gitdir:"):
            target = content.split(":", 1)[1].strip()
            candidate = (root / target).resolve(strict=False)
            if candidate.is_dir() and is_within_root(candidate, root):
                return candidate
    return None


def _read_packed_ref(git_dir: Path, ref_name: str) -> str | None:
    packed = git_dir / "packed-refs"
    if not packed.is_file():
        return None
    for line in packed.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line or line.startswith("#") or line.startswith("^"):
            continue
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[1].strip() == ref_name:
            return parts[0].strip()
    return None


def _sanitize_remote_url(url: str) -> str:
    """Strip embedded credentials if present in a git remote URL."""
    return re.sub(r"(https?://)([^/@\s]+)@", r"\1", url.strip())


def read_git_info(root: Path) -> GitInfo:
    """Read commit SHA, branch, and remote origin URL directly from `.git` without running hooks."""
    git_dir = _resolve_git_dir(root)
    if git_dir is None:
        return GitInfo()

    info = GitInfo()
    head_file = git_dir / "HEAD"
    if head_file.is_file():
        head = head_file.read_text(encoding="utf-8", errors="ignore").strip()
        if head.startswith("ref:"):
            ref_name = head.split(":", 1)[1].strip()
            if ref_name.startswith("refs/heads/"):
                info.branch = ref_name[len("refs/heads/") :]
            ref_file = git_dir / ref_name
            if ref_file.is_file() and is_within_root(ref_file, git_dir):
                info.commit = ref_file.read_text(encoding="utf-8", errors="ignore").strip()
            else:
                info.commit = _read_packed_ref(git_dir, ref_name)
        elif re.fullmatch(r"[0-9a-fA-F]{40}", head):
            info.commit = head.lower()

    cfg_file = git_dir / "config"
    if cfg_file.is_file():
        current_section = ""
        first_remote: str | None = None
        for line in cfg_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            sec_m = _SECTION_RE.match(line)
            if sec_m:
                current_section = sec_m.group(1).strip()
                continue
            url_m = _REMOTE_URL_RE.match(line)
            if url_m and current_section.startswith("remote "):
                sanitized = _sanitize_remote_url(url_m.group(1))
                if first_remote is None:
                    first_remote = sanitized
                if current_section == 'remote "origin"':
                    info.remote_url = sanitized
                    break
        if info.remote_url is None and first_remote is not None:
            info.remote_url = first_remote

    return info
