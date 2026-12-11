#!/usr/bin/env python3
"""Download a repository into a fresh, empty temp folder for review, or delete that folder afterwards.

Usage:
  python -I fetch_repo.py <github-url-or-owner/repo> [--ref <branch|tag|commit>]
  python -I fetch_repo.py --delete <folder printed by the download step>

The download never runs anything from the repository:
  - no git hooks (hooksPath points at an empty folder), no fsmonitor
  - no submodules, no Git LFS downloads, no symbolic links (saved as plain files)
  - file:// and ext:: transports refused, objects checked as they arrive
Prints the folder path and the exact commit reviewed (pin THAT commit if you adopt the repo).
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

PREFIX = "vet-repo-"


def fail(msg: str) -> int:
    print(f"ERROR: {msg}", file=sys.stderr)
    return 1


def normalise(src: str) -> tuple[str, str, str | None]:
    """Return (clone url, owner/repo, ref from the link or None). GitHub only: the track-record checks need it."""
    s = src.strip()
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", s):
        return f"https://github.com/{s}.git", s, None
    m = re.match(r"^(?:https://)?(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/(tree|commit|releases/tag)/([^?#]+))?/?(?:[?#].*)?$", s)
    if not m:
        raise ValueError("Only github.com links (or owner/repo) are accepted. For other hosts the track-record checks can't run.")
    ref = m.group(4)
    if ref and not re.fullmatch(r"[A-Za-z0-9_.\-/]+", ref):
        raise ValueError("The branch, tag or commit in the link has unexpected characters.")
    return f"https://github.com/{m.group(1)}/{m.group(2)}.git", f"{m.group(1)}/{m.group(2)}", ref


def _force_remove(func, path, _exc):
    os.chmod(path, stat.S_IWRITE)
    func(path)


def delete(folder: str) -> int:
    p = Path(folder).resolve()
    tmp = Path(tempfile.gettempdir()).resolve()
    if not p.name.startswith(PREFIX) or p.parent != tmp or p.is_symlink():
        return fail(f"Refusing to delete {p}: not a folder made by this script.")
    if p.exists():
        shutil.rmtree(p, onerror=_force_remove)
    print("deleted" if not p.exists() else f"could not fully delete {p}")
    return 0 if not p.exists() else 1


def main() -> int:
    a = sys.argv[1:]
    if not a:
        print(__doc__)
        return 2
    if a[0] == "--delete":
        return delete(a[1])
    try:
        url, slug, link_ref = normalise(a[0])
    except ValueError as e:
        return fail(str(e))
    ref = a[a.index("--ref") + 1] if "--ref" in a else link_ref
    if ref and (ref.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_.\-/]+", ref)):
        return fail("Invalid --ref.")

    work = Path(tempfile.mkdtemp(prefix=PREFIX))
    empty_hooks = work / "no-hooks"
    empty_hooks.mkdir()
    dest = work / "repo"
    env = dict(os.environ, GIT_LFS_SKIP_SMUDGE="1", GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1")
    safe = ["-c", f"core.hooksPath={empty_hooks}", "-c", "core.fsmonitor=false", "-c", "core.symlinks=false",
            "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never", "-c", "transfer.fsckObjects=true",
            "-c", "core.longpaths=true", "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false"]
    r = subprocess.run(["git", *safe, "clone", "--no-recurse-submodules", "--quiet", url, str(dest)],
                       capture_output=True, text=True, env=env, timeout=900)
    if r.returncode != 0:
        shutil.rmtree(work, ignore_errors=True)
        return fail(f"git clone failed: {r.stderr.strip()[:500]}")
    if ref:
        # a link like /tree/feature/x may include a sub-path; try the longest prefix that git knows
        parts, ok = ref.split("/"), False
        for i in range(len(parts), 0, -1):
            cand = "/".join(parts[:i])
            r = subprocess.run(["git", *safe, "-C", str(dest), "checkout", "--quiet", cand, "--"], capture_output=True, text=True, env=env, timeout=300)
            if r.returncode == 0:
                ref, ok = cand, True
                break
        if not ok:
            shutil.rmtree(work, onerror=_force_remove)
            return fail(f"Could not switch to {ref}; download deleted.")
    head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    branch = subprocess.run(["git", "-C", str(dest), "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True).stdout.strip()
    size = sum(f.stat().st_size for f in dest.rglob("*") if f.is_file() and ".git" not in f.parts)
    print(f"FOLDER={work}")
    print(f"SLUG={slug}")
    print(f"REF={ref or '(default branch)'}")
    print(f"REPO_DIR={dest}")
    print(f"COMMIT={head}")
    print(f"BRANCH={branch}")
    print(f"SIZE_BYTES={size}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
