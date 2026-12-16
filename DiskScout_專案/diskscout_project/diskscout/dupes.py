"""重複大型檔案偵測:大小分組 → 前/中/後 64KB 快速 hash → 完整 hash。"""
from __future__ import annotations

import hashlib
import os
import re
from collections import defaultdict
from typing import Callable, Iterable, Optional

from .models import DuplicateFile, DuplicateGroup, Node

CHUNK = 64 * 1024
FULL_CHUNK = 4 * 1024 * 1024

try:  # 有裝 xxhash 就用,更快;沒有就用標準庫的 blake2b
    import xxhash  # type: ignore

    def _hasher():
        return xxhash.xxh3_128()
except Exception:  # pragma: no cover
    def _hasher():
        return hashlib.blake2b(digest_size=16)


def quick_hash(path: str, size: int) -> Optional[str]:
    try:
        with open(path, "rb") as f:
            if os.fstat(f.fileno()).st_size != size:
                return None  # 掃描後檔案已變動
            h = _hasher()
            if size <= 3 * CHUNK:
                h.update(f.read())
            else:
                h.update(f.read(CHUNK))
                f.seek(size // 2 - CHUNK // 2)
                h.update(f.read(CHUNK))
                f.seek(size - CHUNK)
                h.update(f.read(CHUNK))
            return h.hexdigest()
    except OSError:
        return None


def full_hash(path: str, size: int) -> Optional[str]:
    try:
        with open(path, "rb") as f:
            if os.fstat(f.fileno()).st_size != size:
                return None
            h = _hasher()
            while True:
                b = f.read(FULL_CHUNK)
                if not b:
                    break
                h.update(b)
            return h.hexdigest()
    except OSError:
        return None


_COPY = re.compile(r"(copy|副本|\(\d+\)|\s-\s)", re.I)
_BAD_DIRS = ("/downloads/", "/temp/", "/tmp/", "/cache", "/trash", "/.trash", "/appdata/local/temp")


def suggest_keep(files: list) -> str:
    """建議保留哪一份(僅供參考):避開下載/暫存/快取與「副本」命名,偏好較舊、路徑較短者。"""
    def score(f: DuplicateFile):
        p = f.path.replace("\\", "/").casefold()
        penalty = sum(1 for d in _BAD_DIRS if d in p) + (1 if _COPY.search(os.path.basename(p)) else 0)
        return (penalty, f.mtime, len(p))
    return min(files, key=score).path


def find_duplicates(files: Iterable[Node], progress: Optional[Callable[[str, int, int], None]] = None
                    ) -> list:
    cand = [n for n in files if not n.is_dir and not n.cloud and n.logical > 0]
    by_size = defaultdict(list)
    for n in cand:
        by_size[n.logical].append(n)
    stage1 = [(s, g) for s, g in by_size.items() if len(g) > 1]

    total = sum(len(g) for _, g in stage1)
    done = 0
    by_quick = defaultdict(list)
    for size, group in stage1:
        for n in group:
            done += 1
            if progress and done % 20 == 0:
                progress("quick", done, total)
            q = quick_hash(n.path, size)
            if q:
                by_quick[(size, q)].append(n)

    stage2 = [(k, g) for k, g in by_quick.items() if len(g) > 1]
    total = sum(len(g) for _, g in stage2)
    done = 0
    by_full = defaultdict(list)
    for (size, _), group in stage2:
        for n in group:
            done += 1
            if progress:
                progress("full", done, total)
            h = full_hash(n.path, size)
            if h:
                by_full[(size, h)].append(n)

    groups = []
    for (size, digest), g in by_full.items():
        if len(g) < 2:
            continue
        fl = [DuplicateFile(n.path, n.mtime, n.last_used) for n in g]
        groups.append(DuplicateGroup(size=size, digest=digest, files=fl,
                                     suggested_keep=suggest_keep(fl),
                                     reclaimable=size * (len(g) - 1)))
    groups.sort(key=lambda x: x.reclaimable, reverse=True)
    return groups
