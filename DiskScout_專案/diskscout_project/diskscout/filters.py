"""「疑似可釋放空間」一鍵篩選:常見快取、久未使用的大檔案、重複大型檔案。"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Iterator, Optional

from .dupes import find_duplicates
from .models import MB, Finding, Node, Risk, ScanResult
from .rules import Classifier


@dataclass
class SuggestOptions:
    days: int = 30
    stale_min_size: int = 100 * MB
    cache_min_size: int = 1 * MB
    dup_min_size: int = 50 * MB
    categories: tuple = ("caches", "stale", "duplicates")


@dataclass
class SuggestionReport:
    options: SuggestOptions
    caches: list = field(default_factory=list)
    stale: list = field(default_factory=list)
    duplicates: list = field(default_factory=list)

    @property
    def caches_total(self) -> int:
        return sum(f.size for f in self.caches)

    @property
    def stale_total(self) -> int:
        return sum(f.size for f in self.stale)

    @property
    def duplicates_total(self) -> int:
        return sum(g.reclaimable for g in self.duplicates)


def is_safe_cache(cls) -> bool:
    return cls.risk is Risk.SAFE and cls.regen and cls.rule_id is not None and not cls.protected


def iter_eligible(root: Node, classifier: Classifier, now: float) -> Iterator:
    """走訪樹,略過受保護路徑,且不深入已判定為「安全快取」的資料夾。"""
    stack = [root]
    while stack:
        n = stack.pop()
        cls = classifier.classify_node(n, now)
        if cls.protected:
            continue
        yield n, cls
        if n.is_dir and not is_safe_cache(cls):
            stack.extend(n.children)


def find_caches(root: Node, classifier: Classifier, min_size: int, now: float) -> list:
    out = []
    for n, cls in iter_eligible(root, classifier, now):
        if n.is_dir and is_safe_cache(cls) and n.size >= min_size:
            out.append(Finding("caches", n.path, n.size, cls.risk, cls.label,
                               cls.context_note or cls.explain, cls.regen, n.last_used or None))
    out.sort(key=lambda f: f.size, reverse=True)
    return out


def find_stale(root: Node, classifier: Classifier, days: int, min_size: int, now: float) -> list:
    cutoff = now - days * 86400
    out = []
    for n, cls in iter_eligible(root, classifier, now):
        if n.is_dir or n.cloud or n.size < min_size or n.last_used <= 0:
            continue
        if n.last_used < cutoff:
            idle = int((now - n.last_used) / 86400)
            out.append(Finding("stale", n.path, n.size, cls.risk, cls.label,
                               f"約 {idle} 天沒有開啟或修改", False, n.last_used))
    out.sort(key=lambda f: f.size, reverse=True)
    return out


def suggest(result: ScanResult, classifier: Classifier, options: Optional[SuggestOptions] = None,
            progress: Optional[Callable[[str, int, int], None]] = None,
            now: Optional[float] = None) -> SuggestionReport:
    opt = options or SuggestOptions()
    now = now if now is not None else time.time()
    rep = SuggestionReport(opt)
    root = result.root
    if "caches" in opt.categories:
        rep.caches = find_caches(root, classifier, opt.cache_min_size, now)
    if "stale" in opt.categories:
        rep.stale = find_stale(root, classifier, opt.days, opt.stale_min_size, now)
    if "duplicates" in opt.categories:
        files = (n for n, _ in iter_eligible(root, classifier, now)
                 if not n.is_dir and n.logical >= opt.dup_min_size)
        rep.duplicates = find_duplicates(files, progress)
    return rep
