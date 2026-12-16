"""安全清理器:預設乾跑、只移到資源回收筒、非 🟢 一律需要逐項確認。"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from .models import Risk
from .rules import Classifier
from .scanner import path_size


@dataclass
class PlanItem:
    path: str
    size: int
    risk: Risk
    label: str
    needs_confirm: bool
    blocked: bool = False
    reason: str = ""


@dataclass
class CleanReport:
    dry_run: bool
    done: list = field(default_factory=list)
    skipped: list = field(default_factory=list)   # (item, 原因)
    failed: list = field(default_factory=list)    # (item, 錯誤)

    @property
    def bytes_moved(self) -> int:
        return sum(i.size for i in self.done)


def _default_trash(path: str) -> None:
    try:
        from send2trash import send2trash
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("缺少 send2trash 套件,無法移到資源回收筒") from e
    send2trash(path)


class Cleaner:
    def __init__(self, classifier: Classifier, dry_run: bool = True,
                 trash_fn: Callable[[str], None] = _default_trash):
        self.classifier = classifier
        self.dry_run = dry_run
        self._trash = trash_fn

    def plan(self, paths: Iterable[str]) -> list:
        norm = sorted({os.path.abspath(p) for p in paths}, key=len)
        kept: list = []
        for p in norm:  # 去除已被上層路徑涵蓋的子路徑
            if not any(p == k or p.startswith(k.rstrip(os.sep) + os.sep) for k in kept):
                kept.append(p)
        items = []
        for p in kept:
            if not os.path.lexists(p):
                items.append(PlanItem(p, 0, Risk.UNKNOWN, "", True, True, "路徑不存在"))
                continue
            if os.path.islink(p):
                items.append(PlanItem(p, 0, Risk.UNKNOWN, "", True, True, "符號連結不處理"))
                continue
            prot = self.classifier.protections.is_blocked(p)
            if prot:
                items.append(PlanItem(p, 0, Risk.DANGER, prot.label, True, True,
                                      f"受保護:{prot.label}。{prot.hint}".strip()))
                continue
            cls = self.classifier.classify_path(p)
            if cls.risk is Risk.DANGER:
                items.append(PlanItem(p, 0, cls.risk, cls.label, True, True, f"標示為勿刪:{cls.label}"))
                continue
            items.append(PlanItem(p, path_size(p), cls.risk, cls.label, cls.risk is not Risk.SAFE))
        return items

    def execute(self, items: Iterable[PlanItem],
                confirm: Optional[Callable[[PlanItem], bool]] = None) -> CleanReport:
        rep = CleanReport(self.dry_run)
        for it in items:
            if it.blocked:
                rep.skipped.append((it, it.reason))
                continue
            if it.needs_confirm and not (confirm and confirm(it)):
                rep.skipped.append((it, "未經確認"))
                continue
            if self.dry_run:
                rep.done.append(it)
                continue
            try:
                self._trash(it.path)
                rep.done.append(it)
            except Exception as e:  # 檔案被占用、權限不足等
                rep.failed.append((it, str(e)))
        return rep
