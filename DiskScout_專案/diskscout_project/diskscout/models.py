from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Optional

MB = 1024 * 1024
GB = 1024 * MB


class Risk(str, enum.Enum):
    SAFE = "safe"          # 通常可安心清理
    CAUTION = "caution"    # 確認後再清理
    DANGER = "danger"      # 系統/程式運作所需,勿刪
    UNKNOWN = "unknown"    # 沒有規則,誠實標示未知

    @property
    def emoji(self) -> str:
        return {"safe": "🟢", "caution": "🟡", "danger": "🔴", "unknown": "⚪"}[self.value]

    @property
    def zh(self) -> str:
        return {
            "safe": "通常可安心清理",
            "caution": "確認後再清理",
            "danger": "系統/程式所需,勿刪",
            "unknown": "未知",
        }[self.value]


@dataclass(eq=False, slots=True)
class Node:
    """掃描樹節點。小於 keep 門檻的檔案不建立節點,只累計到所屬資料夾,以節省記憶體。"""
    path: str
    name: str
    is_dir: bool
    parent: Optional["Node"] = None
    size: int = 0            # 實際佔用磁碟空間(目錄為整個子樹合計)
    logical: int = 0         # 檔案的邏輯大小 (st_size),比對重複檔用
    mtime: float = 0.0
    last_used: float = 0.0   # max(atime, mtime);Windows 的 atime 常不可靠
    direct_mtime: float = 0.0   # 目錄:直屬檔案(含未建節點者)的最新 mtime
    latest_mtime: float = 0.0   # 整個子樹的最新 mtime
    file_count: int = 0
    nlink: int = 1
    cloud: bool = False      # 雲端佔位檔(OneDrive 等),刪除不會釋放本機空間
    children: list = field(default_factory=list)
    cls: object = None       # Classification 的快取


@dataclass(frozen=True)
class Classification:
    risk: Risk
    label: str
    explain: str
    hint: str = ""
    regen: bool = False          # 刪除後可自動重新產生
    rule_id: Optional[str] = None
    protected: bool = False      # 命中寫死的保護清單
    context_note: str = ""       # 例如「所在專案已 200 天沒有活動」


@dataclass
class Finding:
    category: str                # caches / stale / duplicates
    path: str
    size: int
    risk: Risk
    label: str
    reason: str
    regen: bool = False
    last_used: Optional[float] = None


@dataclass
class DuplicateFile:
    path: str
    mtime: float
    last_used: float


@dataclass
class DuplicateGroup:
    size: int
    digest: str
    files: list
    suggested_keep: str          # 只是「建議」,引擎絕不自動決定
    reclaimable: int


@dataclass
class ScanResult:
    root: Node
    files: int = 0
    dirs: int = 0
    skipped_cloud: int = 0
    errors: list = field(default_factory=list)
    elapsed: float = 0.0
    keep_files_over: int = 0
