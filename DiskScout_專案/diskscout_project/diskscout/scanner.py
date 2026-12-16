from __future__ import annotations

import os
import time
from typing import Callable, Iterable, Optional

from .models import MB, Node, ScanResult

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
# RECALL_ON_DATA_ACCESS | RECALL_ON_OPEN | OFFLINE:OneDrive 等雲端佔位檔
CLOUD_MASK = 0x400000 | 0x40000 | 0x1000


def scan(root: str, keep_files_over: int = MB,
         progress: Optional[Callable[[int, int], None]] = None,
         exclude: Iterable[str] = ()) -> ScanResult:
    """掃描目錄樹。

    - 不跟隨符號連結 / junction,避免重複計算與無限迴圈
    - 以實際佔用空間 (st_blocks) 計算大小;硬連結只算一次
    - 雲端佔位檔大小記為 0,並標記 cloud=True
    - 只為 >= keep_files_over 的檔案建立節點,其餘只累計進資料夾
    """
    t0 = time.time()
    root = os.path.abspath(root)
    excluded = {os.path.abspath(e) for e in exclude}
    st = os.stat(root)
    top = Node(path=root, name=os.path.basename(root) or root, is_dir=True, mtime=st.st_mtime)
    result = ScanResult(root=top, keep_files_over=keep_files_over)
    seen_inodes: set = set()
    order: list[Node] = []
    stack = [top]

    while stack:
        d = stack.pop()
        order.append(d)
        result.dirs += 1
        try:
            it = os.scandir(d.path)
        except OSError as ex:
            result.errors.append((d.path, str(ex)))
            continue
        with it:
            for e in it:
                try:
                    if e.is_symlink():
                        continue
                    is_dir = e.is_dir(follow_symlinks=False)
                    s = e.stat(follow_symlinks=False)
                except OSError as ex:
                    result.errors.append((e.path, str(ex)))
                    continue
                attrs = getattr(s, "st_file_attributes", 0)
                if is_dir:
                    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) and not (attrs & CLOUD_MASK):
                        continue  # junction
                    if os.path.abspath(e.path) in excluded:
                        continue
                    child = Node(path=e.path, name=e.name, is_dir=True, parent=d, mtime=s.st_mtime)
                    d.children.append(child)
                    stack.append(child)
                    continue

                result.files += 1
                if progress and result.files % 5000 == 0:
                    progress(result.files, result.dirs)
                mt = s.st_mtime
                lu = max(s.st_atime, mt)
                if mt > d.direct_mtime:
                    d.direct_mtime = mt
                cloud = bool(attrs & CLOUD_MASK)
                extra_link = False
                if cloud:
                    size = 0
                    result.skipped_cloud += 1
                else:
                    blocks = getattr(s, "st_blocks", None)
                    size = blocks * 512 if blocks is not None else s.st_size
                    if s.st_nlink > 1 and s.st_ino:
                        key = (s.st_dev, s.st_ino)
                        if key in seen_inodes:
                            size = 0
                            extra_link = True  # 同一個 inode 的其他名稱:不重複計算、不參與重複檔比對
                        else:
                            seen_inodes.add(key)
                d.size += size
                d.file_count += 1
                if s.st_size >= keep_files_over and not extra_link:
                    d.children.append(Node(
                        path=e.path, name=e.name, is_dir=False, parent=d, size=size,
                        logical=s.st_size, mtime=mt, last_used=lu, latest_mtime=mt,
                        file_count=1, nlink=s.st_nlink, cloud=cloud))

    # 由下往上彙總
    for d in reversed(order):
        d.latest_mtime = max(d.latest_mtime, d.direct_mtime, d.mtime if not d.children else 0.0)
        p = d.parent
        if p is not None:
            p.size += d.size
            p.file_count += d.file_count
            if d.latest_mtime > p.latest_mtime:
                p.latest_mtime = d.latest_mtime
    result.elapsed = time.time() - t0
    return result


def project_activity(node: Node) -> Optional[float]:
    """node 所在專案(父資料夾,排除 node 自己)最近一次修改時間。"""
    p = node.parent
    if p is None:
        return None
    best = p.direct_mtime
    for sib in p.children:
        if sib is not node and sib.latest_mtime > best:
            best = sib.latest_mtime
    return best or None


def fs_activity(path: str, limit: int = 50000) -> Optional[float]:
    """不靠掃描樹,直接從磁碟估算父資料夾(排除 path)的最新修改時間。"""
    parent = os.path.dirname(os.path.abspath(path))
    target = os.path.abspath(path)
    newest, seen = 0.0, 0
    for dirpath, dirnames, filenames in os.walk(parent):
        dirnames[:] = [d for d in dirnames if os.path.join(dirpath, d) != target]
        for f in filenames:
            try:
                newest = max(newest, os.lstat(os.path.join(dirpath, f)).st_mtime)
            except OSError:
                pass
            seen += 1
            if seen >= limit:
                return newest or None
    return newest or None


def path_size(path: str) -> int:
    """單一路徑的實際佔用大小(檔案或資料夾)。"""
    try:
        s = os.lstat(path)
    except OSError:
        return 0
    if not os.path.isdir(path) or os.path.islink(path):
        blocks = getattr(s, "st_blocks", None)
        return blocks * 512 if blocks is not None else s.st_size
    total, seen, stack = 0, set(), [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                            continue
                        st = e.stat(follow_symlinks=False)
                        if st.st_nlink > 1 and st.st_ino:
                            k = (st.st_dev, st.st_ino)
                            if k in seen:
                                continue
                            seen.add(k)
                        blocks = getattr(st, "st_blocks", None)
                        total += blocks * 512 if blocks is not None else st.st_size
                    except OSError:
                        pass
        except OSError:
            pass
    return total
