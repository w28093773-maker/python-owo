"""寫死的保護清單。

這份清單刻意不從規則檔或使用者設定讀取:任何規則、任何選項都不能讓引擎
把這些路徑列為可清理,清理器也會直接拒絕處理它們。
"""
from __future__ import annotations

import os
import posixpath
import re
from dataclasses import dataclass
from typing import Mapping, Optional


@dataclass(frozen=True)
class Protection:
    label: str
    explain: str
    hint: str = ""


def detect_platform() -> str:
    import sys
    p = sys.platform
    if p.startswith("win"):
        return "windows"
    if p == "darwin":
        return "macos"
    return "linux"


def fold_path(path: str, fold: bool) -> str:
    p = path.replace("\\", "/")
    p = posixpath.normpath(p) if p else p
    return p.casefold() if fold else p


_DRIVE_ROOT = re.compile(r"^[a-z]:/?$", re.I)


class ProtectionSet:
    def __init__(self, platform: Optional[str] = None, env: Optional[Mapping[str, str]] = None,
                 home: Optional[str] = None):
        self.platform = platform or detect_platform()
        self.fold = self.platform in ("windows", "macos")
        env = {k.upper(): v for k, v in (env if env is not None else os.environ).items()}
        self.home = home if home is not None else os.path.expanduser("~")
        self._subtree: list[tuple[str, Protection]] = []
        self._exact: dict[str, Protection] = {}
        self._ntuser = self.platform == "windows"

        if self.platform == "windows":
            drive = env.get("SYSTEMDRIVE", "C:")
            windir = env.get("SYSTEMROOT", drive + "/Windows")
            pf = env.get("PROGRAMFILES", drive + "/Program Files")
            pf86 = env.get("PROGRAMFILES(X86)", drive + "/Program Files (x86)")
            sys_hint = "要清理系統檔案,請使用「設定 > 系統 > 儲存體」或 Windows 內建的磁碟清理。"
            self._add_subtree(windir + "/WinSxS", Protection(
                "Windows 元件存放區 (WinSxS)",
                "Windows 更新與系統元件的存放處,檔案之間有大量硬連結,實際大小常被高估。手動刪除會破壞系統更新。",
                "請改用:dism /online /Cleanup-Image /StartComponentCleanup,或系統內建的磁碟清理。"))
            self._add_subtree(windir, Protection(
                "Windows 系統資料夾", "作業系統本體,刪除任何東西都可能讓系統無法開機或更新。", sys_hint))
            self._add_subtree(pf, Protection(
                "已安裝程式 (Program Files)", "已安裝程式的本體,直接刪除會讓程式損毀。", "請從「設定 > 應用程式」解除安裝。"))
            self._add_subtree(pf86, Protection(
                "已安裝程式 (Program Files x86)", "32 位元程式的本體,直接刪除會讓程式損毀。", "請從「設定 > 應用程式」解除安裝。"))
            for name, label, hint in [
                ("$Recycle.Bin", "資源回收筒", "請在桌面對資源回收筒按右鍵選「清空」。"),
                ("System Volume Information", "系統還原與磁碟區資訊", "可在「系統保護」中調整還原點使用的空間。"),
                ("Recovery", "Windows 復原環境", ""),
                ("Boot", "開機設定", ""),
                ("EFI", "開機設定 (EFI)", ""),
            ]:
                self._add_subtree(f"{drive}/{name}", Protection(label, "系統運作所需,請勿手動刪除。", hint))
            for fname, label, hint in [
                ("pagefile.sys", "虛擬記憶體分頁檔", "請由「效能選項 > 進階 > 虛擬記憶體」調整,不要直接刪檔。"),
                ("hiberfil.sys", "休眠檔", "若不需要休眠,可用系統管理員身分執行 powercfg /hibernate off 釋放空間。"),
                ("swapfile.sys", "應用程式交換檔", "由系統管理,請勿手動刪除。"),
            ]:
                self._add_subtree(f"{drive}/{fname}", Protection(label, "Windows 運作所需的系統檔案。", hint))
            self._exact[self._f(drive + "/Users")] = Protection("使用者資料夾總目錄", "所有使用者帳號的根目錄。")
        elif self.platform == "macos":
            for p in ["/System", "/usr", "/bin", "/sbin", "/private", "/etc", "/var", "/Library",
                      "/Applications", "/cores"]:
                self._add_subtree(p, Protection("macOS 系統目錄", "作業系統與已安裝 App 所需,請勿手動刪除。",
                                                "要清理請使用「蘋果選單 > 關於本機 > 儲存空間」。"))
        else:
            for p in ["/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/sbin",
                      "/sys", "/usr", "/run", "/var"]:
                self._add_subtree(p, Protection("Linux 系統目錄", "作業系統與套件管理員所需,請勿手動刪除。",
                                                "請使用套件管理員清理,例如 apt clean、journalctl --vacuum-size。"))

        # 資料夾「本身」不可被刪除(裡面的內容可以處理)
        if self.home:
            self._exact[self._f(self.home)] = Protection("使用者家目錄", "你的個人資料夾本身,不可整個刪除。")
            for sub in ["Documents", "Desktop", "Pictures", "Music", "Videos", "Downloads", "Movies"]:
                self._exact[self._f(self.home + "/" + sub)] = Protection(
                    f"個人資料夾 ({sub})", "資料夾本身是系統預設位置,可以清理裡面的檔案,但不要刪掉資料夾。")

        self._subtree.sort(key=lambda t: len(t[0]), reverse=True)
        self._quick = tuple(p for p, _ in self._subtree)

    def _f(self, p: str) -> str:
        return fold_path(p, self.fold)

    def _add_subtree(self, prefix: str, prot: Protection) -> None:
        self._subtree.append((self._f(prefix), prot))

    def check(self, path: str) -> Optional[Protection]:
        """路徑本身或其祖先在保護清單內 → 回傳說明;否則 None。"""
        p = self._f(path)
        if p == "/" or _DRIVE_ROOT.match(p):
            return Protection("磁碟根目錄", "整個磁碟的最上層,不可處理。")
        if self._ntuser and posixpath.basename(p).startswith("ntuser.dat"):
            return Protection("使用者登錄檔", "Windows 使用者設定檔,刪除會讓帳號無法登入。")
        if self._quick and p.startswith(self._quick):
            for prefix, prot in self._subtree:
                if p == prefix or p.startswith(prefix + "/"):
                    return prot
        return None

    def check_exact(self, path: str) -> Optional[Protection]:
        """資料夾本身是否為不可刪除的位置(例如家目錄、Documents)。"""
        return self._exact.get(self._f(path))

    def is_blocked(self, path: str) -> Optional[Protection]:
        return self.check(path) or self.check_exact(path)
