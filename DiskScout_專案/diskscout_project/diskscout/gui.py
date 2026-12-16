"""DiskScout 圖形介面 (tkinter,Python 內建,不需額外安裝)。"""
from __future__ import annotations

import os
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .cleaner import Cleaner
from .filters import SuggestOptions, suggest
from .models import MB, Risk
from .rules import Classifier
from .scanner import scan

BOX_ON, BOX_OFF = "☑", "☐"
RISK_BG = {"safe": "#e6f6e6", "caution": "#fff6d6", "danger": "#fde4e4", "unknown": ""}


def fmt_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def fmt_date(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts)) if ts else "-"


class CheckList(ttk.Frame):
    """可勾選的清單(支援一層群組)。點最左邊的方框勾選,點其他地方查看說明。"""

    def __init__(self, master, on_select, on_toggle):
        super().__init__(master)
        self.on_select, self.on_toggle = on_select, on_toggle
        self.tree = ttk.Treeview(self, columns=("size", "risk", "note"), selectmode="browse")
        self.tree.heading("#0", text="項目(點方框勾選)")
        self.tree.heading("size", text="大小")
        self.tree.heading("risk", text="風險")
        self.tree.heading("note", text="說明")
        self.tree.column("#0", width=480)
        self.tree.column("size", width=90, anchor="e")
        self.tree.column("risk", width=130)
        self.tree.column("note", width=260)
        sb = ttk.Scrollbar(self, command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        for r, bg in RISK_BG.items():
            if bg:
                self.tree.tag_configure(r, background=bg)
        self.tree.bind("<Button-1>", self._click)
        self.tree.bind("<<TreeviewSelect>>", self._select)
        self.meta: dict = {}

    def clear(self):
        self.tree.delete(*self.tree.get_children())
        self.meta.clear()

    def add(self, text, size=0, risk=Risk.UNKNOWN, note="", path=None, parent="", group=None, open_=True):
        iid = self.tree.insert(parent, "end", text=(f"{BOX_OFF} " if path else "") + text,
                               values=(fmt_size(size) if size else "", f"{risk.emoji} {risk.zh}" if path else "", note),
                               tags=(risk.value,) if path else (), open=open_)
        self.meta[iid] = dict(path=path, size=size, checked=False, text=text, group=group, parent=parent)
        return iid

    def _click(self, e):
        iid = self.tree.identify_row(e.y)
        if iid and self.tree.identify_column(e.x) == "#0" and self.meta[iid]["path"] and e.x < 70 \
                and self.tree.identify_element(e.x, e.y) in ("text", "image", "Treeitem.indicator", ""):
            m = self.meta[iid]
            m["checked"] = not m["checked"]
            self.tree.item(iid, text=f"{BOX_ON if m['checked'] else BOX_OFF} {m['text']}")
            self.on_toggle()

    def _select(self, _):
        sel = self.tree.selection()
        if sel and self.meta.get(sel[0]) and self.meta[sel[0]]["path"]:
            self.on_select(self.meta[sel[0]]["path"])

    def set_checked(self, iid, value):
        m = self.meta[iid]
        m["checked"] = value
        self.tree.item(iid, text=f"{BOX_ON if value else BOX_OFF} {m['text']}")

    def checked(self):
        return [m for m in self.meta.values() if m["path"] and m["checked"]]

    def remove_paths(self, paths):
        for iid, m in list(self.meta.items()):
            if m["path"] in paths and self.tree.exists(iid):
                self.tree.delete(iid)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"DiskScout 空間清理小幫手 v{__version__}")
        self.geometry("1020x720")
        self.clf = Classifier()
        self.q: queue.Queue = queue.Queue()
        self.report = None
        self.result = None
        self.nodes: dict = {}
        self.busy = False
        self._build()
        self.after(100, self._poll)

    # ---------- 介面 ----------
    def _build(self):
        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="要檢查的位置:").pack(side="left")
        self.path_var = tk.StringVar(value=os.path.expanduser("~"))
        ttk.Entry(top, textvariable=self.path_var, width=48).pack(side="left", padx=4)
        ttk.Button(top, text="選擇資料夾…", command=self._browse).pack(side="left")
        if sys.platform.startswith("win"):
            drive = os.environ.get("SystemDrive", "C:") + "\\"
            ttk.Button(top, text=f"整個 {drive}", command=lambda: self.path_var.set(drive)).pack(side="left", padx=2)
        self.scan_btn = ttk.Button(top, text="▶ 開始檢查", command=self.start)
        self.scan_btn.pack(side="left", padx=8)

        adv = ttk.Frame(self, padding=(8, 0))
        adv.pack(fill="x")
        self.days = tk.IntVar(value=30)
        self.stale_mb = tk.IntVar(value=100)
        self.dup_mb = tk.IntVar(value=50)
        for label, var, hi in [("超過幾天沒開啟:", self.days, 3650), ("大檔案門檻(MB):", self.stale_mb, 100000),
                               ("重複檔門檻(MB):", self.dup_mb, 100000)]:
            ttk.Label(adv, text=label).pack(side="left")
            ttk.Spinbox(adv, from_=1, to=hi, textvariable=var, width=7).pack(side="left", padx=(2, 12))
        self.status = tk.StringVar(value="按「開始檢查」。程式只會讀取檔案資訊,不會更動任何東西。")
        ttk.Label(self, textvariable=self.status, padding=(8, 4), foreground="#444").pack(fill="x")
        self.bar = ttk.Progressbar(self, mode="indeterminate")
        self.bar.pack(fill="x", padx=8)

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=8, pady=6)
        self.lists = {}
        for key, title in [("caches", "🟢 可安心清理的快取"), ("stale", "🕒 久未使用的大檔案"),
                           ("duplicates", "📄 重複的大型檔案")]:
            lst = CheckList(self.nb, self._show_info, self._update_total)
            self.nb.add(lst, text=title)
            self.lists[key] = lst
        self.map = ttk.Treeview(self.nb, columns=("size", "risk", "note"))
        for c, t, w in [("#0", "資料夾地圖(依風險上色)", 480), ("size", "大小", 90), ("risk", "風險", 130), ("note", "說明", 260)]:
            self.map.heading(c, text=t)
            self.map.column(c, width=w, anchor="e" if c == "size" else "w")
        for r, bg in RISK_BG.items():
            if bg:
                self.map.tag_configure(r, background=bg)
        self.map.bind("<<TreeviewOpen>>", self._map_open)
        self.map.bind("<<TreeviewSelect>>", lambda e: self._map_select())
        self.nb.add(self.map, text="🗺 資料夾地圖")
        self.nb.bind("<<NotebookTabChanged>>", lambda e: self._update_total())

        self.info = tk.Text(self, height=6, wrap="word", state="disabled", background="#f7f7f7")
        self.info.pack(fill="x", padx=8)
        bot = ttk.Frame(self, padding=8)
        bot.pack(fill="x")
        self.total_var = tk.StringVar(value="")
        ttk.Label(bot, textvariable=self.total_var, font=("", 11, "bold")).pack(side="left")
        self.dry = tk.BooleanVar(value=False)
        ttk.Checkbutton(bot, text="只預覽,不真的刪除", variable=self.dry).pack(side="right", padx=8)
        self.clean_btn = ttk.Button(bot, text="🗑 把勾選的移到資源回收筒", command=self.clean)
        self.clean_btn.pack(side="right")
        self.hint_btn = ttk.Button(bot, text="依建議勾選重複檔", command=self._check_suggested)
        self.hint_btn.pack(side="right", padx=8)

    def _browse(self):
        d = filedialog.askdirectory(initialdir=self.path_var.get())
        if d:
            self.path_var.set(os.path.normpath(d))

    def _set_info(self, text):
        self.info.configure(state="normal")
        self.info.delete("1.0", "end")
        self.info.insert("1.0", text)
        self.info.configure(state="disabled")

    # ---------- 掃描 ----------
    def start(self):
        if self.busy:
            return
        root = self.path_var.get().strip()
        if not os.path.isdir(root):
            messagebox.showerror("找不到資料夾", "請選擇一個存在的資料夾。")
            return
        opt = SuggestOptions(days=self.days.get(), stale_min_size=self.stale_mb.get() * MB,
                             dup_min_size=self.dup_mb.get() * MB)
        self.busy = True
        self.scan_btn.state(["disabled"])
        self.bar.start(12)
        for l in self.lists.values():
            l.clear()
        self.map.delete(*self.map.get_children())
        threading.Thread(target=self._worker, args=(root, opt), daemon=True).start()

    def _worker(self, root, opt):
        try:
            keep = min(opt.stale_min_size, opt.dup_min_size)
            res = scan(root, keep_files_over=keep,
                       progress=lambda f, d: self.q.put(("status", f"已看過 {f:,} 個檔案…")))
            self.q.put(("status", "分析中,重複檔需要讀取檔案內容,請稍候…"))
            rep = suggest(res, self.clf, opt,
                          progress=lambda st, a, b: self.q.put(("status", f"比對重複檔 ({'快速' if st=='quick' else '完整'}) {a}/{b}")))
            self.q.put(("done", (res, rep)))
        except Exception as e:
            self.q.put(("error", f"{type(e).__name__}: {e}"))

    def _poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "status":
                    self.status.set(payload)
                elif kind == "error":
                    self._finish_scan()
                    messagebox.showerror("檢查失敗", payload)
                elif kind == "done":
                    self._finish_scan()
                    self._show_results(*payload)
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _finish_scan(self):
        self.busy = False
        self.bar.stop()
        self.scan_btn.state(["!disabled"])

    def _show_results(self, res, rep):
        self.result, self.report = res, rep
        want = {f.path for f in rep.caches} | {f.path for f in rep.stale}
        self.nodes = {}
        stack = [res.root]
        while stack:
            n = stack.pop()
            if n.path in want:
                self.nodes[n.path] = n
            stack.extend(n.children)
        c = self.lists["caches"]
        for f in rep.caches:
            c.add(f.path, f.size, f.risk, f.label, path=f.path)
        s = self.lists["stale"]
        for f in rep.stale:
            s.add(f.path, f.size, f.risk, f"{f.reason}(最後使用 {fmt_date(f.last_used)})", path=f.path)
        d = self.lists["duplicates"]
        for i, g in enumerate(rep.duplicates, 1):
            gid = d.add(f"第 {i} 組:{len(g.files)} 份相同內容,每份 {fmt_size(g.size)}", g.reclaimable,
                        note="勾選要刪除的,至少保留一份")
            for f in g.files:
                star = "★建議保留  " if f.path == g.suggested_keep else ""
                d.add(star + f.path, g.size, Risk.CAUTION, f"修改於 {fmt_date(f.mtime)}", path=f.path, parent=gid, group=i)
        self._fill_map(res.root)
        self.status.set(f"完成!共檢查 {res.files:,} 個檔案,用時 {res.elapsed:.0f} 秒。"
                        f"快取可釋放約 {fmt_size(rep.caches_total)}。" +
                        (f" 有 {len(res.errors)} 個位置因權限無法讀取。" if res.errors else ""))
        self._set_info("提示:先看「可安心清理的快取」,那是最安全的。勾選後按右下角按鈕,檔案會先進資源回收筒,不會立刻消失。")
        self._update_total()

    # ---------- 說明面板 ----------
    def _describe(self, path, node=None):
        cls = self.clf.classify_node(node) if node else self.clf.classify_path(path)
        lines = [f"{cls.risk.emoji} {cls.label}  ——  {cls.risk.zh}", cls.explain]
        if cls.context_note:
            lines.append(f"情況:{cls.context_note}")
        if cls.hint:
            lines.append(f"建議:{cls.hint}")
        if cls.regen:
            lines.append("刪除後可以自動重新產生。")
        lines.append(f"位置:{path}")
        self._set_info("\n".join(lines))

    def _show_info(self, path):
        self._describe(path, self.nodes.get(path))

    # ---------- 資料夾地圖 ----------
    def _fill_map(self, root):
        self.map_nodes = {}
        iid = self._map_insert("", root)
        self.map.item(iid, open=True)
        self._map_open_node(iid)

    def _map_insert(self, parent, n):
        cls = self.clf.classify_node(n)
        iid = self.map.insert(parent, "end", text=n.name or n.path, values=(fmt_size(n.size), f"{cls.risk.emoji} {cls.risk.zh}", cls.label if cls.rule_id else ""),
                              tags=(cls.risk.value,))
        self.map_nodes[iid] = n
        if n.is_dir and any(c.is_dir or c.size for c in n.children):
            self.map.insert(iid, "end", text="…")
        return iid

    def _map_open_node(self, iid):
        kids = self.map.get_children(iid)
        if len(kids) == 1 and self.map.item(kids[0], "text") == "…":
            self.map.delete(kids[0])
            n = self.map_nodes[iid]
            for c in sorted(n.children, key=lambda x: x.size, reverse=True)[:300]:
                self._map_insert(iid, c)

    def _map_open(self, _):
        sel = self.map.focus()
        if sel:
            self._map_open_node(sel)

    def _map_select(self):
        sel = self.map.selection()
        if sel and sel[0] in self.map_nodes:
            n = self.map_nodes[sel[0]]
            self._describe(n.path, n)

    # ---------- 勾選與清理 ----------
    def _current(self):
        idx = self.nb.index(self.nb.select())
        keys = list(self.lists)
        return self.lists[keys[idx]] if idx < len(keys) else None

    def _update_total(self):
        cur = self._current()
        if not cur:
            self.total_var.set("")
            return
        items = cur.checked()
        self.total_var.set(f"已勾選 {len(items)} 項,預估可釋放 {fmt_size(sum(i['size'] for i in items))}" if items else "")
        self.hint_btn.state(["!disabled"] if cur is self.lists["duplicates"] else ["disabled"])

    def _check_suggested(self):
        if not self.report:
            return
        d = self.lists["duplicates"]
        keep = {g.suggested_keep for g in self.report.duplicates}
        for iid, m in d.meta.items():
            if m["path"] and m["path"] not in keep:
                d.set_checked(iid, True)
        self._update_total()

    def clean(self):
        cur = self._current()
        if not cur:
            return
        items = cur.checked()
        if not items:
            messagebox.showinfo("尚未勾選", "請先在清單中點方框,勾選要清理的項目。")
            return
        if cur is self.lists["duplicates"]:
            groups: dict = {}
            for m in cur.meta.values():
                if m["path"]:
                    g = groups.setdefault(m["group"], [0, 0])
                    g[1] += 1
                    g[0] += m["checked"]
            bad = [g for g, (c, t) in groups.items() if c == t]
            if bad:
                messagebox.showwarning("每組至少保留一份", f"第 {', '.join(map(str, bad))} 組的檔案全部被勾選了。請取消勾選其中一份。")
                return
        cleaner = Cleaner(self.clf, dry_run=self.dry.get())
        plan = cleaner.plan([i["path"] for i in items])
        blocked = [p for p in plan if p.blocked]
        ok = [p for p in plan if not p.blocked]
        if not ok:
            messagebox.showwarning("無法處理", "\n".join(f"{p.path}\n  {p.reason}" for p in blocked[:8]))
            return
        total = sum(p.size for p in ok)
        msg = f"即將{'(預覽)' if self.dry.get() else ''}把 {len(ok)} 項移到資源回收筒,約 {fmt_size(total)}。\n"
        if blocked:
            msg += f"另有 {len(blocked)} 項受保護,會自動略過。\n"
        msg += "\n檔案會先放進資源回收筒,清空後才會真正釋放空間。要繼續嗎?"
        if not messagebox.askyesno("確認清理", msg):
            return
        risky = [p for p in ok if p.needs_confirm]
        approve = True
        if risky:
            names = "\n".join(f"{p.risk.emoji} {p.label or '未知'}:{p.path}" for p in risky[:12])
            more = f"\n…還有 {len(risky)-12} 項" if len(risky) > 12 else ""
            approve = messagebox.askyesno("再確認一次",
                                          f"下列 {len(risky)} 項不是「通常可安心清理」,可能是你還需要的資料:\n\n{names}{more}\n\n確定也要移到資源回收筒嗎?",
                                          icon="warning", default="no")
        self.config(cursor="watch")
        self.update_idletasks()
        rep = cleaner.execute(ok, confirm=lambda it: approve)
        self.config(cursor="")
        done = {i.path for i in rep.done}
        if not rep.dry_run:
            cur.remove_paths(done)
        out = f"{'(預覽,沒有動任何檔案)' if rep.dry_run else '已移到資源回收筒'}:{len(rep.done)} 項,約 {fmt_size(rep.bytes_moved)}。"
        if rep.skipped:
            out += f"\n略過 {len(rep.skipped)} 項。"
        if rep.failed:
            out += f"\n\n有 {len(rep.failed)} 項失敗(可能正在使用中):\n" + "\n".join(f"{i.path}: {e}" for i, e in rep.failed[:5])
        if not rep.dry_run and rep.done:
            out += "\n\n提醒:請清空資源回收筒,空間才會真正釋放。"
        messagebox.showinfo("完成", out)
        self._update_total()


def main():
    try:  # Windows 高解析度螢幕文字不模糊
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    App().mainloop()


if __name__ == "__main__":
    main()
