"""規則庫(資料驅動)與分類器。

規則寫在 YAML,比對條件(match)全部以 AND 組合:
  name / name_glob / path_glob / under / child_of / ext / type / requires_sibling / os
路徑樣式支援 `~` 與 `${ENV_VAR}`;環境變數不存在時,該樣式自動停用。
分類順序:寫死的保護清單 → 使用者規則 → 內建規則(路徑型優先於名稱型)→ 未知。
"""
from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping, Optional, Union

import yaml

from .models import Classification, Node, Risk
from .protected import ProtectionSet, detect_platform, fold_path
from .scanner import fs_activity, project_activity


class RuleError(ValueError):
    pass


_MATCH_KEYS = {"name", "name_glob", "path_glob", "under", "child_of", "ext", "type",
               "requires_sibling", "os"}
_CTX_KEYS = {"inactive_days", "active_risk", "active_hint"}


@dataclass
class Rule:
    id: str
    label: str
    explain: str
    risk: Risk
    regen: bool = False
    hint: str = ""
    type: Optional[str] = None
    names: list = field(default_factory=list)
    name_globs: list = field(default_factory=list)
    path_globs: list = field(default_factory=list)
    under: list = field(default_factory=list)
    child_of: list = field(default_factory=list)
    exts: list = field(default_factory=list)
    requires_sibling: list = field(default_factory=list)
    os: list = field(default_factory=list)
    inactive_days: Optional[int] = None
    active_risk: Optional[Risk] = None
    active_hint: str = ""
    user: bool = False

    @property
    def path_based(self) -> bool:
        return bool(self.path_globs or self.under or self.child_of)


def _list(v) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def _risk(v, rid: str) -> Risk:
    try:
        r = Risk(v)
    except ValueError:
        raise RuleError(f"規則 {rid}: risk 必須是 safe/caution/danger/unknown,收到 {v!r}")
    return r


def parse_rule(d: Mapping, user: bool = False) -> Rule:
    for k in ("id", "label", "explain", "risk"):
        if k not in d:
            raise RuleError(f"規則缺少必要欄位 {k!r}: {d}")
    rid = d["id"]
    m = d.get("match") or {}
    unknown = set(m) - _MATCH_KEYS
    if unknown:
        raise RuleError(f"規則 {rid}: match 有不認得的欄位 {sorted(unknown)}")
    if not m:
        raise RuleError(f"規則 {rid}: match 不可為空")
    if m.get("type") not in (None, "dir", "file"):
        raise RuleError(f"規則 {rid}: type 必須是 dir 或 file")
    ctx = d.get("context") or {}
    bad = set(ctx) - _CTX_KEYS
    if bad:
        raise RuleError(f"規則 {rid}: context 有不認得的欄位 {sorted(bad)}")
    risk = _risk(d["risk"], rid)
    if risk is Risk.DANGER and d.get("regen"):
        raise RuleError(f"規則 {rid}: danger 不可同時標 regen")
    return Rule(
        id=rid, label=d["label"], explain=d["explain"].strip(), risk=risk,
        regen=bool(d.get("regen", False)), hint=(d.get("hint") or "").strip(),
        type=m.get("type"), names=_list(m.get("name")), name_globs=_list(m.get("name_glob")),
        path_globs=_list(m.get("path_glob")), under=_list(m.get("under")),
        child_of=_list(m.get("child_of")), exts=_list(m.get("ext")),
        requires_sibling=_list(m.get("requires_sibling")), os=_list(m.get("os")),
        inactive_days=ctx.get("inactive_days"),
        active_risk=_risk(ctx["active_risk"], rid) if "active_risk" in ctx else None,
        active_hint=(ctx.get("active_hint") or "").strip(), user=user)


def _load_yaml_text(text: str, user: bool) -> list:
    data = yaml.safe_load(text) or {}
    rules = [parse_rule(r, user=user) for r in data.get("rules", [])]
    ids = [r.id for r in rules]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        raise RuleError(f"規則 id 重複: {sorted(dup)}")
    return rules


def load_rules_file(path: str, user: bool = True) -> list:
    with open(path, encoding="utf-8") as f:
        return _load_yaml_text(f.read(), user)


def load_default_rules() -> list:
    from importlib import resources
    text = (resources.files("diskscout") / "data" / "default_rules.yaml").read_text(encoding="utf-8")
    return _load_yaml_text(text, False)


_VAR = re.compile(r"\$\{(\w+)\}")


@dataclass
class _Compiled:
    rule: Rule
    names: set
    name_globs: list
    path_globs: list
    under: list
    child_of: list
    exts: tuple


class Classifier:
    def __init__(self, rules: Optional[Iterable[Rule]] = None, extra_rules: Iterable[Rule] = (),
                 platform: Optional[str] = None, env: Optional[Mapping[str, str]] = None,
                 home: Optional[str] = None, protections: Optional[ProtectionSet] = None):
        self.platform = platform or detect_platform()
        self.fold = self.platform in ("windows", "macos")
        self.env = {k.upper(): v for k, v in (env if env is not None else os.environ).items()}
        self.home = home if home is not None else os.path.expanduser("~")
        self.protections = protections or ProtectionSet(self.platform, self.env, self.home)
        base = list(rules) if rules is not None else load_default_rules()
        merged = [r for r in extra_rules] + base
        merged.sort(key=lambda r: (0 if r.user else 1, 0 if r.path_based else 1))
        self._by_name: dict = {}
        self._generic: list = []
        compiled = []
        for r in merged:
            if r.os and self.platform not in r.os:
                continue
            c = self._compile(r)
            if c is not None:
                compiled.append(c)
        names = {n for c in compiled for n in c.names}
        self._generic = [c for c in compiled if not c.names]
        for n in names:
            self._by_name[n] = [c for c in compiled if (not c.names) or n in c.names]

    # ---- 編譯 ----
    def _f(self, p: str) -> str:
        return fold_path(p, self.fold)

    def _expand(self, pattern: str) -> Optional[str]:
        if pattern.startswith("~"):
            if not self.home:
                return None
            pattern = self.home + pattern[1:]
        missing = False

        def sub(m):
            nonlocal missing
            v = self.env.get(m.group(1).upper())
            if not v:
                missing = True
                return ""
            return v
        out = _VAR.sub(sub, pattern)
        return None if missing else out

    def _compile(self, r: Rule) -> Optional[_Compiled]:
        def exp_all(xs):
            return [e for e in (self._expand(x) for x in xs) if e is not None]
        path_globs = exp_all(r.path_globs)
        under = exp_all(r.under)
        child_of = exp_all(r.child_of)
        if r.path_based and not (path_globs or under or child_of):
            return None  # 所需環境變數不存在,規則停用
        return _Compiled(
            rule=r,
            names={self._f(n) for n in r.names},
            name_globs=[re.compile(fnmatch.translate(self._f(g))) for g in r.name_globs],
            path_globs=[re.compile(fnmatch.translate(self._f(g))) for g in path_globs],
            under=[self._f(u) for u in under],
            child_of=[self._f(u) for u in child_of],
            exts=tuple(e.casefold() if self.fold else e for e in r.exts))

    # ---- 比對 ----
    def _match(self, c: _Compiled, path: str, pf: str, name: str, is_dir: bool) -> bool:
        r = c.rule
        if r.type and (r.type == "dir") != is_dir:
            return False
        if c.name_globs and not any(g.match(name) for g in c.name_globs):
            return False
        if c.path_globs and not any(g.match(pf) for g in c.path_globs):
            return False
        if c.under and not any(pf.startswith(u + "/") for u in c.under):
            return False
        if c.child_of:
            parent = posixpath.dirname(pf)
            if parent not in c.child_of:
                return False
        if c.exts and not name.endswith(c.exts):
            return False
        if r.requires_sibling:
            pdir = os.path.dirname(path)
            if not any(os.path.exists(os.path.join(pdir, s)) for s in r.requires_sibling):
                return False
        return True

    def classify(self, path: str, is_dir: bool = True,
                 activity: Union[None, float, Callable[[], Optional[float]]] = None,
                 now: Optional[float] = None) -> Classification:
        prot = self.protections.check(path)
        if prot:
            return Classification(Risk.DANGER, prot.label, prot.explain, prot.hint,
                                  rule_id="protected", protected=True)
        pf = self._f(path)
        name = posixpath.basename(pf)
        for c in self._by_name.get(name, self._generic):
            if self._match(c, path, pf, name, is_dir):
                return self._finish(c.rule, activity, now)
        return Classification(Risk.UNKNOWN, "未知",
                              "沒有對應規則,無法判斷用途。為了安全,請不要隨意刪除。")

    def _finish(self, r: Rule, activity, now) -> Classification:
        risk, hint, note = r.risk, r.hint, ""
        if r.inactive_days is not None:
            act = activity() if callable(activity) else activity
            if act:
                days = ((now if now is not None else time.time()) - act) / 86400
                if days <= r.inactive_days:
                    risk = r.active_risk or Risk.CAUTION
                    hint = r.active_hint or hint
                    note = f"所在專案 {int(days)} 天內有活動"
                else:
                    note = f"所在專案已 {int(days)} 天沒有活動"
        return Classification(risk, r.label, r.explain, hint, r.regen, r.id, False, note)

    def classify_node(self, node: Node, now: Optional[float] = None) -> Classification:
        if node.cls is None:
            node.cls = self.classify(node.path, node.is_dir, lambda: project_activity(node), now)
        return node.cls

    def classify_path(self, path: str, now: Optional[float] = None) -> Classification:
        """不靠掃描樹,直接針對磁碟上的路徑分類(explain / 清理前檢查用)。"""
        return self.classify(path, os.path.isdir(path), lambda: fs_activity(path), now)
