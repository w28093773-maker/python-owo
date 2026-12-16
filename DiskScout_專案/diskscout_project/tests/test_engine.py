import os, time
import pytest
from diskscout import (Classifier, Cleaner, ProtectionSet, Risk, Rule, SuggestOptions,
                       load_default_rules, scan, suggest)

DAY = 86400
KB = 1024


def mk(path, size, age_days=0, data=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if data is not None else b"\0" * size)
    t = time.time() - age_days * DAY
    os.utime(path, (t, t))


def age_dir(p, days):
    t = time.time() - days * DAY
    for dp, dn, fn in os.walk(p):
        for n in dn + fn:
            os.utime(os.path.join(dp, n), (t, t))
        os.utime(dp, (t, t))


@pytest.fixture
def clf(tmp_path):
    return Classifier(platform="linux", env={}, home=str(tmp_path / "home"))


def test_default_rules_load_on_all_platforms():
    assert len(load_default_rules()) > 20
    for pf in ("windows", "macos", "linux"):
        Classifier(platform=pf, env={"LOCALAPPDATA": "C:/Users/a/AppData/Local"}, home="/h")


def test_node_modules_context(tmp_path, clf):
    old = tmp_path / "old"; new = tmp_path / "new"
    for p in (old, new):
        mk(str(p / "package.json"), 10)
        mk(str(p / "node_modules" / "x" / "i.js"), 2 * KB * KB)
    age_dir(str(old), 200)
    r = scan(str(tmp_path), keep_files_over=KB)
    c_old = clf.classify_path(str(old / "node_modules"))
    c_new = clf.classify_path(str(new / "node_modules"))
    assert c_old.risk is Risk.SAFE and c_old.regen
    assert c_new.risk is Risk.CAUTION


def test_protected_cannot_be_overridden(clf):
    evil = Rule(id="evil", label="x", explain="x", risk=Risk.SAFE, names=["lib"], user=True)
    c = Classifier(rules=[evil], platform="linux", env={}, home="/h")
    assert c.classify("/usr/lib").risk is Risk.DANGER
    assert c.classify("/usr/lib").protected


def test_windows_protection():
    p = ProtectionSet("windows", {"SYSTEMROOT": "C:\\Windows", "SYSTEMDRIVE": "C:"}, "C:\\Users\\me")
    assert "DISM" in p.check("c:\\WINDOWS\\winsxs\\x").hint.upper() or "dism" in p.check("C:/Windows/WinSxS").hint
    assert p.check("C:\\Windows\\System32\\a.dll")
    assert p.check("C:\\pagefile.sys")
    assert p.check("C:\\") is not None
    assert p.check_exact("C:\\Users\\me\\Documents")
    assert p.check("C:\\Users\\me\\Documents\\a.txt") is None


def test_caches_and_stale_no_double_count(tmp_path, clf):
    mk(str(tmp_path / "proj" / "__pycache__" / "a.pyc"), 2 * KB * KB)
    mk(str(tmp_path / "docs" / "old.bin"), 2 * KB * KB, age_days=90)
    mk(str(tmp_path / "docs" / "new.bin"), 2 * KB * KB, age_days=1)
    mk(str(tmp_path / "proj" / "__pycache__" / "b.pyc"), 2 * KB * KB, age_days=90)
    r = scan(str(tmp_path), keep_files_over=KB)
    rep = suggest(r, clf, SuggestOptions(stale_min_size=KB * KB, cache_min_size=KB,
                                         categories=("caches", "stale")))
    assert [os.path.basename(f.path) for f in rep.caches] == ["__pycache__"]
    stale = [os.path.basename(f.path) for f in rep.stale]
    assert stale == ["old.bin"]  # 快取內的舊檔不重複列出


def test_duplicates(tmp_path, clf):
    blob = os.urandom(600 * KB)
    mk(str(tmp_path / "a" / "movie.mkv"), 0, data=blob, age_days=50)
    mk(str(tmp_path / "Downloads" / "movie (1).mkv"), 0, data=blob)
    mk(str(tmp_path / "c" / "other.mkv"), 0, data=os.urandom(600 * KB))  # 同大小不同內容
    os.link(str(tmp_path / "a" / "movie.mkv"), str(tmp_path / "a" / "hard.mkv"))  # 硬連結不算重複
    r = scan(str(tmp_path), keep_files_over=KB)
    rep = suggest(r, clf, SuggestOptions(dup_min_size=500 * KB, categories=("duplicates",)))
    assert len(rep.duplicates) == 1
    g = rep.duplicates[0]
    assert len(g.files) == 2 and g.reclaimable == 600 * KB
    assert g.suggested_keep.endswith(os.path.join("a", "movie.mkv"))


def test_cleaner_rules(tmp_path, clf):
    mk(str(tmp_path / "p" / "__pycache__" / "a.pyc"), 100)
    mk(str(tmp_path / "p" / ".venv" / "x"), 100)
    mk(str(tmp_path / "p" / ".git" / "x"), 100)
    trashed = []
    c = Cleaner(clf, dry_run=False, trash_fn=trashed.append)
    plan = c.plan([str(tmp_path / "p" / "__pycache__"), str(tmp_path / "p" / ".venv"),
                   str(tmp_path / "p" / ".git"), "/usr/lib", str(tmp_path / "nope")])
    by = {os.path.basename(i.path): i for i in plan}
    assert not by["__pycache__"].needs_confirm
    assert by[".venv"].needs_confirm
    assert by[".git"].blocked and by["lib"].blocked and by["nope"].blocked
    rep = c.execute(plan)  # 沒有 confirm → 🟡 不會被處理
    assert [os.path.basename(i.path) for i in rep.done] == ["__pycache__"]
    rep = c.execute(plan, confirm=lambda it: True)
    assert ".venv" in [os.path.basename(i.path) for i in rep.done]
    assert not any(".git" in t or t == "/usr/lib" for t in trashed)


def test_dry_run_touches_nothing(tmp_path, clf):
    mk(str(tmp_path / "__pycache__" / "a.pyc"), 100)
    c = Cleaner(clf, dry_run=True, trash_fn=lambda p: pytest.fail("dry run must not trash"))
    rep = c.execute(c.plan([str(tmp_path / "__pycache__")]))
    assert len(rep.done) == 1 and os.path.exists(tmp_path / "__pycache__")
