#!/usr/bin/env python3
"""pycker end-to-end test runner.

Builds each tests/*.py into build/out/<name>.exe, runs it, and checks the exit
code / output. Set PYCKER_KEEP=1 to keep artifacts (they are kept anyway);
set PYCKER_SKIP_BUILD=1 to reuse existing exes.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "build" / "out"
PY = sys.executable
BUILDER = ROOT / "tools" / "pycker.py"


_built: set[Path] = set()


def build(script: Path, exe: Path) -> None:
    if exe in _built:
        return
    if os.environ.get("PYCKER_SKIP_BUILD") == "1" and exe.exists() and exe.stat().st_mtime >= script.stat().st_mtime:
        _built.add(exe)
        return
    r = subprocess.run([PY, str(BUILDER), "build", str(script), "-o", str(exe)], capture_output=True, text=True)
    if r.returncode != 0:
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        raise SystemExit(f"build failed: {script.name}")
    _built.add(exe)


def run(name: str, extra_args: list[str] | None = None, check=None, exe: Path | None = None,
        cwd: Path | None = None, env: dict | None = None) -> None:
    exe = exe or (OUT / f"{name}.exe")
    script = (ROOT / "examples" if name == "hello" else ROOT / "tests") / f"{name}.py"
    if exe == OUT / f"{name}.exe":
        build(script, exe)
    e = dict(os.environ)
    e.pop("PYCKER_VERBOSE", None)
    e.pop("PYCKER_CRASHLOG", None)
    e.pop("PYCKER_DISK", None)
    if env:
        e.update(env)
    r = subprocess.run([str(exe)] + (extra_args or []), capture_output=True, timeout=90, cwd=str(cwd) if cwd else None, env=e)
    out = r.stdout.decode("utf-8", "replace")
    err = r.stderr.decode("utf-8", "replace")
    ok = check(r.returncode, out, err) if check else r.returncode == 0
    print(f"[{'PASS' if ok else 'FAIL'}] {name} rc={r.returncode}")
    if not ok:
        print("---- stdout ----\n" + out[-3000:])
        print("---- stderr ----\n" + err[-3000:])
        raise SystemExit(1)


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    OUT.mkdir(parents=True, exist_ok=True)

    run("hello", check=lambda rc, out, err: rc == 0 and "hello from pycker!" in out and "1+1 = 2" in out)
    run("t_stdlib", check=lambda rc, out, err: rc == 0 and "all core stdlib checks passed" in out)
    run("t_threads", check=lambda rc, out, err: rc == 0 and "ALL THREAD TESTS PASSED" in out)
    run("t_native", check=lambda rc, out, err: rc == 0 and "ALL NATIVE TESTS PASSED" in out)

    # argv / unicode args
    def chk_args(rc, out, err):
        lines = out.splitlines()
        argv = json.loads(lines[1])
        return rc == 0 and argv[1:] == ["hello", "中文 参数", "--flag"] and argv[0].endswith("t_args.exe")
    import json
    run("t_args", ["hello", "\u4e2d\u6587 \u53c2\u6570", "--flag"], chk_args)

    # error handling / exit codes
    run("t_nodisk", ["ok"], check=lambda rc, out, err: rc == 0 and "no files were created next to the exe or in TEMP" in out)
    run("t_nodisk", ["raise"], check=lambda rc, out, err: rc == 1 and "ValueError: boom from memory" in err and "Traceback (most recent call last)" in err)
    run("t_nodisk", ["exit"], check=lambda rc, out, err: rc == 7)
    run("t_nodisk", ["kbd"], check=lambda rc, out, err: rc != 0 and "KeyboardInterrupt" in err)

    # isolated location: copy the exe plus script into a fresh directory, run from
    # another cwd with TEMP/TMP pointing to an empty directory: nothing may appear.
    with tempfile.TemporaryDirectory(prefix="pycker_iso_") as td:
        td = Path(td)
        edir = td / "app"; tmpdir = td / "tmp"; work = td / "work"
        for d in (edir, tmpdir, work):
            d.mkdir()
        exe = edir / "t_nodisk.exe"
        shutil.copy2(OUT / "t_nodisk.exe", exe)
        shutil.copy2(ROOT / "tests" / "t_nodisk.py", edir / "t_nodisk.py")  # __file__ now exists; use a copy without .py
        (edir / "t_nodisk.py").unlink()
        env = {"TEMP": str(tmpdir), "TMP": str(tmpdir)}
        r = subprocess.run([str(exe), "ok"], capture_output=True, timeout=90, cwd=str(work), env={**os.environ, **env})
        out = r.stdout.decode("utf-8", "replace"); err = r.stderr.decode("utf-8", "replace")
        leftovers = sorted(p.name for p in list(edir.iterdir()) + list(tmpdir.iterdir()) + list(work.iterdir()))
        ok = r.returncode == 0 and leftovers == ["t_nodisk.exe"]
        print(f"[{'PASS' if ok else 'FAIL'}] isolated run (no files written, self-contained)")
        if not ok:
            print("rc:", r.returncode, "leftovers:", leftovers)
            print(out[-2000:]); print(err[-2000:])
            return 1

    # trimmed build (--trim): static stdlib closure + pyd/native selection
    tex = OUT / "t_threads_trim.exe"
    r = subprocess.run([PY, str(BUILDER), "build", str(ROOT / "tests" / "t_threads.py"), "-o", str(tex), "--trim"],
                       capture_output=True, text=True, env={**os.environ})
    if r.returncode != 0:
        print(r.stdout, r.stderr); return 1
    r = subprocess.run([str(tex)], capture_output=True, timeout=90)
    out = r.stdout.decode("utf-8", "replace")
    ok = r.returncode == 0 and "ALL THREAD TESTS PASSED" in out
    print(f"[{'PASS' if ok else 'FAIL'}] t_threads --trim rc={r.returncode} ({tex.stat().st_size / 1048576:.2f} MiB)")
    if not ok:
        print(out[-2000:]); print(r.stderr.decode("utf-8", "replace")[-2000:]); return 1

    # multi-file pure-Python applications
    def build_extra(script: Path, exe: Path, extra: list[str]) -> None:
        r = subprocess.run([PY, str(BUILDER), "build", str(script), "-o", str(exe), *extra],
                           capture_output=True, text=True, env={**os.environ})
        if r.returncode != 0:
            print(r.stdout, r.stderr)
            raise SystemExit(f"build failed: {script}")

    def check_exe(exe: Path, expect: str) -> bool:
        r = subprocess.run([str(exe)], capture_output=True, timeout=90)
        out = r.stdout.decode("utf-8", "replace")
        ok_ = r.returncode == 0 and expect in out
        if not ok_:
            print("rc:", r.returncode)
            print(out[-2000:])
            print(r.stderr.decode("utf-8", "replace")[-2000:])
        return ok_

    mex = OUT / "t_multi_app.exe"
    build_extra(ROOT / "tests" / "multi_app" / "main.py", mex, [])
    ok = check_exe(mex, "multi ok: util-ok 42 helper-7 7")
    print(f"[{'PASS' if ok else 'FAIL'}] multi_app (default root)")
    if not ok:
        return 1

    mtex = OUT / "t_multi_app_trim.exe"
    build_extra(ROOT / "tests" / "multi_app" / "main.py", mtex, ["--trim"])
    ok = check_exe(mtex, "multi ok: util-ok 42 helper-7 7")
    print(f"[{'PASS' if ok else 'FAIL'}] multi_app --trim")
    if not ok:
        return 1

    rex = OUT / "t_multi_root.exe"
    build_extra(ROOT / "tests" / "multi_root" / "myapp" / "main.py", rex,
                ["--root-path", str(ROOT / "tests" / "multi_root")])
    ok = check_exe(rex, "rootpath ok: rootpkg util-ok")
    print(f"[{'PASS' if ok else 'FAIL'}] multi_root --root-path")
    if not ok:
        return 1

    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
