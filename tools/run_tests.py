#!/usr/bin/env python3
"""pycker end-to-end test runner.

Builds each tests/*.py into build/out/<name>.exe, runs it, and checks the exit
code / output. Set PYCKER_KEEP=1 to keep artifacts (they are kept anyway);
set PYCKER_SKIP_BUILD=1 to reuse existing exes.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# python\python.exe has a _pth file that disables adding the script directory
# to sys.path; make sibling tools modules (pycker_res) importable explicitly.
sys.path.insert(0, str(ROOT / "tools"))
OUT = ROOT / "build" / "out"
PY = sys.executable
BUILDER = ROOT / "tools" / "pycker.py"


def _test_icon_bytes() -> bytes:
    """A minimal valid 16x16 32bpp .ico (single BMP image, 22-byte header)."""
    bih = struct.pack("<IiiHHIIiiII", 40, 16, 32, 1, 32, 0, 0, 0, 0, 0, 0)
    pixels = bytes((0x20, 0x60, 0xC0, 0xFF)) * (16 * 16)
    img = bih + pixels + b"\0" * (16 * 4)
    return struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", 16, 16, 0, 0, 1, 32, len(img), 22) + img


def _win_version_info(exe: Path) -> dict:
    """Read VERSIONINFO back through the Windows API (version.dll)."""
    ver = ctypes.WinDLL("version", use_last_error=True)
    ver.GetFileVersionInfoSizeW.restype = wt.DWORD
    ver.GetFileVersionInfoSizeW.argtypes = [wt.LPCWSTR, ctypes.POINTER(wt.DWORD)]
    ver.GetFileVersionInfoW.restype = wt.BOOL
    ver.GetFileVersionInfoW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p]
    ver.VerQueryValueW.restype = wt.BOOL
    ver.VerQueryValueW.argtypes = [ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.UINT)]
    handle = wt.DWORD(0)
    size = ver.GetFileVersionInfoSizeW(str(exe), ctypes.byref(handle))
    if not size:
        return {}
    buf = ctypes.create_string_buffer(size)
    if not ver.GetFileVersionInfoW(str(exe), 0, size, buf):
        return {}
    def query(sub: str) -> bytes | None:
        ptr = ctypes.c_void_p(); n = wt.UINT()
        if not ver.VerQueryValueW(buf, sub, ctypes.byref(ptr), ctypes.byref(n)):
            return None
        return ctypes.string_at(ptr, n.value)
    def query_str(sub: str) -> str | None:
        ptr = ctypes.c_void_p(); n = wt.UINT()
        if not ver.VerQueryValueW(buf, sub, ctypes.byref(ptr), ctypes.byref(n)):
            return None
        return ctypes.wstring_at(ptr, max(0, n.value - 1))
    fixed_raw = query("\\") or b""
    fixed = struct.unpack_from("<13I", fixed_raw, 0) if len(fixed_raw) >= 52 else ()
    trans = query("\\VarFileInfo\\Translation") or b"\0" * 4
    lang, codepage = struct.unpack("<HH", trans[:4])
    block = f"{lang:04X}{codepage:04X}"
    strings = {}
    for key in ("CompanyName", "FileDescription", "FileVersion", "ProductName", "ProductVersion",
                "LegalCopyright", "Comments", "InternalName", "OriginalFilename"):
        strings[key] = query_str(f"\\StringFileInfo\\{block}\\{key}")
    return {"size": size, "fixed": fixed, "lang": lang, "codepage": codepage, "strings": strings}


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

    # --noconsole (GUI subsystem): SystemExit must propagate as an exit code,
    # never as a blocking message box
    nex = OUT / "t_nodisk_nc.exe"
    r = subprocess.run([PY, str(BUILDER), "build", str(ROOT / "tests" / "t_nodisk.py"), "-o", str(nex), "--noconsole"],
                       capture_output=True, text=True, env={**os.environ})
    if r.returncode != 0:
        print(r.stdout, r.stderr); return 1
    try:
        r = subprocess.run([str(nex), "exit"], capture_output=True, timeout=60)
        ok = r.returncode == 7
    except subprocess.TimeoutExpired:
        ok = False
    print(f"[{'PASS' if ok else 'FAIL'}] --noconsole SystemExit(7) -> 7")
    if not ok:
        return 1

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

    # runtime static-TLS DLL loads: keeping Python's TLS slots across ntdll's
    # vector rebuilds, for running and new threads
    tlsex = OUT / "t_tls.exe"
    build_extra(ROOT / "tests" / "t_tls.py", tlsex, ["--trim"])
    ok = check_exe(tlsex, "tls ok 4 [37, 37, 37, 37] [332833500]")
    print(f"[{'PASS' if ok else 'FAIL'}] static-TLS DLL loads + threads")
    if not ok:
        return 1

    # GUI subsystem + real window creation (loads msctf.dll / user32 lazily)
    guiex = OUT / "t_gui_hello.exe"
    build_extra(ROOT / "examples" / "gui_hello.py", guiex, ["--trim", "--noconsole"])
    try:
        r = subprocess.run([str(guiex), "--auto-close"], capture_output=True, timeout=30)
        ok = r.returncode == 0
    except subprocess.TimeoutExpired:
        ok = False
    print(f"[{'PASS' if ok else 'FAIL'}] gui_hello --noconsole (window + message loop)")
    if not ok:
        print("gui rc:", r.returncode if "r" in dir() else "timeout")
        return 1

    # runtime import tracing: an untrimmed build run with PYCKER_TRACE_IMPORTS=1
    # records the modules it really resolved; `--trim --imports <trace>` then
    # keeps imports the static scan cannot see (C-level and dynamic imports)
    tscript = ROOT / "tests" / "t_trace.py"
    full_trace_exe = OUT / "t_trace.exe"
    plain_trim_exe = OUT / "t_trace_plain.exe"
    traced_trim_exe = OUT / "t_trace_trim.exe"
    trace_file = OUT / "t_trace.imports.txt"
    trace_file.unlink(missing_ok=True)

    build_extra(tscript, plain_trim_exe, ["--trim"])
    r = subprocess.run([str(plain_trim_exe)], capture_output=True, timeout=90)
    gap = r.returncode != 0  # plain --trim must not work: those imports are invisible to it

    build_extra(tscript, full_trace_exe, [])
    trace_file.unlink(missing_ok=True)
    r = subprocess.run([str(full_trace_exe)], capture_output=True, timeout=90,
                       env={**os.environ, "PYCKER_TRACE_IMPORTS": "1"})
    recorded = set(trace_file.read_text(encoding="utf-8").split()) if trace_file.is_file() else set()
    ok_trace = r.returncode == 0 and {"_zoneinfo", "zoneinfo", "zoneinfo._common", "colorsys"} <= recorded

    build_extra(tscript, traced_trim_exe, ["--trim", "--imports", str(trace_file)])
    r = subprocess.run([str(traced_trim_exe)], capture_output=True, timeout=90)
    ok = (gap and ok_trace and r.returncode == 0 and b"trace ok" in r.stdout
          and traced_trim_exe.stat().st_size < full_trace_exe.stat().st_size)
    print(f"[{'PASS' if ok else 'FAIL'}] runtime import tracing + --trim --imports "
          f"({traced_trim_exe.stat().st_size / 1048576:.2f} MiB)")
    if not ok:
        print("gap:", gap, "trace ok:", ok_trace, "rc:", r.returncode)
        print(r.stdout.decode("utf-8", "replace")[-2000:]); print(r.stderr.decode("utf-8", "replace")[-2000:])
        return 1

    # resources: icon, VERSIONINFO, manifest, clone, UAC
    import pycker_res  # tools/ is sys.path[0]

    res_dir = OUT / "resdata"
    res_dir.mkdir(exist_ok=True)
    ico = _test_icon_bytes()
    ico_path = res_dir / "test.ico"
    ico_path.write_bytes(ico)
    icon_img = ico[22:]

    # A: .ico + full Unicode VERSIONINFO + generated asInvoker manifest (runs normally)
    a_exe = OUT / "t_res.exe"
    build_extra(ROOT / "examples" / "hello.py", a_exe, [
        "--trim", "--icon", str(ico_path),
        "--file-version", "3.2.1.0", "--product-version", "4.5.6.7",
        "--company", "Acme 测试 Ltd", "--product", "Pycker 演示", "--description", "演示程序 (R)",
        "--copyright", "© 2026 Acme", "--comments", "资源测试", "--uac", "asInvoker",
    ])
    vi = _win_version_info(a_exe)
    strings = vi.get("strings", {})
    fixed = vi.get("fixed", ())
    manifest_a = (pycker_res.read_manifest(a_exe) or b"").decode("utf-8", "replace")
    imgs_a = pycker_res.extract_icon_images(a_exe) or []
    try:
        root_el = ET.fromstring(manifest_a.encode("utf-8"))
        xml_ok = root_el.tag.endswith("assembly")
    except ET.ParseError:
        xml_ok = False
    r = subprocess.run([str(a_exe)], capture_output=True, timeout=90)
    ok = (
        r.returncode == 0 and b"hello from pycker!" in r.stdout
        and len(fixed) == 13 and fixed[0] == 0xFEEF04BD and fixed[8] == 0x00040004 and fixed[9] == 1
        and (fixed[2] >> 16, fixed[2] & 0xFFFF, fixed[3] >> 16, fixed[3] & 0xFFFF) == (3, 2, 1, 0)
        and (fixed[4] >> 16, fixed[4] & 0xFFFF, fixed[5] >> 16, fixed[5] & 0xFFFF) == (4, 5, 6, 7)
        and vi.get("lang") == 0x0409 and vi.get("codepage") == 1200
        and strings.get("CompanyName") == "Acme 测试 Ltd"
        and strings.get("ProductName") == "Pycker 演示"
        and strings.get("FileDescription") == "演示程序 (R)"
        and strings.get("LegalCopyright") == "© 2026 Acme"
        and strings.get("Comments") == "资源测试"
        and strings.get("FileVersion") == "3.2.1.0" and strings.get("ProductVersion") == "4.5.6.7"
        and strings.get("OriginalFilename") == "t_res.exe" and strings.get("InternalName") == "t_res"
        and len(imgs_a) == 1 and imgs_a[0][6] == icon_img
        and xml_ok and 'level="asInvoker"' in manifest_a and 'uiAccess="false"' in manifest_a
        and "PerMonitorV2" in manifest_a and "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" in manifest_a
    )
    print(f"[{'PASS' if ok else 'FAIL'}] resources: icon + Unicode VERSIONINFO + asInvoker manifest")
    if not ok:
        print("run rc:", r.returncode, "| fixed:", fixed, "| strings:", strings)
        print("manifest:", manifest_a[:300], "| icon images:", [(i[:6], len(i[6])) for i in imgs_a])
        print(r.stdout[-800:]); print(r.stderr[-800:])
        return 1

    # B: --require-admin + --noconsole (not launched: elevation would prompt)
    b_exe = OUT / "t_admin.exe"
    build_extra(ROOT / "tests" / "t_nodisk.py", b_exe, ["--trim", "--noconsole", "--require-admin"])
    manifest_b = (pycker_res.read_manifest(b_exe) or b"").decode("utf-8", "replace")
    pe = b_exe.read_bytes()
    subsystem = struct.unpack_from("<H", pe, struct.unpack_from("<I", pe, 0x3C)[0] + 24 + 68)[0]
    ok = ('level="requireAdministrator"' in manifest_b and 'uiAccess="false"' in manifest_b
          and 'processorArchitecture="amd64"' in manifest_b and subsystem == 2)
    print(f"[{'PASS' if ok else 'FAIL'}] resources: --require-admin manifest (--noconsole, subsystem={subsystem})")
    if not ok:
        print("manifest:", manifest_b[:400])
        return 1

    # C: --clone copies version + icon + manifest from an existing PE; explicit flags override
    c_exe = OUT / "t_clone.exe"
    build_extra(ROOT / "examples" / "hello.py", c_exe,
                ["--clone", str(a_exe), "--file-version", "9.9.9.9", "--company", "Other 公司"])
    vi_c = _win_version_info(c_exe)
    s_c = vi_c.get("strings", {})
    f_c = vi_c.get("fixed", ())
    manifest_c = (pycker_res.read_manifest(c_exe) or b"").decode("utf-8", "replace")
    imgs_c = pycker_res.extract_icon_images(c_exe) or []
    r = subprocess.run([str(c_exe)], capture_output=True, timeout=90)
    ok = (
        r.returncode == 0 and b"hello from pycker!" in r.stdout
        and len(f_c) == 13
        and (f_c[2] >> 16, f_c[2] & 0xFFFF, f_c[3] >> 16, f_c[3] & 0xFFFF) == (9, 9, 9, 9)
        and (f_c[4] >> 16, f_c[4] & 0xFFFF, f_c[5] >> 16, f_c[5] & 0xFFFF) == (4, 5, 6, 7)
        and s_c.get("FileVersion") == "9.9.9.9" and s_c.get("ProductVersion") == "4.5.6.7"
        and s_c.get("CompanyName") == "Other 公司" and s_c.get("ProductName") == "Pycker 演示"
        and s_c.get("LegalCopyright") == "© 2026 Acme"
        and s_c.get("OriginalFilename") == "t_res.exe" and s_c.get("InternalName") == "t_res"
        and len(imgs_c) == 1 and imgs_c[0][6] == icon_img
        and manifest_c == manifest_a
    )
    print(f"[{'PASS' if ok else 'FAIL'}] resources: --clone (version + icon + manifest, explicit overrides)")
    if not ok:
        print("run rc:", r.returncode, "| fixed:", f_c, "| strings:", s_c)
        print("manifest same:", manifest_c == manifest_a, "| icon images:", len(imgs_c))
        return 1

    # D: --icon <exe> extracts its default icon; --manifest <file> embeds raw XML as-is
    custom_text = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
        '<assemblyIdentity type="win32" name="Custom.App" version="1.0.0.0" processorArchitecture="amd64"/>'
        '<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>'
        '<requestedExecutionLevel level="highestAvailable" uiAccess="false"/>'
        '</requestedPrivileges></security></trustInfo></assembly>\n'
    )
    custom_path = res_dir / "custom.manifest"
    custom_path.write_text(custom_text, encoding="utf-8")
    d_exe = OUT / "t_iconexe.exe"
    build_extra(ROOT / "examples" / "hello.py", d_exe,
                ["--icon", str(a_exe), "--manifest", str(custom_path)])
    imgs_d = pycker_res.extract_icon_images(d_exe) or []
    man_d = pycker_res.read_manifest(d_exe)
    ok = (len(imgs_d) == 1 and imgs_d[0][6] == icon_img
          and man_d == custom_path.read_bytes()
          and _win_version_info(d_exe).get("size", 0) == 0)
    print(f"[{'PASS' if ok else 'FAIL'}] resources: --icon <exe> extraction + --manifest <file>")
    if not ok:
        print("icon images:", len(imgs_d), "| manifest equal:", man_d == custom_path.read_bytes())
        return 1

    # E: bad resource input is rejected before packing
    bad_cases = [
        (["--manifest", str(custom_path), "--uac", "asInvoker"], "--manifest + --uac"),
        (["--require-admin", "--uac", "asInvoker"], "--require-admin + --uac"),
        (["--file-version", "1.2.3.4.5"], "invalid version"),
        (["--file-version", "1.2.70000"], "version out of range"),
        (["--icon", str(res_dir / "missing.ico")], "missing icon"),
        (["--manifest", str(res_dir / "missing.manifest")], "missing manifest"),
    ]
    for extra, what in bad_cases:
        rr = subprocess.run([PY, str(BUILDER), "build", str(ROOT / "examples" / "hello.py"),
                             "-o", str(OUT / "t_bad.exe"), *extra], capture_output=True, text=True)
        if rr.returncode == 0:
            print(f"[FAIL] resources: bad input accepted ({what})")
            return 1
    print("[PASS] resources: invalid input rejected (manifest conflicts, bad version, missing files)")

    # paths: relative inputs/outputs resolve against the shell cwd, not the install dir
    with tempfile.TemporaryDirectory(prefix="pycker_cwd_") as td:
        td = Path(td)
        shutil.copy2(ROOT / "examples" / "hello.py", td / "app.py")
        (td / "app.ico").write_bytes(ico)
        r = subprocess.run([PY, str(BUILDER), "build", "app.py", "-o", r"out\sub\app.exe",
                            "--icon", "app.ico", "--file-version", "1.2.3", "--trim"],
                           cwd=str(td), capture_output=True, text=True)
        exe = td / "out" / "sub" / "app.exe"
        listed = sorted(p.name for p in td.iterdir())
        ok = (r.returncode == 0 and exe.is_file()
              and listed == ["app.ico", "app.py", "out"]
              and _win_version_info(exe).get("strings", {}).get("FileVersion") == "1.2.3.0"
              and len(pycker_res.extract_icon_images(exe) or []) == 1)
        if ok:
            rr = subprocess.run([str(exe)], cwd=str(td), capture_output=True, timeout=90)
            ok = rr.returncode == 0 and b"hello from pycker!" in rr.stdout
        print(f"[{'PASS' if ok else 'FAIL'}] paths: relative script/icon/output resolve against cwd")
        if not ok:
            print("rc:", r.returncode, "| listed:", listed)
            print(r.stdout[-1000:]); print(r.stderr[-1000:])
            return 1

    # PYCKER_BUILD_DIR: intermediates go there (relative to cwd), nowhere else
    with tempfile.TemporaryDirectory(prefix="pycker_bdir_") as td:
        td = Path(td)
        shutil.copy2(ROOT / "tests" / "t_nodisk.py", td / "app.py")
        r = subprocess.run([PY, str(BUILDER), "build", "app.py", "-o", r"out\app.exe", "--trim"],
                           cwd=str(td), capture_output=True, text=True,
                           env={**os.environ, "PYCKER_BUILD_DIR": "cache"})
        ok = (r.returncode == 0 and (td / "out" / "app.exe").is_file()
              and (td / "cache" / "obj" / "payload" / "pyck.o").is_file()
              and not (td / "build").exists())
        if ok:
            rr = subprocess.run([str(td / "out" / "app.exe"), "ok"], cwd=str(td), capture_output=True, timeout=90)
            ok = rr.returncode == 0 and b"no files were created" in rr.stdout
        print(f"[{'PASS' if ok else 'FAIL'}] paths: PYCKER_BUILD_DIR (relative) holds intermediates")
        if not ok:
            print("rc:", r.returncode, "| entries:", sorted(p.name for p in td.iterdir()))
            print(r.stdout[-1000:]); print(r.stderr[-1000:])
            return 1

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
