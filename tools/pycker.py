#!/usr/bin/env python3
"""pycker builder - packs a Python script + the embedded CPython runtime into a
single self-contained Windows x64 EXE whose stub loads everything from memory.

Build pipeline (the "incbin / COFF object" way, no PE header surgery):
    1. collect runtime files + user script -> inner pack container ("PYCK" v1)
    2. zstd-compress it as one frame, prefix a 48-byte outer header ("PZCK" v2)
    3. write the payload bytes to build/obj/payload/pyck.bin, generate a tiny
       assembly file that .incbin's it into a `.pyck` section with link-time
       symbols g_pyck_start / g_pyck_end, assemble to a COFF object
    4. link stub objects + vendored zstd objects + that payload object into the
       final EXE. The linker lays out and sizes the `.pyck` section; the stub
       refers to the payload through the symbols, so it keeps working even if a
       PE rewriter (e.g. UPX) later replaces the section table / names.

Outer container header (48 bytes, little endian, only when compressed/outer):
    magic "PZCK" | u32 version=2 | u32 codec | u32 flags
    u64 raw_size | u64 comp_size | u64 rsv[2]
codec 0 = raw inner pack, 1 = zstd frame. `--no-compress` embeds the inner
"PYCK" container directly (stub treats it as legacy).

Inner pack container (uncompressed, linear scan in pack.c):
    header:  b'PYCK' | u32 version=1 | u32 flags | u32 count | 16 zero bytes
    entry :  u32 kind | u32 flags | u32 name_len | u32 reserved | u64 size
             name (name_len bytes) | data (size bytes)
"""
from __future__ import annotations

import argparse
import dis
import hashlib
import marshal
import os
import shutil
import struct
import subprocess
import sys
import time
import types
import zipfile
from pathlib import Path

# Never try to write __pycache__ next to the builder: the install directory may
# be read-only (e.g. C:\Program Files\Pycker).
sys.dont_write_bytecode = True

# The portable interpreter (python\python.exe) ships a python314._pth file,
# which disables the "script directory goes on sys.path" rule. Add our own
# directory explicitly so sibling modules (pycker_res) import under both the
# embeddable runtime and a regular Python installation.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from pycker_res import (
    CODEPAGE_UNICODE, LANG_EN_US, RT_GROUP_ICON, RT_ICON, RT_MANIFEST, RT_VERSION,
    ResourceError, ResourceFile, build_version_info, extract_icon_images,
    images_to_group, load_icon_images, make_manifest, parse_version, read_manifest,
    read_version_info,
)

ROOT = Path(__file__).resolve().parent.parent
# Portable embeddable CPython runtime (extracted from python-3.14.11-embed-amd64.zip
# into the repo's "python" directory). This is also the interpreter that should
# run this builder via pycker.bat, so no system Python installation is needed.
EMBED_DIR = ROOT / "python"
STDLIB_ZIP = EMBED_DIR / "python314.zip"
RUNTIME_PY = (3, 14)


def _writable_dir(path: Path) -> bool:
    """True when files can really be created in `path` (directory ACLs, not
    just the read-only attribute, count on Windows)."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / f".pycker-write-test-{os.getpid()}"
        probe.write_bytes(b"")
        probe.unlink()
        return True
    except OSError:
        return False


def _pick_build_dir() -> Path:
    """Writable directory for intermediates (stub objects, payload, resources).

    1. PYCKER_BUILD_DIR when set (relative paths resolve against the cwd);
    2. <install>/build when writable (development checkout);
    3. %LOCALAPPDATA%/Pycker/build-<hash of install dir>, so an install in a
       read-only location such as C:\\Program Files still builds.

    Final outputs (-o) always go where the user asked; they are never placed
    here."""
    env = os.environ.get("PYCKER_BUILD_DIR")
    if env:
        p = Path(env).expanduser()
        p = (p if p.is_absolute() else Path.cwd() / p).resolve()
        if not _writable_dir(p):
            raise SystemExit(f"PYCKER_BUILD_DIR is not a writable directory: {p}")
        return p
    local = ROOT / "build"
    if _writable_dir(local):
        return local
    tag = hashlib.sha1(str(ROOT).lower().encode("utf-8")).hexdigest()[:8]
    base = os.environ.get("LOCALAPPDATA")
    cache = (Path(base) if base else Path.home() / "AppData" / "Local") / "Pycker" / f"build-{tag}"
    if not _writable_dir(cache):
        raise SystemExit(
            f"cannot write build intermediates: {local} is not writable and neither is {cache};\n"
            "set PYCKER_BUILD_DIR to a writable directory")
    return cache


BUILD_DIR = _pick_build_dir()
OBJ_DIR = BUILD_DIR / "obj"
PAYLOAD_DIR = OBJ_DIR / "payload"
STUB_EXE = BUILD_DIR / "pycker_stub.exe"
STUB_SRC_DIR = ROOT / "src" / "stub"
STUB_SOURCES = ["main.c", "mm.c", "pack.c", "pyhost.c"]
PY_INCLUDE = ROOT / "vendor" / "cpython314" / "include"
ZSTD_DIR = ROOT / "vendor" / "zstd"
ZSTD_SOURCES = [
    "lib/common/debug.c",
    "lib/common/entropy_common.c",
    "lib/common/error_private.c",
    "lib/common/fse_decompress.c",
    "lib/common/xxhash.c",
    "lib/common/zstd_common.c",
    "lib/decompress/huf_decompress.c",
    "lib/decompress/zstd_ddict.c",
    "lib/decompress/zstd_decompress.c",
    "lib/decompress/zstd_decompress_block.c",
]
DEFAULT_ZSTD_LEVEL = 10
PAYLOAD_ALIGN = 16

KIND_CORE, KIND_NATIVE, KIND_PYD, KIND_PYC, KIND_APP, KIND_APP_MOD = 1, 2, 3, 4, 5, 6
ENTRY_IS_PKG = 1

# vcruntime140 first: python314.dll and vcruntime140_1.dll import it.
CORE_DLLS = ["vcruntime140.dll", "vcruntime140_1.dll", "python314.dll"]
NATIVE_DLLS = ["libffi-8.dll", "libcrypto-3.dll", "libssl-3.dll", "sqlite3.dll"]
# Not packed: python.exe / pythonw.exe (host is our stub), python3.dll (unused),
# libtommath.dll (not imported by anything in this distribution).


def log(msg: str) -> None:
    print(f"[pycker] {msg}", flush=True)


def find_gcc() -> str:
    """Locate gcc through environment configuration only (no hard-coded paths):

    1. PYCKER_GCC, when set, must point to an existing gcc.exe (it wins, so a
       wrong value is an error rather than a silent fallback);
    2. otherwise `gcc` is looked up on PATH, where MinGW-w64 installers put it."""
    env = os.environ.get("PYCKER_GCC")
    if env:
        p = Path(env).expanduser()
        if not p.is_file():
            raise SystemExit(f"PYCKER_GCC does not point to an existing file: {env}")
        return str(p.resolve())
    found = shutil.which("gcc")
    if found:
        return str(Path(found).resolve())
    raise SystemExit(
        "gcc not found: add your mingw-w64 bin directory to PATH, or set PYCKER_GCC "
        "to the full path of gcc.exe, e.g.\n"
        r"  set PYCKER_GCC=C:\mingw64\bin\gcc.exe")


def _newest(paths) -> float:
    return max((p.stat().st_mtime for p in paths), default=0.0)


def _run(cmd: list[str], what: str) -> None:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        raise SystemExit(f"{what} failed")


def _compile_obj(gcc: str, src: Path, obj: Path, flags: list[str], dep_files: list[Path], force: bool) -> None:
    obj.parent.mkdir(parents=True, exist_ok=True)
    newest = _newest([src, *dep_files])
    if not force and obj.exists() and obj.stat().st_mtime >= newest:
        return
    _run([gcc, *flags, "-c", str(src), "-o", str(obj)], f"compile {src.name}")


def compile_stub_objects(force: bool = False) -> list[Path]:
    """Compile/incrementally reuse stub + zstd decoder objects."""
    gcc = find_gcc()
    if force:
        for d in (OBJ_DIR / "stub", OBJ_DIR / "zstd"):
            if d.exists():
                for f in d.glob("*.o"):
                    f.unlink()

    stub_headers = list(STUB_SRC_DIR.glob("*.h"))
    zstd_headers = list(ZSTD_DIR.glob("lib/**/*.h"))
    zstd_includes = [f"-I{ZSTD_DIR / 'lib'}", f"-I{ZSTD_DIR / 'lib' / 'common'}", f"-I{ZSTD_DIR / 'lib' / 'decompress'}"]

    stub_flags = [
        "-O2", "-DNDEBUG", "-Wall", "-Wextra",
        "-Wno-unused-parameter", "-Wno-cast-function-type", "-Wno-unused-function", "-Wno-stringop-truncation",
        f"-I{PY_INCLUDE}", f"-I{STUB_SRC_DIR}", *zstd_includes,
    ]
    zstd_flags = ["-O2", "-DNDEBUG", "-DZSTD_LEGACY_SUPPORT=0", "-DZSTD_MULTITHREAD=0",
                  "-DZSTD_DISABLE_ASM=1", *zstd_includes]

    log("building stub objects (incremental)")
    objs: list[Path] = []
    for name in STUB_SOURCES:
        src = STUB_SRC_DIR / name
        obj = OBJ_DIR / "stub" / (Path(name).stem + ".o")
        _compile_obj(gcc, src, obj, stub_flags, stub_headers, force)
        objs.append(obj)
    for name in ZSTD_SOURCES:
        src = ZSTD_DIR / name
        obj = OBJ_DIR / "zstd" / (Path(name).stem + ".o")
        _compile_obj(gcc, src, obj, zstd_flags, zstd_headers, force)
        objs.append(obj)
    return objs


def build_payload_object(payload: bytes, tag: str = "pyck", force: bool = False) -> Path:
    """Write payload to <tag>.bin, generate an .incbin assembly file, assemble it."""
    gcc = find_gcc()
    PAYLOAD_DIR.mkdir(parents=True, exist_ok=True)
    bin_path = PAYLOAD_DIR / f"{tag}.bin"
    asm_path = PAYLOAD_DIR / f"{tag}.S"
    obj_path = PAYLOAD_DIR / f"{tag}.o"

    bin_changed = force or not bin_path.exists() or bin_path.read_bytes() != payload
    if bin_changed:
        bin_path.write_bytes(payload)

    asm_text = (
        '/* generated by tools/pycker.py - do not edit */\n'
        '    .section .pyck,"dr"\n'
        f'    .balign {PAYLOAD_ALIGN}\n'
        '    .globl g_pyck_start\n'
        'g_pyck_start:\n'
        f'    .incbin "{bin_path.name}"\n'
        '    .globl g_pyck_end\n'
        'g_pyck_end:\n'
        '    .text\n'
    )
    asm_changed = force or not asm_path.exists() or asm_path.read_text(encoding="ascii") != asm_text
    if asm_changed:
        asm_path.write_text(asm_text, encoding="ascii")

    if force or bin_changed or asm_changed or not obj_path.exists() or obj_path.stat().st_mtime < bin_path.stat().st_mtime:
        # .incbin resolves relative to the assembler's include path (-I)
        _run([gcc, "-c", f"-I{PAYLOAD_DIR}", str(asm_path), "-o", str(obj_path)], f"assemble {asm_path.name}")
    return obj_path


def find_windres() -> str:
    """windres from PYCKER_WINDRES, or the windres.exe next to the gcc in use
    (binutils ships with the same mingw-w64 toolchain), or from PATH."""
    env = os.environ.get("PYCKER_WINDRES")
    if env:
        p = Path(env).expanduser()
        if not p.is_file():
            raise SystemExit(f"PYCKER_WINDRES does not point to an existing file: {env}")
        return str(p.resolve())
    cand = Path(find_gcc()).with_name("windres.exe")
    if cand.is_file():
        return str(cand)
    found = shutil.which("windres")
    if found:
        return str(Path(found).resolve())
    raise SystemExit(
        f"windres.exe not found next to gcc ({cand}) and not on PATH;\n"
        "install binutils with your toolchain or set PYCKER_WINDRES to windres.exe")


def res_to_coff(res_data: bytes) -> Path:
    """Turn our binary .res into a COFF object with a .rsrc section.

    windres is used only as a binary .res -> COFF format converter (-J res),
    never as an .rc parser: unicode strings generated by pycker_res pass
    through byte for byte and no rc.exe / SDK is needed."""
    d = OBJ_DIR / "res"
    d.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(res_data).hexdigest()[:12]
    res_path = d / f"res-{digest}.res"
    obj_path = d / f"res-{digest}.o"
    if not res_path.exists() or res_path.read_bytes() != res_data:
        res_path.write_bytes(res_data)
    if not obj_path.exists() or obj_path.stat().st_mtime < res_path.stat().st_mtime:
        _run([find_windres(), "-J", "res", "-O", "coff", str(res_path), "-o", str(obj_path)],
             f"convert {res_path.name} to COFF")
    return obj_path


# CLI flag -> VERSIONINFO StringFileInfo key
VERSION_FIELDS = {
    "company": "CompanyName",
    "product": "ProductName",
    "description": "FileDescription",
    "copyright": "LegalCopyright",
    "comments": "Comments",
    "internal_name": "InternalName",
    "original_filename": "OriginalFilename",
}


def _manifest_identity(stem: str) -> str:
    safe = "".join(c if (c.isascii() and (c.isalnum() or c in "._-")) else "_" for c in stem) or "App"
    if safe[0].isdigit():
        safe = "App" + safe
    return "Pycker." + safe


def build_resource_blob(args, out: Path) -> bytes | None:
    """Build the binary .res for --icon / version fields / manifest / --clone.
    Returns None when no resource was requested. Raises ResourceError on bad input."""
    icon_images = None
    version = None      # dict: file_version, product_version, strings, lang, codepage
    manifest = None

    if args.clone:
        src = Path(args.clone).expanduser().resolve()
        if not src.is_file():
            raise ResourceError(f"--clone: file not found: {args.clone}")
        version = read_version_info(src)
        icon_images = extract_icon_images(src)
        manifest = read_manifest(src)
        if version:
            log(f"clone: version info from {src.name} ({version['block']}, {len(version['strings'])} field(s))")
        if icon_images:
            log(f"clone: icon from {src.name} ({len(icon_images)} image(s))")
        if manifest:
            log(f"clone: manifest from {src.name} ({len(manifest)} bytes)")

    if args.icon is not None:
        icon_images = load_icon_images(Path(args.icon).expanduser().resolve())
        log(f"icon: {args.icon} ({len(icon_images)} image(s))")

    if args.manifest is not None and (args.uac is not None or args.require_admin):
        raise ResourceError("--manifest cannot be combined with --uac/--require-admin (a manifest is already given)")
    if args.require_admin and args.uac not in (None, "requireAdministrator"):
        raise ResourceError(f"--require-admin conflicts with --uac {args.uac}")
    if args.manifest is not None:
        mp = Path(args.manifest).expanduser().resolve()
        if not mp.is_file():
            raise ResourceError(f"--manifest: file not found: {args.manifest}")
        manifest = mp.read_bytes()
        if not manifest.strip():
            raise ResourceError(f"--manifest: {mp} is empty")
        log(f"manifest: {mp.name} ({len(manifest)} bytes)")
    elif args.uac is not None or args.require_admin:
        level = "requireAdministrator" if args.require_admin else args.uac
        manifest = make_manifest(level, _manifest_identity(out.stem))
        log(f"manifest: generated (requestedExecutionLevel={level})")

    explicit_overrides = {k: getattr(args, k) for k in VERSION_FIELDS if getattr(args, k) is not None}
    has_version_flags = bool(explicit_overrides or args.file_version is not None or args.product_version is not None)
    if version is None and has_version_flags:
        # product version defaults to the file version when not given
        version = {"file_version": (1, 0, 0, 0), "product_version": None,
                   "strings": {}, "lang": LANG_EN_US, "codepage": CODEPAGE_UNICODE}

    version_bytes = None
    lang = LANG_EN_US
    if version is not None:
        strings = dict(version.get("strings") or {})
        for flag, vfield in VERSION_FIELDS.items():
            if getattr(args, flag) is not None:
                strings[vfield] = getattr(args, flag)
        fv = parse_version(args.file_version) if args.file_version is not None else (version.get("file_version") or (1, 0, 0, 0))
        pv = parse_version(args.product_version) if args.product_version is not None else (version.get("product_version") or fv)
        if args.file_version is not None or not strings.get("FileVersion"):
            strings["FileVersion"] = ".".join(str(n) for n in fv)
        if args.product_version is not None or not strings.get("ProductVersion"):
            strings["ProductVersion"] = ".".join(str(n) for n in pv)
        if not strings.get("OriginalFilename"):
            strings["OriginalFilename"] = out.name
        if not strings.get("InternalName"):
            strings["InternalName"] = Path(strings["OriginalFilename"]).stem or out.stem
        lang = int(version.get("lang", LANG_EN_US))
        codepage = int(version.get("codepage", CODEPAGE_UNICODE))
        version_bytes = build_version_info(fv, pv, strings, lang, codepage)
        log(f"version: {'.'.join(str(n) for n in fv)} / {'.'.join(str(n) for n in pv)}, "
            f"{sum(1 for v in strings.values() if v)} field(s), block {lang:04X}{codepage:04X}")

    res = ResourceFile()
    if icon_images:
        for i, img in enumerate(icon_images, start=1):
            res.add(RT_ICON, i, img[6])
        res.add(RT_GROUP_ICON, 1, images_to_group(icon_images))
    if version_bytes is not None:
        res.add(RT_VERSION, 1, version_bytes, lang=lang)
    if manifest is not None:
        res.add(RT_MANIFEST, 1, manifest)
    return res.to_bytes() if len(res) else None


def link_exe(objs: list[Path], out: Path, noconsole: bool = False) -> None:
    gcc = find_gcc()
    out.parent.mkdir(parents=True, exist_ok=True)
    extra = ["-Wl,--subsystem,windows"] if noconsole else []
    cmd = [gcc, "-s", "-municode", *[str(o) for o in objs], "-o", str(out),
           "-Wl,--dynamicbase,--nxcompat", *extra]
    # retry briefly: an exe from a just-finished test run may still be locked
    for attempt in range(10):
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            return
        last = r.stderr
        time.sleep(0.3)
    sys.stderr.write(last)
    raise SystemExit(f"link failed: {out}")


def prepare_embed() -> None:
    """Validate the portable runtime under <repo>/python."""
    required = [EMBED_DIR / "python314.dll", STDLIB_ZIP]
    missing = [str(p) for p in required if not p.is_file()]
    if missing:
        raise SystemExit(
            "portable runtime not found: " + ", ".join(missing) + "\n"
            f"extract the locked python-3.14.11-embed-amd64.zip into {EMBED_DIR}"
        )


def iter_stdlib_pyc():
    with zipfile.ZipFile(STDLIB_ZIP) as z:
        for info in z.infolist():
            name = info.filename
            if not name.endswith(".pyc") or info.is_dir():
                continue
            yield name, z.read(info)


# --- optional stdlib trimming ------------------------------------------
# Modules that the interpreter/bootstrap itself needs before user code runs,
# plus everything a traceback / warnings path may touch. Each seed is expanded
# transitively by static import analysis.
TRIM_SEEDS = [
    "abc", "codecs", "io", "os", "stat", "genericpath", "ntpath", "posixpath",
    "_collections_abc", "linecache", "traceback", "warnings", "weakref", "copyreg",
    "types", "enum", "functools", "operator", "keyword", "heapq", "collections",
    "contextlib", "reprlib", "tokenize", "token", "re", "importlib", "importlib.abc",
    "importlib.machinery", "importlib.util", "_colorize",
]

# Modules imported from C code (not visible in bytecode) when a given package is
# in use. _ctypes imports ctypes._layout when Structure subclasses are defined.
C_DYNAMIC_IMPORTS = {
    "ctypes": ("ctypes._layout",),
}


def pe_imports(path: Path) -> list[str]:
    """Names of DLLs a PE32/PE32+ file imports (best effort, stdlib only)."""
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    e = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e:e + 4] != b"PE\0\0":
        return []
    coff = e + 4
    nsec = struct.unpack_from("<H", data, coff + 2)[0]
    optsz = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", data, opt)[0]
    ddir = opt + (112 if magic == 0x20B else 96)
    imp_rva, imp_size = struct.unpack_from("<II", data, ddir + 8)  # entry 1 = import
    if not imp_rva or not imp_size:
        return []
    secs = []
    st = opt + optsz
    for i in range(nsec):
        vs, va, rs, rp = struct.unpack_from("<IIII", data, st + i * 40 + 8)
        secs.append((va, max(vs, rs), rp))

    def off(rva: int) -> int | None:
        for va, size, rp in secs:
            if va <= rva < va + size:
                return rva - va + rp
        return None

    names: list[str] = []
    o = off(imp_rva)
    while o is not None and o + 20 <= len(data):
        desc = struct.unpack_from("<IIIII", data, o)
        if desc[3] == 0:
            break
        no = off(desc[3])
        if no is None:
            break
        end = data.index(b"\0", no)
        names.append(data[no:end].decode("ascii", "replace"))
        o += 20
    return names


_IGNORED_OPS = {"EXTENDED_ARG", "CACHE", "NOT_TAKEN"}


def _is_import_guard(insns: list, idx: int) -> bool:
    """True if the conditional jump at insns[idx] is the test of an
    `if __name__ == "__main__":` or `if [typing.]TYPE_CHECKING:` guard."""
    j = idx - 1
    if j >= 0 and insns[j].opname == "TO_BOOL":
        j -= 1
    if j < 0:
        return False
    cur = insns[j]
    if cur.opname in ("LOAD_NAME", "LOAD_GLOBAL", "LOAD_FAST") and cur.argval == "TYPE_CHECKING":
        return True
    if cur.opname == "LOAD_ATTR" and cur.argval == "TYPE_CHECKING":
        return True
    if cur.opname == "COMPARE_OP" and j >= 2:
        a, b = insns[j - 2], insns[j - 1]
        has_name = any(
            x.opname in ("LOAD_NAME", "LOAD_GLOBAL", "LOAD_FAST") and x.argval == "__name__"
            for x in (a, b))
        has_main = any(x.opname == "LOAD_CONST" and x.argval == "__main__" for x in (a, b))
        return has_name and has_main
    return False


def _guard_ranges(insns: list) -> list[tuple[int, int]]:
    """Bytecode offset ranges (jump.offset, target) whose code never runs when
    the module is imported (the body of a __main__ / TYPE_CHECKING guard)."""
    ranges = []
    for idx, ins in enumerate(insns):
        if (ins.opname.startswith("POP_JUMP") and isinstance(ins.argval, int)
                and ins.argval > ins.offset and _is_import_guard(insns, idx)):
            ranges.append((ins.offset, ins.argval))
    return ranges


def _scan_imports(code: types.CodeType, mod: str, is_pkg: bool,
                  skip_guards: bool = True) -> tuple[set[tuple[str, bool]], set[tuple[str, bool]]]:
    """Static import scan of compiled bytecode (no execution).

    Returns (primary, secondary), each a set of (module_name, is_relative).
    primary holds resolved IMPORT_NAME targets; secondary holds the extra
    submodule candidates implied by `from x import y` (x.y).

    Handles `import a.b`, `from x import y, z` and relative imports. When
    skip_guards is True (stdlib / non-entry app modules), imports under
    `if __name__ == "__main__":` / `if TYPE_CHECKING:` are ignored because that
    code does not run on import; the entry script passes skip_guards=False."""
    primary: set[tuple[str, bool]] = set()
    secondary: set[tuple[str, bool]] = set()
    pkg = mod if is_pkg else mod.rpartition(".")[0]

    def collect(co: types.CodeType, inherited_skip: list[tuple[int, int]]) -> None:
        first = co.co_firstlineno
        if inherited_skip and any(lo <= first <= hi for lo, hi in inherited_skip):
            return
        insns = [i for i in dis.get_instructions(co) if i.opname not in _IGNORED_OPS]
        ranges = _guard_ranges(insns) if skip_guards else []
        child_skip = list(inherited_skip)
        if ranges:
            lines = []
            for ins in insns:
                if any(lo < ins.offset < hi for lo, hi in ranges):
                    pos = getattr(ins, "positions", None)
                    ln = getattr(pos, "lineno", None) if pos else None
                    if ln:
                        lines.append(ln)
            if lines:
                child_skip.append((min(lines), max(lines)))

        prev1 = prev2 = None
        for ins in insns:
            if ins.opname == "IMPORT_NAME" and not any(lo < ins.offset < hi for lo, hi in ranges):
                name = ins.argval if isinstance(ins.argval, str) else ""
                level = 0
                if (prev2 is not None and prev2.opname in ("LOAD_CONST", "LOAD_SMALL_INT")
                        and isinstance(prev2.argval, int) and not isinstance(prev2.argval, bool)):
                    level = prev2.argval
                fromlist = None
                if (prev1 is not None and prev1.opname == "LOAD_CONST"
                        and isinstance(prev1.argval, tuple)):
                    fromlist = prev1.argval
                if level:
                    base = pkg.split(".") if pkg else []
                    cut = level - 1
                    base = base[: len(base) - cut] if cut <= len(base) else []
                    parts = [p for p in base if p]
                    if name:
                        parts += name.split(".")
                    target = ".".join(parts)
                else:
                    target = name
                if target:
                    is_rel = level != 0
                    primary.add((target, is_rel))
                    if fromlist:
                        for item in fromlist:
                            if item and item != "*":
                                secondary.add((target + "." + item, is_rel))
            prev2, prev1 = prev1, ins

        for const in co.co_consts:
            if isinstance(const, types.CodeType):
                collect(const, child_skip)

    collect(code, [])
    return primary, secondary


def _imports_in_code(code: types.CodeType, mod: str, is_pkg: bool,
                     skip_guards: bool = True) -> set[str]:
    """Module names imported by compiled bytecode (static, no execution)."""
    primary, secondary = _scan_imports(code, mod, is_pkg, skip_guards)
    return {name for name, _ in primary} | {name for name, _ in secondary}


class _NamespacePackageError(Exception):
    pass


def _resolve_local_module(root: Path, modname: str) -> tuple[Path, bool] | None:
    """Resolve a dotted module name against the app root.

    Returns (source_path, is_package) or None. Namespace packages (a directory
    without __init__.py) raise _NamespacePackageError."""
    parts = modname.split(".")
    if not parts or any(not p or p in (".", "..") or "/" in p or "\\" in p for p in parts):
        return None
    cur = root
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        py = cur / (part + ".py")
        pkg_dir = cur / part
        init = pkg_dir / "__init__.py"
        if last:
            # matches CPython's FileFinder: a source file wins over a package
            if py.is_file():
                return py, False
            if init.is_file():
                return init, True
            if pkg_dir.is_dir():
                raise _NamespacePackageError(
                    f"namespace packages are not supported: '{modname}' resolves to directory "
                    f"{pkg_dir} without __init__.py (add __init__.py)")
            return None
        # intermediate part: only a package can be traversed
        if py.is_file():
            return None
        if init.is_file():
            cur = pkg_dir
            continue
        if pkg_dir.is_dir():
            raise _NamespacePackageError(
                f"namespace packages are not supported: '{modname}' resolves to directory "
                f"{pkg_dir} without __init__.py (add __init__.py)")
        return None
    return None


def _stdlib_module_index() -> dict[str, bool]:
    """module name -> is_pkg for the pyc files inside the pinned stdlib zip."""
    with zipfile.ZipFile(STDLIB_ZIP) as z:
        available: dict[str, bool] = {}
        for info in z.infolist():
            n = info.filename
            if not n.endswith(".pyc"):
                continue
            if n.endswith("/__init__.pyc"):
                available[n[: -len("/__init__.pyc")].replace("/", ".")] = True
            else:
                available[n[: -len(".pyc")].replace("/", ".")] = False
    return available


def collect_app_modules(script: Path, root: Path) -> tuple[list[tuple[str, bool, str, bytes]], list[str]]:
    """Discover local Python modules reachable from the entry script.

    Returns (modules, warnings). Each module is (name, is_pkg, relposix, blob)
    where blob is a fixed 16-byte header followed by marshal.dumps(code) so the
    existing in-memory pyc loader can execute it. Output is sorted by name and
    deterministic (no timestamps or absolute paths are embedded)."""
    try:
        entry_code = compile(script.read_bytes(), str(script), "exec", dont_inherit=True)
    except SyntaxError as e:
        raise SystemExit(f"cannot compile {script}: {e}")

    stdlib_avail = _stdlib_module_index()
    pyd_names = {p.stem for p in EMBED_DIR.glob("*.pyd")}
    builtin_names = set(sys.builtin_module_names)

    modules: dict[str, tuple[bool, str, bytes]] = {}
    pending: list[tuple[types.CodeType, str, bool, bool, str]] = [
        (entry_code, "__main__", False, False, script.name)]
    warnings: set[str] = set()

    def add_local(name: str, path: Path, is_pkg: bool) -> None:
        if name in modules:
            return
        rel = path.relative_to(root).as_posix()
        if "." not in name and (name in stdlib_avail or name in builtin_names or name in pyd_names):
            raise SystemExit(
                f"error: local module '{name}' shadows a standard library, built-in or bundled extension "
                f"module; rename {rel} (or move it under a package)")
        parent = name.rpartition(".")[0]
        if parent:
            try:
                pres = _resolve_local_module(root, parent)
            except _NamespacePackageError as e:
                raise SystemExit(f"error: {e}")
            if pres:
                add_local(parent, pres[0], pres[1])
        try:
            code = compile(path.read_bytes(), rel, "exec", dont_inherit=True)
        except SyntaxError as e:
            raise SystemExit(f"cannot compile local module {rel}: {e}")
        modules[name] = (is_pkg, rel, b"\0" * 16 + marshal.dumps(code))
        pending.append((code, name, is_pkg, True, rel))

    while pending:
        code, mod, is_pkg, skip_guards, origin = pending.pop(0)
        primary, secondary = _scan_imports(code, mod, is_pkg, skip_guards)
        for name, is_rel in sorted(primary):
            try:
                local = _resolve_local_module(root, name)
            except _NamespacePackageError as e:
                raise SystemExit(f"error: {e}")
            if local:
                add_local(name, local[0], local[1])
                continue
            if is_rel:
                raise SystemExit(
                    f"error: cannot resolve relative import '{name}' in {origin} "
                    f"under --root-path {root}")
            top = name.split(".")[0]
            try:
                top_local = _resolve_local_module(root, top)
            except _NamespacePackageError as e:
                raise SystemExit(f"error: {e}")
            if top_local is not None:
                looked = " / ".join(str(root / (name.replace(".", "/") + s))
                                    for s in (".py", "/__init__.py"))
                raise SystemExit(
                    f"error: local module '{name}' not found under --root-path {root} "
                    f"(imported by {origin}; looked for {looked})")
            if top in builtin_names or top in pyd_names or top in stdlib_avail:
                continue
            warnings.add(name)
        for name, is_rel in sorted(secondary):
            try:
                local = _resolve_local_module(root, name)
            except _NamespacePackageError:
                local = None
            if local:
                add_local(name, local[0], local[1])

    ordered = [(name, is_pkg, rel, blob)
               for name, (is_pkg, rel, blob) in sorted(modules.items())]
    return ordered, sorted(warnings)


def load_import_trace(path: Path) -> list[str]:
    """Read module names recorded by a run with PYCKER_TRACE_IMPORTS set
    (one module name per line; blank lines and '#' comments are ignored).
    Duplicates are removed, order is preserved."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise SystemExit(f"--imports: cannot read {path}: {e}")
    mods: list[str] = []
    seen: set[str] = set()
    for lineno, raw in enumerate(text.splitlines(), 1):
        name = raw.strip()
        if not name or name.startswith("#"):
            continue
        if not all(part.isidentifier() for part in name.split(".")):
            raise SystemExit(f"--imports: {path}:{lineno}: not a module name: {name!r}")
        if name not in seen:
            seen.add(name)
            mods.append(name)
    return mods


def compute_trim_set(script: Path, includes: list[str],
                     app_modules: list[tuple[str, bool, str, bytes]] | None = None,
                     trace_modules: list[str] | None = None
                     ) -> tuple[set[str], set[str]]:
    """Closure of stdlib modules statically imported by the script (+ seeds).

    Dependencies come from the bytecode of the pyc files inside the pinned
    runtime zip, so no external CPython source tree is needed and the analysis
    always matches the runtime being shipped.
    `trace_modules` are names observed by a PYCKER_TRACE_IMPORTS run; they seed
    the closure just like --include, which covers imports the static scan
    cannot see (C-level imports, importlib.import_module, ...).
    Returns (kept zip entries, module names seen in the closure)."""
    try:
        script_code = compile(script.read_bytes(), str(script), "exec", dont_inherit=True)
    except SyntaxError as e:
        raise SystemExit(f"cannot compile {script}: {e}")

    with zipfile.ZipFile(STDLIB_ZIP) as z:
        available: dict[str, bool] = {}   # module name -> is_pkg
        for info in z.infolist():
            n = info.filename
            if not n.endswith(".pyc"):
                continue
            if n.endswith("/__init__.pyc"):
                available[n[: -len("/__init__.pyc")].replace("/", ".")] = True
            else:
                available[n[: -len(".pyc")].replace("/", ".")] = False

        def pyc_entry(mod: str) -> str:
            return mod.replace(".", "/") + ("/__init__.pyc" if available[mod] else ".pyc")

        def load_code(mod: str) -> types.CodeType:
            data = z.read(pyc_entry(mod))
            if len(data) < 17:
                raise ValueError("truncated pyc")
            return marshal.loads(data[16:])

        todo = list(TRIM_SEEDS) + [m for m in includes if m] + [m for m in trace_modules or () if m]
        todo += _imports_in_code(script_code, "__main__", False, skip_guards=False)
        for mod_name, is_pkg, _rel, blob in app_modules or ():
            todo += _imports_in_code(marshal.loads(blob[16:]), mod_name, is_pkg, skip_guards=True)
        # every encodings module is kept, so also pull their dependencies
        # (encodings.idna -> stringprep -> unicodedata, ...)
        todo += [m for m in available if m == "encodings" or m.startswith("encodings.")]

        seen: set[str] = set()
        while todo:
            mod = todo.pop()
            if not mod or mod in seen:
                continue
            seen.add(mod)
            if mod not in available:
                continue
            parent = mod.rpartition(".")[0]
            if parent:
                todo.append(parent)
            top = mod.split(".")[0]
            todo.extend(C_DYNAMIC_IMPORTS.get(top, ()))
            try:
                code = load_code(mod)
            except Exception as e:  # corrupt / unsupported pyc
                raise SystemExit(f"--trim: cannot read pyc for {mod}: {e}")
            todo.extend(_imports_in_code(code, mod, available[mod]))

        # keep every codec: encodings modules are imported dynamically by name
        keep: set[str] = {i.filename for i in z.infolist() if i.filename.startswith("encodings/")}

    for mod in seen:
        if mod not in available:
            continue
        keep.add(pyc_entry(mod))
    return keep, seen


def select_runtime(seen_modules: set[str] | None) -> tuple[list[Path], list[Path]]:
    """Pick the pyd files and native DLLs needed by the module closure.

    A pyd is kept when its module name (file stem) is imported somewhere in the
    closure; native DLLs are pulled in transitively from the import tables of
    everything that is kept. seen_modules=None keeps everything."""
    all_pyd = sorted(EMBED_DIR.glob("*.pyd"))
    all_dll = sorted(EMBED_DIR.glob("*.dll"))
    core_names = {n.lower() for n in CORE_DLLS}

    if seen_modules is None:
        pyds = all_pyd
    else:
        pyds = [p for p in all_pyd if p.stem in seen_modules]
    # native DLLs: transitive closure of the import tables of what we keep
    # (drops unused ones such as python3.dll / libtommath.dll in full mode too)
    candidates = {p.name.lower(): p for p in all_dll if p.name.lower() not in core_names}
    needed: set[str] = set()
    pending = [EMBED_DIR / n for n in CORE_DLLS] + pyds
    while pending:
        f = pending.pop()
        for dep in pe_imports(f):
            key = dep.lower()
            if key in candidates and key not in needed:
                needed.add(key)
                pending.append(candidates[key])
    natives = [candidates[k] for k in sorted(needed)]
    return pyds, natives


def build_pack(script: Path, trim: bool = False, includes: list[str] | None = None,
               root: Path | None = None, trace_modules: list[str] | None = None) -> bytes:
    entries: list[tuple[int, int, str, bytes]] = []
    root = (root or script.parent).resolve()
    app_modules, warnings = collect_app_modules(script, root)
    for w in warnings:
        log(f"warning: unresolved import: {w} (not in app root, stdlib, builtins or bundled pyd)")
    if app_modules:
        log(f"app: {len(app_modules)} local module(s) from {root}: "
            f"{', '.join(m[0] for m in app_modules)}")

    keep = None
    seen = None
    if trim:
        keep, seen = compute_trim_set(script, includes or [], app_modules, trace_modules)
    pyds, natives = select_runtime(seen)

    for name in CORE_DLLS:
        entries.append((KIND_CORE, 0, name, (EMBED_DIR / name).read_bytes()))
    for dll in natives:
        entries.append((KIND_NATIVE, 0, dll.name, dll.read_bytes()))
    for pyd in pyds:
        entries.append((KIND_PYD, 0, pyd.name, pyd.read_bytes()))
    if trim:
        log(f"runtime: {len(pyds)}/{len(list(EMBED_DIR.glob('*.pyd')))} pyd, "
            f"{len(natives)} native dll ({', '.join(d.name for d in natives) or 'none'}), "
            f"pyd: {', '.join(p.name for p in pyds) or 'none'}")

    entries.append((KIND_APP, 0, script.name, script.read_bytes()))
    for mod_name, is_pkg, _rel, blob in app_modules:
        ent_name = mod_name.replace(".", "/") + ("/__init__.pyc" if is_pkg else ".pyc")
        entries.append((KIND_APP_MOD, ENTRY_IS_PKG if is_pkg else 0, ent_name, blob))

    pyc_count = 0
    for name, data in iter_stdlib_pyc():
        if keep is not None and name not in keep:
            continue
        is_pkg = name.endswith("/__init__.pyc")
        entries.append((KIND_PYC, ENTRY_IS_PKG if is_pkg else 0, name, data))
        pyc_count += 1

    out = bytearray()
    out += struct.pack("<4sIII", b"PYCK", 1, 0, len(entries)) + b"\0" * 16
    for kind, flags, name, data in entries:
        nb = name.encode("utf-8")
        if len(nb) > 255:
            raise SystemExit(f"entry name too long: {name}")
        out += struct.pack("<IIIIQ", kind, flags, len(nb), 0, len(data))
        out += nb
        out += data
    log(f"pack: {len(entries)} entries ({pyc_count} stdlib pyc, {len(app_modules)} app pyc), "
        f"{len(out) / 1048576:.2f} MiB")
    return bytes(out)


def make_container(inner: bytes, level: int | None) -> bytes:
    """Wrap the inner pack into the payload (zstd frame unless level is None)."""
    if level is None:
        log("compression disabled: raw inner pack as payload")
        return inner
    try:
        from compression import zstd  # Python 3.14+ stdlib
    except ImportError:
        raise SystemExit("compression.zstd needs Python 3.14+ (run the builder with pycker.bat / "
                         "python\\python.exe) or pass --no-compress")
    frame = zstd.compress(inner, level=level)
    hdr = struct.pack("<4sIIIQQQQ", b"PZCK", 2, 1, 0, len(inner), len(frame), 0, 0)
    assert len(hdr) == 48
    log(f"zstd -{level}: {len(inner) / 1048576:.2f} MiB -> {len(frame) / 1048576:.2f} MiB "
        f"({len(frame) * 100 / len(inner):.1f}%)")
    return hdr + frame


def _announce_build_dir() -> None:
    if BUILD_DIR != ROOT / "build":
        log(f"build intermediates: {BUILD_DIR} (override with PYCKER_BUILD_DIR)")


def cmd_stub(args) -> int:
    _announce_build_dir()
    objs = compile_stub_objects(force=args.force)
    # bare stub: link a tiny placeholder so the g_pyck_* symbols resolve
    pobj = build_payload_object(b"\0" * 32, tag="placeholder", force=args.force)
    link_exe([*objs, pobj], STUB_EXE)
    log(f"stub ready: {STUB_EXE} ({STUB_EXE.stat().st_size} bytes)")
    return 0


def cmd_build(args) -> int:
    if sys.version_info[:2] != RUNTIME_PY:
        raise SystemExit(
            f"the builder must run under the portable Python {RUNTIME_PY[0]}.{RUNTIME_PY[1]} "
            f"(pycker.bat / python\\python.exe): code objects are marshalled for, and --trim parses, "
            f"the bundled runtime; current interpreter is "
            f"{sys.version_info[0]}.{sys.version_info[1]}"
        )
    script = Path(args.script).resolve()
    if not script.is_file():
        raise SystemExit(f"script not found: {script}")
    out = Path(args.output).resolve()
    if args.root_path is not None:
        root = Path(args.root_path).resolve()
        if not root.is_dir():
            raise SystemExit(
                f"--root-path expects a directory, got: {args.root_path}\n"
                "the entry script is specified positionally: pycker build <entry.py> -o <out.exe>")
    else:
        root = script.parent.resolve()
    _announce_build_dir()
    trace_modules: list[str] = []
    if args.imports is not None:
        if not args.trim:
            raise SystemExit("--imports requires --trim")
        imports_file = Path(args.imports).expanduser().resolve()
        if not imports_file.is_file():
            raise SystemExit(f"--imports: file not found: {imports_file}")
        trace_modules = load_import_trace(imports_file)
        log(f"import trace: {len(trace_modules)} module(s) seeded from {imports_file.name}")
    # validate + build resources first: bad resource input fails fast, before
    # the (comparatively slow) payload packing and compression
    try:
        res_bytes = build_resource_blob(args, out)
    except ResourceError as e:
        raise SystemExit(f"resources: {e}")
    prepare_embed()
    objs = compile_stub_objects(force=args.force_stub)
    inner = build_pack(script, trim=args.trim,
                       includes=[m.strip() for m in (args.include or "").split(",") if m.strip()],
                       root=root, trace_modules=trace_modules)
    level = None if args.no_compress else args.zstd_level
    payload = make_container(inner, level)
    pobj = build_payload_object(payload, tag="pyck")
    log(f"payload object: {pobj.relative_to(BUILD_DIR)} ({payload.__len__() / 1048576:.2f} MiB via .incbin)")
    link_objs = [*objs, pobj]
    if res_bytes is not None:
        res_obj = res_to_coff(res_bytes)
        link_objs.append(res_obj)
        log(f"resources: {len(res_bytes)} bytes .res -> {res_obj.name}")
    link_exe(link_objs, out, noconsole=args.noconsole)
    log(f"built {out} ({out.stat().st_size / 1048576:.2f} MiB)")
    return 0


def main() -> int:
    level_env = os.environ.get("PYCKER_ZSTD_LEVEL")
    default_level = int(level_env) if level_env else DEFAULT_ZSTD_LEVEL
    ap = argparse.ArgumentParser(prog="pycker")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("stub", help="build the bare C stub only")
    p1.add_argument("--force", action="store_true")
    p1.set_defaults(func=cmd_stub)
    p2 = sub.add_parser("build", help="pack a python script into an exe")
    p2.add_argument("script")
    p2.add_argument("-o", "--output", required=True)
    p2.add_argument("--force-stub", action="store_true")
    p2.add_argument("--zstd-level", type=int, default=default_level,
                    help=f"zstd compression level (default {default_level}; 1..22)")
    p2.add_argument("--no-compress", action="store_true", help="embed the raw inner pack (legacy path)")
    p2.add_argument("--trim", action="store_true",
                    help="keep only the stdlib modules statically reachable from the script (all codecs are kept)")
    p2.add_argument("--include", default="", help="comma separated extra stdlib modules to keep (with --trim)")
    p2.add_argument("--imports", default=None, metavar="FILE",
                    help="module names recorded by a PYCKER_TRACE_IMPORTS run, used as extra --trim seeds "
                         "(catches C-level and dynamic imports)")
    p2.add_argument("--root-path", default=None, metavar="DIR",
                    help="root directory used to resolve local Python modules (default: directory of the entry script)")
    p2.add_argument("--noconsole", action="store_true",
                    help="GUI subsystem: no console window (link with --subsystem,windows)")

    rg = p2.add_argument_group("resources (embedded in the PE .rsrc section)")
    rg.add_argument("--icon", metavar="ICO|EXE",
                    help="embed an icon: a .ico file, or an .exe/.dll whose default icon group is extracted")
    rg.add_argument("--manifest", metavar="FILE",
                    help="embed an application manifest (raw XML; RT_MANIFEST id 1)")
    rg.add_argument("--uac", choices=list(("asInvoker", "highestAvailable", "requireAdministrator")), metavar="LEVEL",
                    help="generate a manifest with requestedExecutionLevel LEVEL "
                         "(asInvoker | highestAvailable | requireAdministrator); includes Win7-11 compatibility "
                         "and PerMonitorV2 DPI awareness")
    rg.add_argument("--require-admin", action="store_true",
                    help="shorthand for --uac requireAdministrator (UAC elevation prompt)")
    rg.add_argument("--clone", metavar="PE",
                    help="copy VERSIONINFO, icon and manifest from an existing .exe/.dll "
                         "(explicit resource options override the cloned ones)")
    rg.add_argument("--file-version", metavar="A.B.C.D",
                    help="VERSIONINFO FILEVERSION and FileVersion string (default 1.0.0.0)")
    rg.add_argument("--product-version", metavar="A.B.C.D",
                    help="VERSIONINFO PRODUCTVERSION and ProductVersion string (default: file version)")
    rg.add_argument("--company", metavar="TEXT", help="VERSIONINFO CompanyName")
    rg.add_argument("--product", metavar="TEXT", help="VERSIONINFO ProductName")
    rg.add_argument("--description", metavar="TEXT", help="VERSIONINFO FileDescription")
    rg.add_argument("--copyright", metavar="TEXT", help="VERSIONINFO LegalCopyright")
    rg.add_argument("--comments", metavar="TEXT", help="VERSIONINFO Comments")
    rg.add_argument("--internal-name", metavar="TEXT", help="VERSIONINFO InternalName (default: the exe stem)")
    rg.add_argument("--original-filename", metavar="TEXT",
                    help="VERSIONINFO OriginalFilename (default: the output exe name)")
    p2.set_defaults(func=cmd_build)
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
