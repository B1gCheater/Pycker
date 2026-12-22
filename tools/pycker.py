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
import marshal
import os
import struct
import subprocess
import sys
import time
import types
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Portable embeddable CPython runtime (extracted from python-3.14.11-embed-amd64.zip
# into the repo's "python" directory). This is also the interpreter that should
# run this builder via pycker.bat, so no system Python installation is needed.
EMBED_DIR = ROOT / "python"
STDLIB_ZIP = EMBED_DIR / "python314.zip"
RUNTIME_PY = (3, 14)
OBJ_DIR = ROOT / "build" / "obj"
PAYLOAD_DIR = OBJ_DIR / "payload"
STUB_EXE = ROOT / "build" / "pycker_stub.exe"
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
DEFAULT_ZSTD_LEVEL = 19
PAYLOAD_ALIGN = 16

KIND_CORE, KIND_NATIVE, KIND_PYD, KIND_PYC, KIND_APP = 1, 2, 3, 4, 5
ENTRY_IS_PKG = 1

# vcruntime140 first: python314.dll and vcruntime140_1.dll import it.
CORE_DLLS = ["vcruntime140.dll", "vcruntime140_1.dll", "python314.dll"]
NATIVE_DLLS = ["libffi-8.dll", "libcrypto-3.dll", "libssl-3.dll", "sqlite3.dll"]
# Not packed: python.exe / pythonw.exe (host is our stub), python3.dll (unused),
# libtommath.dll (not imported by anything in this distribution).


def log(msg: str) -> None:
    print(f"[pycker] {msg}", flush=True)


def find_gcc() -> str:
    env = os.environ.get("PYCKER_GCC")
    if env and Path(env).exists():
        return env
    for cand in (r"C:\software\gcc\bin\gcc.exe", r"C:\msys64\mingw64\bin\gcc.exe"):
        if Path(cand).exists():
            return cand
    return "gcc"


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


def link_exe(objs: list[Path], out: Path) -> None:
    gcc = find_gcc()
    out.parent.mkdir(parents=True, exist_ok=True)
    cmd = [gcc, "-s", "-municode", *[str(o) for o in objs], "-o", str(out),
           "-Wl,--dynamicbase,--nxcompat"]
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


def _imports_in_code(code: types.CodeType, mod: str, is_pkg: bool,
                     skip_guards: bool = True) -> set[str]:
    """Module names imported by compiled bytecode (static, no execution).

    Handles `import a.b`, `from x import y, z` and relative imports. When
    skip_guards is True (stdlib modules), imports under
    `if __name__ == "__main__":` / `if TYPE_CHECKING:` are ignored because that
    code does not run on import; the entry script passes skip_guards=False."""
    out: set[str] = set()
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
                    out.add(target)
                    if fromlist:
                        for item in fromlist:
                            if item and item != "*":
                                out.add(target + "." + item)
            prev2, prev1 = prev1, ins

        for const in co.co_consts:
            if isinstance(const, types.CodeType):
                collect(const, child_skip)

    collect(code, [])
    return out


def compute_trim_set(script: Path, includes: list[str]) -> tuple[set[str], set[str]]:
    """Closure of stdlib modules statically imported by the script (+ seeds).

    Dependencies come from the bytecode of the pyc files inside the pinned
    runtime zip, so no external CPython source tree is needed and the analysis
    always matches the runtime being shipped.
    Returns (kept zip entries, module names seen in the closure)."""
    if sys.version_info[:2] != RUNTIME_PY:
        raise SystemExit(
            f"--trim parses the bundled Python {RUNTIME_PY[0]}.{RUNTIME_PY[1]} pyc files and must run "
            f"under the portable interpreter (pycker.bat / python\\python.exe); "
            f"current interpreter is {sys.version_info[0]}.{sys.version_info[1]}"
        )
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

        todo = list(TRIM_SEEDS) + [m for m in includes if m]
        todo += _imports_in_code(script_code, "__main__", False, skip_guards=False)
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


def build_pack(script: Path, trim: bool = False, includes: list[str] | None = None) -> bytes:
    entries: list[tuple[int, int, str, bytes]] = []

    keep = None
    seen = None
    if trim:
        keep, seen = compute_trim_set(script, includes or [])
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
    log(f"pack: {len(entries)} entries ({pyc_count} stdlib pyc), {len(out) / 1048576:.2f} MiB")
    return bytes(out)


def make_container(inner: bytes, level: int | None) -> bytes:
    """Wrap the inner pack into the payload (zstd frame unless level is None)."""
    if level is None:
        log("compression disabled: raw inner pack as payload")
        return inner
    try:
        from compression import zstd  # Python 3.14+ stdlib
    except ImportError:
        raise SystemExit("compression.zstd needs Python 3.14+ (run the builder with C:\\Python314\\python.exe) "
                         "or pass --no-compress")
    frame = zstd.compress(inner, level=level)
    hdr = struct.pack("<4sIIIQQQQ", b"PZCK", 2, 1, 0, len(inner), len(frame), 0, 0)
    assert len(hdr) == 48
    log(f"zstd -{level}: {len(inner) / 1048576:.2f} MiB -> {len(frame) / 1048576:.2f} MiB "
        f"({len(frame) * 100 / len(inner):.1f}%)")
    return hdr + frame


def cmd_stub(args) -> int:
    objs = compile_stub_objects(force=args.force)
    # bare stub: link a tiny placeholder so the g_pyck_* symbols resolve
    pobj = build_payload_object(b"\0" * 32, tag="placeholder", force=args.force)
    link_exe([*objs, pobj], STUB_EXE)
    log(f"stub ready: {STUB_EXE} ({STUB_EXE.stat().st_size} bytes)")
    return 0


def cmd_build(args) -> int:
    script = Path(args.script).resolve()
    if not script.is_file():
        raise SystemExit(f"script not found: {script}")
    out = Path(args.output).resolve()
    prepare_embed()
    objs = compile_stub_objects(force=args.force_stub)
    inner = build_pack(script, trim=args.trim, includes=[m.strip() for m in (args.include or "").split(",") if m.strip()])
    level = None if args.no_compress else args.zstd_level
    payload = make_container(inner, level)
    pobj = build_payload_object(payload, tag="pyck")
    log(f"payload object: {pobj.relative_to(ROOT)} ({payload.__len__() / 1048576:.2f} MiB via .incbin)")
    link_exe([*objs, pobj], out)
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
    p2.set_defaults(func=cmd_build)
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
