# Pycker

Pack a Python script into a single self-contained Windows x64 executable.

Pycker combines your script with a pinned CPython 3.14.11 embeddable runtime
inside one PE file. A small custom C stub maps the interpreter, native runtime
DLLs and `.pyd` extensions directly into memory, imports the standard library
from an in-memory `.pyc` container, and executes the entry script. The payload
is zstd-compressed on disk and decompressed at startup; nothing is extracted to
a temporary directory, and the stub never reads its own executable.

Unlike PyInstaller's onefile bootloader, there is no extraction stage: the
runtime and all dependencies run directly from memory.

> Status: pre-1.0, under active development. The current scope is pure-Python
> programs (an entry script plus local `.py` modules and the standard library)
> on Windows x64.

## Highlights

- **Single EXE output**: an entry script, optional local pure-Python modules
  and the runtime become one PE file.
- **No files written to disk**: no temp directory, no side-by-side runtime,
  no writes next to the executable.
- **Self-contained input**: the stub locates the embedded payload through
  link-time symbols inside its own image, never by reading its own file or by
  parsing PE section names. This also makes the output friendly to PE rewriters
  and in-memory loaders.
- **zstd compression**: the raw payload is 27.82 MiB; the default `zstd -10`
  brings the full example down to 9.82 MiB (`--zstd-level 19` reaches 8.88 MiB
  at the cost of a slower build). Decompression at startup takes tens of
  milliseconds.
- **`--trim`**: static bytecode analysis of the bundled pyc files keeps only
  the standard-library closure your script imports (all codecs are always kept).
- **Isolated runtime**: `sys.path` is empty, environment variables are ignored,
  bytecode writing is disabled, and no registry or disk paths are consulted for
  the standard library.
- **Manual PE loader**: x64 mapping with base relocations, import resolution,
  static TLS, CFG/LoadConfig fixups, unwind tables and section protections.

## Requirements

Building a payload requires:

- Windows x64.
- MinGW-w64 x64 GCC (on `PATH`, or set `PYCKER_GCC` to `gcc.exe`).

No system Python installation is required: the repository ships the pinned
portable runtime in `python/` (CPython 3.14.11 embeddable distribution), and
`pycker.bat` uses `python\python.exe` to run the builder. See
[Repository layout](#repository-layout).

## Quick start

```bat
:: Build an example (uses python\python.exe through pycker.bat)
pycker.bat build examples\hello.py -o build\out\hello.exe
build\out\hello.exe one two --flag

:: Run the end-to-end test suite (build + run + exit code/output checks)
python\python.exe tools\run_tests.py
```

`pycker.bat` forwards all arguments to `python\python.exe tools\pycker.py`
without changing the working directory and preserves the exit code.

### CLI reference

```bat
:: Compile the C stub and zstd objects only (incremental)
pycker.bat stub [--force]

:: Build an executable
pycker.bat build <script.py> -o <output.exe> [options]
```

| Option | Description |
| --- | --- |
| `-o, --output <file>` | Output executable path (required). Parent directories are created. |
| `--zstd-level <1..22>` | zstd compression level, default `10`. Can also be set with `PYCKER_ZSTD_LEVEL`. |
| `--no-compress` | Embed the raw inner pack (legacy path, about 28 MiB for the full runtime). |
| `--trim` | Keep only standard-library modules reachable from the script (see [Trimming](#trimming)). |
| `--include <a,b>` | Extra standard-library modules to keep with `--trim` (comma separated, spaces are trimmed). |
| `--root-path <DIR>` | Root directory for resolving local Python modules (default: the directory containing the entry script). Must be a directory. |
| `--force-stub` | Rebuild all stub/zstd objects regardless of timestamps. |
| `--force` (`stub` only) | Same forced rebuild for the `stub` subcommand. |

Examples:

```bat
pycker.bat build examples\hello.py -o build\out\hello.exe --trim
pycker.bat build examples\hello.py -o build\out\hello.exe --trim --include multiprocessing,unittest
pycker.bat build examples\hello.py -o build\out\hello.exe --zstd-level 22
pycker.bat build examples\hello.py -o build\out\hello.exe --no-compress

:: Multi-file app: default root is the directory of the entry script
pycker.bat build tests\multi_app\main.py -o build\out\multi.exe
:: Entry inside a package that imports via the project root
pycker.bat build tests\multi_root\myapp\main.py -o build\out\rootpath.exe --root-path tests\multi_root
```

`--trim` analyzes the pyc files in the pinned runtime and therefore requires the
matching Python 3.14 interpreter; use `pycker.bat` (or `python\python.exe`).
Running `--trim` under another interpreter fails with a clear error.

## Multi-file applications

Pycker supports pure-Python multi-file programs by statically tracing imports
from the entry script and packing the reachable local modules into the same
in-memory container as the standard library. No files are extracted; every
local module is compiled to bytecode at build time and loaded by the existing
memory importer.

```
my_app/
  main.py        (entry, positional argument)
  util.py
  pkg/
    __init__.py
    mod.py
```

```bat
:: Default root = directory of main.py (my_app\): import util, from pkg import mod
pycker.bat build my_app\main.py -o build\out\app.exe

:: Entry inside a package that imports through the project root:
::   main.py: from myapp import util
pycker.bat build project\myapp\main.py -o build\out\app.exe --root-path project
```

The v1 application contract:

- The entry script is always the positional argument. `--root-path` only sets
  the directory used to resolve local modules; if omitted, it defaults to the
  directory containing the entry script.
- A local module `name` resolves to `<root>\name.py`; a package `pkg` requires
  `<root>\pkg\__init__.py`. Dotted names map to subdirectories
  (`pkg.mod` -> `<root>\pkg\mod.py`). Relative imports inside packages work.
- Only modules reachable from the entry script's static imports are packed;
  local modules are scanned recursively (their own imports are followed, and
  imports inside `if __name__ == "__main__":` are ignored for non-entry
  modules, matching Python semantics).
- A local top-level module that shadows a standard-library, built-in or bundled
  extension module is a build error (rename it or move it under a package).
- An unresolved relative import or a missing submodule of an existing local
  package is a build error. Any other unresolved absolute import produces a
  `warning: unresolved import: ...` log line (for example an unsupported
  third-party module or optional dependency) and is not packed.
- Dynamic local imports (`importlib.import_module(variable)`, plugin or
  entry-point discovery) are not detected; there is no `--include-local` option
  in this version.
- Namespace packages (directories without `__init__.py`), data files/resources
  and third-party packages are not supported.
- Local modules are exposed to the runtime as `kind=APP_MOD` entries in the
  container and are looked up before standard-library modules.
  `__file__` is a virtual path such as `<exe_dir>\pkg\mod.py`, and package
  `__path__` is derived from it.

With `--trim`, the standard-library imports of every reachable local module
feed into the same closure as the entry script, so stdlib and pyd/native-DLL
selection remain deterministic and minimal. Local module code objects are
compiled with deterministic relative filenames and a fixed 16-byte header (no
timestamps, no absolute build paths).

## How it works

### Build pipeline

1. Collect the runtime (`python314.dll`, `vcruntime140*.dll`, native DLLs,
   22 `.pyd` extensions and 555 standard-library `.pyc` files), the entry
   script and the reachable local application modules into an inner `PYCK` v1
   container (`APP_MOD` entries for local modules).
2. Compress the inner container as one zstd frame and prefix a 48-byte `PZCK`
   v2 header (raw size, compressed size, codec).
3. Write the payload to `build/obj/payload/pyck.bin`, generate a tiny assembly
   file that `.incbin`s it into a `.pyck` read-only data section with
   `g_pyck_start` / `g_pyck_end` link-time symbols, and assemble it to COFF.
4. Link the stub objects, the vendored zstd decoder objects and the payload
   object into the final PE with the MinGW linker. No PE header patching is
   performed; the linker lays out the `.pyck` section.

### Runtime flow

1. `mm_init()` allocates a small read/execute trampoline page used to satisfy
   CFG (`__guard_check_icall_fptr` / `__guard_dispatch_icall_fptr`).
2. `pack_load()` validates the outer header, decompresses the payload into a
   `VirtualAlloc` buffer, parses the inner index and marks the buffer read-only
   for the rest of the process lifetime.
3. The stub registers `_pycker` and `encodings` builtins, then initializes an
   isolated CPython (`isolated=1`, `use_environment=0`, `site_import=0`,
   `write_bytecode=0`, empty module search path).
4. The builtin `encodings` shim installs `_MemoryFinder` as the first
   `sys.meta_path` entry and executes the real `encodings/__init__.pyc`.
5. All imports are served from memory by `_MemoryFinder`: local application
   modules (`APP_MOD`) are looked up first, then standard-library entries:
   - `.pyc`: `marshal.loads(data[16:])` and `exec` with virtual filenames such
     as `<pycker>/Lib/collections/__init__.pyc` (or `<exe_dir>\pkg\mod.py` for
     local `APP_MOD` modules);
   - `.pyd`: manual PE mapping followed by the module's `PyInit_<name>` and
     multi-phase or single-phase initialization.
6. The embedded script is compiled and executed as `__main__` with
   `__file__ = <exe_dir>\<script>.py` (a conventional path that does not exist
   on disk) and `sys.path = []`.
7. `SystemExit` preserves the requested exit code; uncaught exceptions print a
   traceback and exit with code 1; `Py_FinalizeEx()` waits for non-daemon
   threads before shutdown.

### Manual mapper

`python314.dll`, `vcruntime140*.dll`, the native DLLs and every `.pyd` are
loaded by the same in-memory mapper (`src/stub/mm.c`):

| Step | Behaviour |
| --- | --- |
| Mapping | Allocates the whole `SizeOfImage`, copies headers and sections, applies base relocations. |
| Imports | System DLLs are resolved through `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`; embedded modules are mapped recursively and resolved through their own export tables, including forwarders. |
| Static TLS | Allocates high TLS indices (>= 32), installs per-thread blocks and runs TLS callbacks. The loader's TLS vector is saved and restored before the startup thread returns. |
| Load config | Writes the security cookie and patches CFG check/dispatch pointers to stub gadgets. |
| Exceptions | Registers `.pdata` through `RtlAddFunctionTable`. |
| Protection | Applies per-section page protections (RX / RO / RW). |
| Entry | Runs TLS callbacks (`DLL_PROCESS_ATTACH`), then `DllMain`. |
| Loader emulation | Intercepts `GetModuleHandle*`, `GetModuleFileName*` and `LoadLibrary*` for embedded modules so introspection-dependent libraries such as OpenSSL work. |

New threads created by the runtime are wrapped (via `CreateThread` /
`_beginthreadex` import redirection) so they receive TLS blocks and callbacks.
This covers Python's `threading`, `ThreadPoolExecutor` and `asyncio` threads.

### Container format

```text
Outer header (48 bytes, little endian):
  magic "PZCK" | u32 version=2 | u32 codec (0=raw, 1=zstd) | u32 flags
  u64 raw_size | u64 comp_size | u64 reserved[2]

Inner pack ("PYCK", version 1):
  header: magic "PYCK" | u32 version | u32 flags | u32 count | 16 zero bytes
  entry : u32 kind | u32 flags | u32 name_len | u32 reserved | u64 size
          name[name_len] | data[size]

Kinds: CORE (vcruntime140*, python314.dll), NATIVE (libffi-8, libcrypto-3,
libssl-3, sqlite3), PYD (22), PYC (555 standard-library modules), APP (entry
script source), APP_MOD (local application modules). `--no-compress` embeds the
inner "PYCK" container directly.
```

## Trimming

`--trim` computes the transitive closure of modules imported by the entry
script and the loader's seed set (`abc`, `codecs`, `io`, `os`, `re`, `importlib`,
`traceback`, etc.). Dependencies are read directly from the bytecode of the pyc
files in `python\python314.zip`:

- `IMPORT_NAME` instructions are decoded together with `import` level and
  `from` lists, handling `import a.b`, `from x import y` and relative imports.
- Standard-library modules skip code guarded by `if __name__ == "__main__":`
  and `if TYPE_CHECKING:`; the entry script is scanned without that skip
  because its `__main__` block does run.
- `from x import y` also adds `x.y` as a submodule candidate.
- All `encodings/*` modules are always kept; pyd files are selected by module
  name and native DLLs by following the PE import tables of what is kept.

Limitations: dynamic imports (`importlib.import_module(variable)`, plugin or
entry-point discovery) are not detected; add such modules with `--include`.
A pyd whose C initialization imports another module also needs that module in
`--include` (for example `_asyncio` needs `asyncio`).

Measured sizes with the full standard library:

| Build | Output size | Notes |
| --- | --- | --- |
| Full runtime, `--no-compress` | 28.00 MiB | Raw inner container |
| Full runtime, zstd -10 (default) | 9.82 MiB | Payload 9.64 MiB |
| Full runtime, zstd -19 (`--zstd-level 19`) | 8.88 MiB | Payload 8.71 MiB |
| `--trim` (`hello.py`) | 7.49 MiB | 304 pyc, 12/22 pyd |
| `--trim` (`t_stdlib.py`) | 7.61 MiB | 311 pyc, 14/22 pyd |
| `--trim --include asyncio` (`t_native.py`) | 8.77 MiB | 384 pyc, 20/22 pyd |
| `--trim` (`t_threads.py`) | 7.82 MiB | 364 pyc, 15/22 pyd |
| `--trim` (`multi_app`, 4 local modules) | 7.26 MiB | 286 pyc + 4 app pyc, 9/22 pyd |

## Compatibility and interoperability

- **PE rewriters**: because the payload is addressed through link-time symbols
  and never by section name or file reads, outputs can be passed through UPX
  5.3 with `--no-compress` (the default zstd payload is already incompressible;
  UPX refuses it). VMProtect 5.3 configurations with entry mutation or
  virtualization, section randomization, packing, import protection and memory
  protection were also tested with `hello`, `t_native` and `t_threads`.
- **In-memory / shellcode loaders**: Pycker executables do not read their own
  file, so they can be converted to position-independent shellcode and loaded
  from anonymous memory. This was tested with
  [shellcode-generator](https://github.com/B1gCheater/shellcode-generator)
  using both direct entry and thread entry with thread exit; in thread mode the
  loader returns to the caller after the payload finishes. One caveat: code
  executed by the embedded CPython that resolves the UCRT `exit` directly (for
  example `sys.exit()` inside the packed script) still terminates the host
  process.
- **Isolation**: the standard library, extensions and entry script all come
  from memory. `TEMP`/`TMP` are never used, `sys.path` is empty and
  `__pycache__` is never written.

## Verified test coverage

`python\python.exe tools\run_tests.py` runs the end-to-end suite (all 14 checks
pass on the development machine, Windows x64):

- `hello.py` basics: version `3.14.11`, `sys.path == []`, `__file__` absent.
- `t_stdlib.py`: `json`, `re`, `hashlib`, `hmac`, `base64`, `zlib`, `struct`,
  `pickle`, `csv`, `math`, `collections`, `itertools`, `functools`,
  `dataclasses`, `enum`, `typing`, `datetime`, `pathlib`, `argparse`, `logging`,
  `xml.etree`, `email`, `urllib`, `http`, `html`, `mimetypes`, `uuid`, and more.
- `t_threads.py`: 8-thread barrier and locks, `ThreadPoolExecutor`, `queue`,
  `asyncio` including `to_thread`, exceptions in threads; non-daemon threads
  are joined before exit.
- `t_native.py`: `unicodedata`, `_decimal`, `_hashlib` (`libcrypto-3`),
  `hmac`/`pbkdf2_hmac`, `_lzma`, `_bz2`, `zlib`, `_uuid`, `_ctypes`
  (`libffi-8`), `_sqlite3` (`sqlite3.dll`), `socket` + `select`, `ssl`
  (`libssl-3`), `pyexpat`, `_elementtree`, plus checks that mapped `.pyd`
  files do not exist on disk.
- `t_args.py`: non-ASCII and spaced command-line arguments.
- `t_nodisk.py`: exit codes `SystemExit(7)` -> 7, uncaught exception -> 1,
  `KeyboardInterrupt`, and no files created next to the executable or in
  `TEMP`/`TMP`; also executes from a fresh directory with a different `cwd`.
- `t_threads.py --trim`: trimmed build passes the full thread test.
- `multi_app` (default root): sibling module `util`, package `pkg` with
  relative import (`from . import helper`) and `from pkg.helper import VALUE`;
  built both with the full runtime and with `--trim`.
- `multi_root --root-path`: entry inside `myapp\`, imports `from myapp import
  util` resolved against the explicit project root.

The 22 extension modules in `python/` were verified to import from memory in
the development environment. Startup takes about 100 ms for a zstd-compressed
executable and about 50 ms uncompressed.

## Repository layout

```text
Pycker/
|-- python/                    Pinned portable CPython 3.14.11 embeddable runtime
|-- pycker.bat                 CLI wrapper: forwards arguments to python\python.exe tools\pycker.py
|-- src/stub/                  C bootstrap stub
|   |-- main.c                 wmain: load payload, start interpreter, restore TLS, run script
|   |-- pack.c / pack.h        PZCK/PYCK container parser and zstd decompression
|   |-- mm.c / mm.h            Manual x64 PE mapper and loader emulation
|   `-- pyhost.c / pyhost.h    CPython API binding, isolated init, _pycker and encodings bootstrap
|-- tools/
|   |-- pycker.py              Builder: compile stub+zstd, collect runtime, compress, embed, link
|   `-- run_tests.py           End-to-end test runner
|-- tests/                     Test scripts, multi-file fixtures and tests\loader.py shellcode loader
|-- examples/                  Example scripts
|-- vendor/
|   |-- cpython314/include/    CPython 3.14 headers (struct layouts/constants only)
|   `-- zstd/                  zstd 1.5.7 decompression subset (10 C sources + headers)
|-- build/                     Generated outputs and intermediates (git-ignored)
|-- LICENSE                    MIT license
`-- README.md
```

Debug environment variables for the stub:

| Variable | Effect |
| --- | --- |
| `PYCKER_VERBOSE=1` | Print mapping logs (bases, TLS, CFG) to stderr. |
| `PYCKER_CRASHLOG=1` | Install a VEH that prints exception code, RIP and registers on crash. |
| `PYCKER_DISK=1` | Development only: load `python314.dll`/`.pyd` from `<exe_dir>\pyembed\` with the system loader instead of manual mapping (A/B testing). |

## Limitations and known issues

- **Pure Python only**: the standard library plus local `.py` modules/regular
  packages under the root. No third-party packages, data files/resources,
  namespace packages (directories need `__init__.py`) or dynamic local imports
  yet (only statically reachable imports are packed).
- **Pinned runtime**: CPython 3.14.11 on Windows x64 only. Other Python
  versions or architectures require rebuilding the stub against matching
  headers and blobs.
- **No GUI support**: console subsystem only; no icon, version resources or
  windowed mode.
- **Unsupported stdlib pieces**: no `tkinter`, `venv`, `ensurepip`, `idlelib`
  or `tzdata` (absent from the official embeddable distribution).
- **`multiprocessing` spawn**: child processes expect `sys.executable -c ...`
  and are not supported.
- **Empty `sys.path`**: modules next to the executable are not importable until
  the script appends to `sys.path` itself.
- **`__file__` is virtual**: it points to `<exe_dir>\<script>.py` (or
  `<exe_dir>\<pkg>\<mod>.py` for local modules), which does not exist on disk;
  tracebacks show file names and line numbers but no source lines for packed
  standard-library, local-module and entry-script code.
- **No encryption or obfuscation**: the payload is zstd-compressed, not
  encrypted; the full runtime is decompressed in memory (about 28 MiB for an
  untrimmed build).
- **Visibility**: manually mapped modules do not appear in the process module
  list, so debuggers and profiling tools such as py-spy will not see them.
- **External DLLs with static TLS**: loading an arbitrary DLL that contains a
  static TLS directory through `ctypes` is not supported yet and can crash the
  process.
- **No automatic 3.14 discovery**: the builder requires `python\python.exe`
  (or another Python 3.14 with `compression.zstd`); other interpreters can only
  build with `--no-compress`.
- **`--trim` is static analysis**: dynamic imports need `--include`; it must
  run under the bundled 3.14 interpreter.

## Building and testing from source

```bat
:: Optional: point the builder at a specific gcc
set PYCKER_GCC=C:\path\to\gcc.exe

:: Rebuild the C stub
pycker.bat stub --force

:: Build everything and run the full end-to-end suite
python\python.exe tools\run_tests.py

:: Optional: force rebuild during a build
pycker.bat build examples\hello.py -o build\out\hello.exe --force-stub
```

`build\` is disposable and git-ignored; `tools\pycker.py` recreates it on
demand. The stub is compiled with MinGW-w64 GCC (`-municode`, `-O2`,
`-Wl,--dynamicbase,--nxcompat`), and zstd objects are compiled from
`vendor\zstd\lib` with multithreading, legacy support and assembly disabled.

## License

Pycker is released under the [MIT License](LICENSE).

Bundled third-party components retain their own licenses:

- `python/` contains the unmodified CPython 3.14.11 embeddable distribution;
  see `python/LICENSE.txt` (Python Software Foundation License).
- `vendor/cpython314/include/` contains CPython headers (PSF License).
- `vendor/zstd/` contains a subset of zstd 1.5.7 (BSD 3-Clause; see
  `vendor/zstd/LICENSE`, with `vendor/zstd/COPYING` for the alternative GPLv2
  terms).
