#!/usr/bin/env python3
"""pycker_res.py - Windows resources (icon, VERSIONINFO, manifest) for Pycker.

Generates the binary Win32 ``.res`` format directly in Python - no rc.exe, no
SDK, no .rc parser: every string is written as UTF-16LE, so arbitrary Unicode
(Chinese text, (R), (C), ...) survives untouched. tools/pycker.py then runs
``windres -J res -O coff`` (a pure binary format conversion from binutils,
which ships next to the mingw-w64 gcc Pycker already uses) to turn the .res
into a COFF object with a ``.rsrc`` section that the linker places in the
final PE.

Standard library only.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import struct
from pathlib import Path

RT_ICON = 3
RT_GROUP_ICON = 14
RT_VERSION = 16
RT_MANIFEST = 24

LANG_EN_US = 0x0409
CODEPAGE_UNICODE = 1200  # 0x04B0

UAC_LEVELS = ("asInvoker", "highestAvailable", "requireAdministrator")


class ResourceError(Exception):
    pass


# --------------------------------------------------------------------------- #
# binary .res writer
# --------------------------------------------------------------------------- #

def _res_id(value) -> tuple[bytes, int]:
    """TYPE/NAME field of a RESOURCEHEADER: ordinal or UTF-16LE name."""
    if isinstance(value, int):
        return struct.pack("<HH", 0xFFFF, value), 4
    raw = (value + "\0").encode("utf-16-le")
    return raw, len(raw)


def _res_entry(rtype, rname, data: bytes, lang: int = LANG_EN_US, memflags: int = 0x1030) -> bytes:
    tb, tl = _res_id(rtype)
    nb, nl = _res_id(rname)
    header_size = 24 + tl + nl  # 8 (sizes) + type + name + 16 (the rest)
    head = struct.pack("<II", len(data), header_size) + tb + nb
    head += struct.pack("<IHHII", 0, memflags, lang, 0, 0)  # DataVersion, MemoryFlags, LanguageId, Version, Characteristics
    return head + data + b"\0" * ((-len(data)) % 4)


# Every .res file starts with a null 32-byte entry (type 0 / name 0 / size 0).
_NULL_ENTRY = struct.pack("<II", 0, 32) + struct.pack("<HHHH", 0xFFFF, 0, 0xFFFF, 0) + b"\0" * 16


class ResourceFile:
    """A Win32 .res file: an ordered list of (type, name, lang, data)."""

    def __init__(self) -> None:
        self._entries: list[bytes] = []

    def __len__(self) -> int:
        return len(self._entries)

    def add(self, rtype, rname, data: bytes, lang: int = LANG_EN_US, memflags: int = 0x1030) -> None:
        self._entries.append(_res_entry(rtype, rname, data, lang, memflags))

    def to_bytes(self) -> bytes:
        return _NULL_ENTRY + b"".join(self._entries)


# --------------------------------------------------------------------------- #
# VERSIONINFO (VS_VERSIONINFO binary structure)
# --------------------------------------------------------------------------- #

VS_FFI_SIGNATURE = 0xFEEF04BD
VS_FFI_STRUCVERSION = 0x00010000
VS_FFI_FILEFLAGSMASK = 0x3F
VOS_NT_WINDOWS32 = 0x00040004
VFT_APP = 0x00000001


def parse_version(text: str) -> tuple[int, int, int, int]:
    """'3.2.1.0' -> (3, 2, 1, 0); 1 to 4 dot-separated 16-bit integers."""
    parts = text.strip().split(".")
    if not 1 <= len(parts) <= 4 or not all(p.isdigit() for p in parts):
        raise ResourceError(f"invalid version '{text}': expected 1 to 4 dot-separated integers (A.B.C.D)")
    nums = [int(p) for p in parts] + [0] * (4 - len(parts))
    for n in nums:
        if n > 0xFFFF:
            raise ResourceError(f"invalid version '{text}': {n} does not fit in 16 bits")
    return (nums[0], nums[1], nums[2], nums[3])


def _ver_node(key: str, value: bytes = b"", *, text: bool = False,
              children: list[bytes] | None = None) -> bytes:
    """One VS_VERSIONINFO node: header + key + pad + value + pad + children.

    wValueLength is a WCHAR count (terminating NUL included) for text values
    and a byte count for binary values; wType is 1 for text, 0 for binary.
    """
    out = bytearray(b"\0" * 6 + (key + "\0").encode("utf-16-le"))
    out += b"\0" * ((-len(out)) % 4)
    if value:
        out += value
        out += b"\0" * ((-len(out)) % 4)
    for child in children or ():
        out += child
    value_len = (len(value) // 2) if text else len(value)
    struct.pack_into("<HHH", out, 0, len(out), value_len, 1 if text else 0)
    return bytes(out)


def _fixed_file_info(fv: tuple[int, int, int, int], pv: tuple[int, int, int, int]) -> bytes:
    return struct.pack(
        "<13I",
        VS_FFI_SIGNATURE, VS_FFI_STRUCVERSION,
        (fv[0] << 16) | fv[1], (fv[2] << 16) | fv[3],
        (pv[0] << 16) | pv[1], (pv[2] << 16) | pv[3],
        VS_FFI_FILEFLAGSMASK, 0,              # dwFileFlagsMask, dwFileFlags
        VOS_NT_WINDOWS32, VFT_APP, 0,         # dwFileOS, dwFileType, dwFileSubtype
        0, 0,                                 # dwFileDateMS, dwFileDateLS
    )


def build_version_info(file_version: tuple[int, int, int, int],
                       product_version: tuple[int, int, int, int],
                       strings: dict[str, str],
                       lang: int = LANG_EN_US, codepage: int = CODEPAGE_UNICODE) -> bytes:
    """Build a complete RT_VERSION resource payload (root VS_VERSIONINFO)."""
    block = f"{lang:04X}{codepage:04X}"
    string_nodes = [
        _ver_node(str(key), (str(value) + "\0").encode("utf-16-le"), text=True)
        for key, value in strings.items() if value
    ]
    table = _ver_node(block, text=True, children=string_nodes)
    sfi = _ver_node("StringFileInfo", text=True, children=[table])
    trans = _ver_node("Translation", struct.pack("<HH", lang, codepage))
    vfi = _ver_node("VarFileInfo", text=True, children=[trans])
    return _ver_node("VS_VERSION_INFO", _fixed_file_info(file_version, product_version), children=[sfi, vfi])


# --------------------------------------------------------------------------- #
# icons (.ico parsing / PE icon group extraction)
# --------------------------------------------------------------------------- #

# An image is (width, height, color_count, reserved, planes, bit_count, data),
# the fields of one ICONDIRENTRY / GRPICONDIRENTRY, with raw image bytes.
Image = tuple[int, int, int, int, int, int, bytes]


def parse_ico(data: bytes) -> list[Image]:
    if len(data) < 6 or data[:4] != b"\x00\x00\x01\x00":
        raise ResourceError("not a valid .ico file (bad ICONDIR header)")
    count = struct.unpack_from("<H", data, 4)[0]
    if count == 0:
        raise ResourceError("icon file has no images")
    if len(data) < 6 + 16 * count:
        raise ResourceError("truncated .ico directory")
    images: list[Image] = []
    for i in range(count):
        w, h, colors, reserved, planes, bpp, size, offset = struct.unpack_from("<BBBBHHII", data, 6 + 16 * i)
        if size == 0 or offset + size > len(data):
            raise ResourceError(f"icon image {i} is out of bounds")
        images.append((w, h, colors, reserved, planes, bpp, data[offset:offset + size]))
    return images


def images_to_group(images: list[Image]) -> bytes:
    """RT_GROUP_ICON payload (GRPICONDIR + 14-byte entries with nID)."""
    out = bytearray(struct.pack("<HHH", 0, 1, len(images)))
    for i, (w, h, colors, reserved, planes, bpp, img) in enumerate(images, start=1):
        out += struct.pack("<BBBBHHIH", w, h, colors, reserved, planes, bpp, len(img), i)
    return bytes(out)


def _k32():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.LoadLibraryExW.restype = ctypes.c_void_p
    k.LoadLibraryExW.argtypes = [wt.LPCWSTR, wt.HANDLE, wt.DWORD]
    k.FreeLibrary.restype = wt.BOOL
    k.FreeLibrary.argtypes = [ctypes.c_void_p]
    k.FindResourceW.restype = ctypes.c_void_p
    k.FindResourceW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    k.LoadResource.restype = ctypes.c_void_p
    k.LoadResource.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k.LockResource.restype = ctypes.c_void_p
    k.LockResource.argtypes = [ctypes.c_void_p]
    k.SizeofResource.restype = wt.DWORD
    k.SizeofResource.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k.EnumResourceNamesW.restype = wt.BOOL
    k.EnumResourceNamesW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_longlong]
    return k


def _read_res(h, res) -> bytes:
    k = _k32()
    size = k.SizeofResource(h, res)
    if not size:
        return b""
    loaded = k.LoadResource(h, res)
    if not loaded:
        return b""
    ptr = k.LockResource(loaded)
    return ctypes.string_at(ptr, size) if ptr else b""


def _read_icon_group(h) -> list[Image] | None:
    """First RT_GROUP_ICON of a loaded image (the shell's default icon group)."""
    k = _k32()
    found: dict = {}
    CB = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
                            ctypes.c_void_p, ctypes.c_longlong)

    @CB
    def cb(hm, lptype, lpname, lparam):
        found["res"] = k.FindResourceW(hm, lpname, ctypes.c_void_p(RT_GROUP_ICON))
        return 0  # stop at the first group (resource directory order)

    k.EnumResourceNamesW(h, ctypes.c_void_p(RT_GROUP_ICON), cb, 0)
    if not found.get("res"):
        return None
    group = _read_res(h, found["res"])
    if len(group) < 6:
        return None
    count = struct.unpack_from("<H", group, 4)[0]
    images: list[Image] = []
    for i in range(count):
        off = 6 + 14 * i
        if off + 14 > len(group):
            break
        w, ht, colors, reserved, planes, bpp, size, nid = struct.unpack_from("<BBBBHHIH", group, off)
        res = k.FindResourceW(h, ctypes.c_void_p(nid), ctypes.c_void_p(RT_ICON))
        img = _read_res(h, res) if res else b""
        if img:
            images.append((w, ht, colors, reserved, planes, bpp, img))
    return images or None


def extract_icon_images(path) -> list[Image] | None:
    """Default icon group of an .exe/.dll, or None if it has no icon."""
    k = _k32()
    h = k.LoadLibraryExW(str(path), None, 0x2 | 0x20)  # AS_DATAFILE | AS_IMAGE_RESOURCE
    if not h:
        raise ResourceError(f"cannot load '{path}' as a resource image (WinError {ctypes.get_last_error()})")
    try:
        return _read_icon_group(h)
    finally:
        k.FreeLibrary(h)


def load_icon_images(path) -> list[Image]:
    """--icon input: a .ico file, or an .exe/.dll to extract its icon from."""
    p = Path(path)
    if not p.is_file():
        raise ResourceError(f"icon file not found: {path}")
    head = p.read_bytes()[:4]
    if head[:2] == b"MZ":
        images = extract_icon_images(p)
        if not images:
            raise ResourceError(f"'{path}' has no icon group resource (RT_GROUP_ICON)")
        return images
    if head == b"\x00\x00\x01\x00":
        return parse_ico(p.read_bytes())
    raise ResourceError(f"unsupported icon input '{path}' (expected a .ico file or an .exe/.dll)")


# --------------------------------------------------------------------------- #
# manifest
# --------------------------------------------------------------------------- #

_SUPPORTED_OS = [
    "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}",  # Windows 10 / 11
    "{1f676c76-80e1-4239-95bb-83d0f6d0da78}",  # Windows 8.1
    "{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}",  # Windows 8
    "{35138b9a-5d96-4fbd-8e2d-a2440225f93a}",  # Windows 7
]


def _xml_escape(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;").replace("'", "&apos;"))


def make_manifest(uac: str = "asInvoker", name: str = "Pycker.App",
                  version: tuple[int, int, int, int] = (1, 0, 0, 0)) -> bytes:
    """A standard manifest: UAC level, Win7..11 compatibility, PerMonitorV2 DPI."""
    if uac not in UAC_LEVELS:
        raise ResourceError(f"invalid UAC level {uac!r} (choose from {', '.join(UAC_LEVELS)})")
    ver = ".".join(str(n) for n in version)
    os_lines = "\n".join(f'      <supportedOS Id="{g}"/>' for g in _SUPPORTED_OS)
    xml = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="{_xml_escape(name)}" version="{ver}" processorArchitecture="amd64"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="{uac}" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
{os_lines}
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
'''
    return xml.encode("utf-8")


def read_manifest(path) -> bytes | None:
    """Raw RT_MANIFEST bytes of an existing PE (id 1 or 2), or None."""
    k = _k32()
    h = k.LoadLibraryExW(str(path), None, 0x2)  # LOAD_LIBRARY_AS_DATAFILE
    if not h:
        return None
    try:
        for rid in (1, 2):
            res = k.FindResourceW(h, ctypes.c_void_p(rid), ctypes.c_void_p(RT_MANIFEST))
            if res:
                data = _read_res(h, res)
                if data:
                    return data
        return None
    finally:
        k.FreeLibrary(h)


# --------------------------------------------------------------------------- #
# cloning VERSIONINFO out of an existing PE
# --------------------------------------------------------------------------- #

def _align4(n: int) -> int:
    return (n + 3) & ~3


def _parse_node(blob: bytes, off: int):
    if off + 6 > len(blob):
        return None, len(blob)
    wlen, vlen, vtype = struct.unpack_from("<HHH", blob, off)
    if wlen == 0 or off + wlen > len(blob):
        return None, len(blob)

    end = off + 6
    while end + 1 < len(blob) and blob[end:end + 2] != b"\x00\x00":
        end += 2
    key = blob[off + 6:end].decode("utf-16-le", "replace")
    pos = _align4(end + 2)

    value = None
    limit = off + wlen
    if vlen:
        if vtype == 1:
            # Text: wValueLength is documented as a WCHAR count, but some
            # binaries write a byte count instead. Walk to the UTF-16 NUL
            # bounded by this node so both conventions work.
            endv = pos
            while endv + 1 < limit and blob[endv:endv + 2] != b"\x00\x00":
                endv += 2
            value = blob[pos:endv].decode("utf-16-le", "replace")
            pos = _align4(endv + 2)
        else:
            value = blob[pos:pos + vlen]
            pos = _align4(pos + vlen)

    children = []
    while pos + 6 <= limit:
        if struct.unpack_from("<H", blob, pos)[0] == 0:
            break
        child, pos = _parse_node(blob, pos)
        if child is None:
            break
        children.append(child)
    return {"key": key, "value": value, "children": children}, off + _align4(wlen)


def _child(node, key: str):
    for c in node["children"]:
        if c["key"].lower() == key.lower():
            return c
    return None


def parse_version_blob(blob: bytes) -> dict | None:
    """Decode an RT_VERSION blob -> {file_version, product_version, block,
    strings, lang, codepage, tables} or None when malformed."""
    root, _ = _parse_node(blob, 0)
    if not root or root["key"].lower() != "vs_version_info":
        return None
    file_ver = prod_ver = None
    fixed = root["value"]
    if isinstance(fixed, (bytes, bytearray)) and len(fixed) >= 52:
        ms_f, ls_f, ms_p, ls_p = struct.unpack_from("<IIII", fixed, 8)
        file_ver = (ms_f >> 16, ms_f & 0xFFFF, ls_f >> 16, ls_f & 0xFFFF)
        prod_ver = (ms_p >> 16, ms_p & 0xFFFF, ls_p >> 16, ls_p & 0xFFFF)
    tables: dict[str, dict[str, str]] = {}
    sfi = _child(root, "StringFileInfo")
    if sfi:
        for table in sfi["children"]:
            tables[table["key"].upper()] = {c["key"]: (c["value"] or "") for c in table["children"]}
    if not tables:
        return None
    # en-US Unicode first, then any en-US, then the first table
    if "040904B0" in tables:
        block = "040904B0"
    else:
        en = [k for k in sorted(tables) if k.startswith("0409")]
        block = en[0] if en else sorted(tables)[0]
    return {
        "file_version": file_ver,
        "product_version": prod_ver,
        "block": block,
        "strings": dict(tables[block]),
        "lang": int(block[:4], 16),
        "codepage": int(block[4:], 16),
        "tables": tables,
    }


def read_version_blob(path) -> bytes | None:
    v = ctypes.WinDLL("version", use_last_error=True)
    v.GetFileVersionInfoSizeW.restype = wt.DWORD
    v.GetFileVersionInfoSizeW.argtypes = [wt.LPCWSTR, ctypes.POINTER(wt.DWORD)]
    v.GetFileVersionInfoW.restype = wt.BOOL
    v.GetFileVersionInfoW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p]
    handle = wt.DWORD(0)
    size = v.GetFileVersionInfoSizeW(str(path), ctypes.byref(handle))
    if not size:
        return None
    buf = ctypes.create_string_buffer(size)
    if not v.GetFileVersionInfoW(str(path), 0, size, buf):
        return None
    return buf.raw


def read_version_info(path) -> dict | None:
    blob = read_version_blob(path)
    return parse_version_blob(blob) if blob else None
