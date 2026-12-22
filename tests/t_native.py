import sys, os, socket, ssl, sqlite3, ctypes, decimal, unicodedata, hashlib, hmac, lzma, bz2
import zlib, uuid, zoneinfo, select, pyexpat, xml.parsers.expat

print("python", sys.version.split()[0], "exe:", sys.executable)

# --- builtin / C extension modules ------------------------------------
print("unicodedata:", unicodedata.name("中"), unicodedata.normalize("NFC", "e\u0301"))
assert unicodedata.name("中") == "CJK UNIFIED IDEOGRAPH-4E2D"

from decimal import Decimal
assert Decimal("0.1") + Decimal("0.2") == Decimal("0.3")
print("decimal ok:", str(Decimal(1) / Decimal(7))[:12])

assert hashlib.sha256(b"hello").hexdigest() == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
assert hashlib.sha512(b"abc").hexdigest().startswith("ddaf35a193617aba")
assert hashlib.md5(b"hello").hexdigest() == "5d41402abc4b2a76b9719d911017c592"
_u = hmac.new(b"secret", b"salt" + b"\x00\x00\x00\x01", "sha256").digest()
_t = bytearray(_u)
for _ in range(999):
    _u = hmac.new(b"secret", _u, "sha256").digest()
    for _i in range(len(_t)):
        _t[_i] ^= _u[_i]
assert hashlib.pbkdf2_hmac("sha256", b"secret", b"salt", 1000, 16) == bytes(_t[:16])
assert hmac.new(b"k", b"msg", "sha256").digest() == hmac.new(b"k", b"msg", hashlib.sha256).digest()
print("hashlib/hmac/pbkdf2 ok")

assert lzma.decompress(lzma.compress(b"hello" * 100)) == b"hello" * 100
assert bz2.decompress(bz2.compress(b"hello" * 100)) == b"hello" * 100
assert zlib.decompress(zlib.compress(b"x" * 100)) == b"x" * 100
print("lzma/bz2/zlib ok")

print("uuid:", uuid.uuid5(uuid.NAMESPACE_DNS, "example.com"))
try:
    print("zoneinfo:", zoneinfo.ZoneInfo("UTC"))
except Exception as e:
    print("zoneinfo note:", type(e).__name__)  # no tzdata in the embeddable distribution

# --- ctypes (libffi-8.dll) -------------------------------------------
libc = ctypes.CDLL("ucrtbase.dll")
buf = ctypes.create_string_buffer(b"hello ctypes", 32)
assert libc.strlen(buf) == 12
print("ctypes ok:", buf.value)   # note: ucrtbase.dll is a system DLL, not packed

# --- sqlite3 (sqlite3.dll) -------------------------------------------
con = sqlite3.connect(":memory:")
con.execute("create table t(a int, b text)")
con.executemany("insert into t values(?,?)", [(1, "一"), (2, "二")])
rows = con.execute("select * from t order by a").fetchall()
assert rows == [(1, "一"), (2, "二")], rows
print("sqlite3 ok:", sqlite3.sqlite_version)

# --- socket (builtin _socket) ----------------------------------------
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0)); s.listen(1)
port = s.getsockname()[1]
import threading
def echo():
    c, _ = s.accept()
    data = c.recv(100)
    c.sendall(data.upper())
    c.close()
th = threading.Thread(target=echo, daemon=True); th.start()
c = socket.create_connection(("127.0.0.1", port))
c.sendall(b"hello socket")
assert c.recv(100) == b"HELLO SOCKET"
c.close(); th.join(); s.close()
s2 = socket.socket(); s2.bind(("127.0.0.1", 0)); s2.listen(1)
r, w, x = select.select([s2], [], [], 0)
assert r == [] and w == [] and x == []
s2.close()
print("socket + select ok")

# --- ssl (libssl-3.dll + libcrypto-3.dll) -----------------------------
print("openssl:", ssl.OPENSSL_VERSION)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
assert len(ctx.get_ciphers()) > 5
default_ctx = ssl.create_default_context()       # touches the certificate store / libcrypto
assert default_ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
print("ssl ok: ciphers:", len(ctx.get_ciphers()), "default ciphers:", len(default_ctx.get_ciphers()))

# --- pyexpat / xml.etree (_elementtree) --------------------------------
p = xml.parsers.expat.ParserCreate()
seen = []
p.StartElementHandler = lambda name, attrs: seen.append(name)
p.Parse(b"<a><b/></a>", True)
assert seen == ["a", "b"]
import xml.etree.ElementTree as ET
assert ET.fromstring("<r><i>5</i></r>").find("i").text == "5"
print("pyexpat + etree ok")

# --- pyd modules: show that they were mapped from memory --------------
for name in ("_ssl", "_sqlite3", "_ctypes", "_hashlib", "_decimal", "_lzma", "_bz2",
             "unicodedata", "pyexpat", "_elementtree", "_zoneinfo", "_asyncio", "select"):
    m = __import__(name)
    f = getattr(m, "__file__", None)
    if f is not None:
        assert not os.path.exists(f), f"pyd unexpectedly exists on disk: {f}"
        print(f"  {name:14} <- {f}")
print("ALL NATIVE TESTS PASSED")
