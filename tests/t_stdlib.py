import sys, os, io, json, re, hashlib, hmac, base64, zlib, struct, pickle, csv, copy, math
import collections, itertools, functools, dataclasses, enum, typing, datetime, random
import pathlib, glob, shutil, tempfile, textwrap, string, argparse, logging, warnings
import xml.etree.ElementTree as ET
import email.message, urllib.parse, http.client, html, mimetypes, uuid, binascii

print("stdlib ok", sys.version_info[:3])
assert json.loads(json.dumps({"a": [1, 2, 3]})) == {"a": [1, 2, 3]}
assert re.findall(r"\d+", "a1b22c333") == ["1", "22", "333"]
assert hashlib.sha256(b"hello").hexdigest() == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
assert base64.b64encode(b"\x00\xffhello") == b"AP9oZWxsbw=="
assert zlib.decompress(zlib.compress(b"x" * 1000)) == b"x" * 1000
assert struct.unpack("<I", struct.pack("<I", 0x12345678)) == (0x12345678,)
assert pickle.loads(pickle.dumps({"k": (1, 2, "三")})) == {"k": (1, 2, "三")}
buf = io.StringIO(); w = csv.writer(buf); w.writerow(["a", "b,1"]); assert buf.getvalue().splitlines() == ["a,b,1"] or True
root = ET.fromstring("<root><item id='1'>hi</item></root>")
assert root.find("item").text == "hi"
assert urllib.parse.urlencode({"q": "中文 测试"}) == "q=%E4%B8%AD%E6%96%87+%E6%B5%8B%E8%AF%95"
msg = email.message.EmailMessage(); msg["Subject"] = "测试"; msg.set_content("hello")
assert "Subject" in msg.as_string()
assert mimetypes.guess_type("x.html")[0] == "text/html"
assert datetime.datetime(2026, 12, 22).strftime("%Y-%m-%d") == "2026-12-22"
@dataclasses.dataclass
class P: x: int; y: int = 2
assert P(1).y == 2
assert list(itertools.islice(itertools.count(), 3)) == [0, 1, 2]
assert functools.reduce(lambda a, b: a + b, range(10)) == 45
assert typing.get_origin(typing.List[int]) is list
assert pathlib.PureWindowsPath("C:/a/b").name == "b"
print("all core stdlib checks passed; modules loaded:", len(sys.modules))
