"""Static-TLS DLL loads at runtime, with Python threads.

Creating a window or loading msctf.dll / dwrite.dll / dbghelp.dll makes ntdll
rebuild every thread's TLS vector. Pycker registers manually mapped modules
in ntdll's own TLS list, so those rebuilds keep Python's TLS slots alive for
existing and new threads alike. (Before that, such a load crashed the process
in PyGILState_Ensure / PyEval_RestoreThread.)
"""
import ctypes
import threading

for name in ("msctf.dll", "dwrite.dll", "dbghelp.dll", "uxtheme.dll"):
    ctypes.WinDLL(name)

sizes = []
def worker():
    d = {}
    for i in range(2000):
        d[i % 37] = [i, str(i), (i, i + 1)]
    sizes.append(len(d))

threads = [threading.Thread(target=worker) for _ in range(4)]
for t in threads:
    t.start()
for t in threads:
    t.join()

# a thread created after the loads gets TLS blocks from ntdll as well
late = []
def late_worker():
    late.append(sum(i * i for i in range(1000)))
t = threading.Thread(target=late_worker)
t.start()
t.join()

print("tls ok", len(sizes), sorted(sizes), late, flush=True)
