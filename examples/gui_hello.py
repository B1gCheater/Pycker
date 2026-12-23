"""Hello World popup built with ctypes + the Win32 API (no GUI toolkit).

Usage:
    gui_hello.exe                # a real window with a label and a Close button
    gui_hello.exe --msgbox       # classic MessageBoxW popup
    gui_hello.exe --auto-close   # close itself after ~1.5 s (used by tests)

Everything here is stdlib (ctypes) and comes from memory when packed with Pycker.
"""
import ctypes
import sys
from ctypes import wintypes

user32 = ctypes.WinDLL("user32", use_last_error=True)
gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

WM_DESTROY, WM_CLOSE, WM_PAINT, WM_CREATE, WM_TIMER, WM_COMMAND = 0x0002, 0x0010, 0x000F, 0x0001, 0x0113, 0x0111
WS_OVERLAPPEDWINDOW = 0x00CF0000
WS_VISIBLE = 0x10000000
WS_CHILD, WS_TABSTOP, BS_PUSHBUTTON = 0x40000000, 0x00010000, 0x00000000
CW_USEDEFAULT = ctypes.c_int(0x80000000).value
DT_CENTER, DT_VCENTER, DT_SINGLELINE = 0x1, 0x4, 0x20
IDOK = 1
DEFAULT_GUI_FONT = 17


class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


class RECT(ctypes.Structure):
    _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                ("right", ctypes.c_long), ("bottom", ctypes.c_long)]


class PAINTSTRUCT(ctypes.Structure):
    _fields_ = [("hdc", wintypes.HDC), ("fErase", wintypes.BOOL), ("rcPaint", RECT),
                ("fRestore", wintypes.BOOL), ("fIncUpdate", wintypes.BOOL),
                ("rgbReserved", ctypes.c_byte * 32)]


kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.GetModuleHandleW.restype = wintypes.HMODULE
user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
user32.RegisterClassW.restype = wintypes.ATOM
user32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                  ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                  wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
user32.CreateWindowExW.restype = wintypes.HWND
user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user32.DefWindowProcW.restype = LRESULT
user32.BeginPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
user32.BeginPaint.restype = wintypes.HDC
user32.EndPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(RECT)]
user32.DrawTextW.argtypes = [wintypes.HDC, wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(RECT), wintypes.UINT]
user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
user32.DispatchMessageW.restype = LRESULT
user32.PostQuitMessage.argtypes = [ctypes.c_int]
user32.DestroyWindow.argtypes = [wintypes.HWND]
user32.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t, wintypes.UINT, wintypes.LPVOID]
user32.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
user32.MessageBoxW.restype = ctypes.c_int
gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
gdi32.SelectObject.restype = wintypes.HGDIOBJ
gdi32.GetStockObject.argtypes = [ctypes.c_int]
gdi32.GetStockObject.restype = wintypes.HGDIOBJ

AUTO_CLOSE = "--auto-close" in sys.argv
HWND_BUTTON = None


def log(*args):
    """GUI-subsystem builds may have no stderr; never let logging break the app."""
    if sys.stderr is not None:
        print(*args, file=sys.stderr, flush=True)

# keep the callback alive for the process lifetime
def _wndproc(hwnd, msg, wparam, lparam):
    global HWND_BUTTON
    if msg == WM_CREATE:
        HWND_BUTTON = user32.CreateWindowExW(
            0, "BUTTON", "Close", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            180, 150, 100, 32, hwnd, 1001, None, None)
        if AUTO_CLOSE:
            user32.SetTimer(hwnd, 1, 1500, None)
        log("[gui] window created")
        return 0
    if msg == WM_PAINT:
        ps = PAINTSTRUCT()
        hdc = user32.BeginPaint(hwnd, ctypes.byref(ps))
        rc = RECT()
        user32.GetClientRect(hwnd, ctypes.byref(rc))
        old = gdi32.SelectObject(hdc, gdi32.GetStockObject(DEFAULT_GUI_FONT))
        user32.DrawTextW(hdc, "Hello World from ctypes!", -1, ctypes.byref(rc),
                         DT_CENTER | DT_VCENTER | DT_SINGLELINE)
        gdi32.SelectObject(hdc, old)
        user32.EndPaint(hwnd, ctypes.byref(ps))
        log("[gui] painted")
        return 0
    if msg == WM_COMMAND:
        if (wparam & 0xFFFF) == 1001:          # the Close button
            user32.DestroyWindow(hwnd)
        return 0
    if msg == WM_TIMER:
        user32.DestroyWindow(hwnd)
        return 0
    if msg == WM_CLOSE:
        user32.DestroyWindow(hwnd)
        return 0
    if msg == WM_DESTROY:
        user32.PostQuitMessage(0)
        return 0
    return user32.DefWindowProcW(hwnd, msg, wparam, lparam)


def run_window() -> int:
    global _proc
    _proc = WNDPROC(_wndproc)
    hinst = kernel32.GetModuleHandleW(None)
    wc = WNDCLASSW()
    wc.style = 0
    wc.lpfnWndProc = _proc
    wc.hInstance = hinst
    wc.hCursor = user32.LoadCursorW(None, ctypes.cast(32512, wintypes.LPCWSTR))  # IDC_ARROW
    wc.hbrBackground = ctypes.cast(6, wintypes.HBRUSH)                          # COLOR_WINDOW + 1
    wc.lpszClassName = "PyckerHelloClass"
    atom = user32.RegisterClassW(ctypes.byref(wc))
    if not atom:
        log("RegisterClassW failed:", ctypes.get_last_error())
        return 2
    hwnd = user32.CreateWindowExW(0, "PyckerHelloClass", "Pycker - Hello World (ctypes)",
                                 WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 CW_USEDEFAULT, CW_USEDEFAULT, 480, 260, None, None, hinst, None)
    if not hwnd:
        log("CreateWindowExW failed:", ctypes.get_last_error())
        return 2
    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))
    return 0


def run_msgbox() -> int:
    if AUTO_CLOSE:
        import threading, time

        def closer():
            time.sleep(1.5)
            user32.PostMessageW(user32.FindWindowW("#32770", "Pycker - Hello World"), 0x0010, 0, 0)

        threading.Thread(target=closer, daemon=True).start()
    user32.MessageBoxW(None, "Hello World from ctypes!", "Pycker - Hello World", 0x40)
    return 0


if __name__ == "__main__":
    user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user32.FindWindowW.restype = wintypes.HWND
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    rc = run_msgbox() if "--msgbox" in sys.argv else run_window()
    log(f"[gui] exit {rc}")
    sys.exit(rc)
