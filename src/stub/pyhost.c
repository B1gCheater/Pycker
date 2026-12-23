/* pyhost.c - hosts the embedded CPython 3.14 runtime.
 *
 * Responsibilities:
 *   - resolve the CPython C API out of the (manually mapped) python314.dll
 *   - initialize an isolated interpreter whose stdlib lives in memory
 *   - provide the _pycker builtin (stdlib/pyd lookup + extension loading)
 *   - solve the init bootstrap problem by replacing the "encodings" builtin:
 *     its exec slot installs the memory import hook and then runs the real
 *     encodings/__init__.pyc from the pack
 *   - execute the embedded entry script as __main__
 */
#include "pyhost.h"
#include "mm.h"
#include "pack.h"
#include "stub.h"

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ------------------------------------------------------------------ */
/* CPython C API resolved dynamically                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    PyObject *none;
    PyObject *exc_import_error;
    PyObject *exc_system_error;
    PyTypeObject *module_type;
    PyTypeObject *moduledef_type;

    int (*PyImport_AppendInittab)(const char *, PyObject *(*)(void));
    void (*PyConfig_InitIsolatedConfig)(PyConfig *);
    PyStatus (*PyConfig_SetString)(PyConfig *, wchar_t **, const wchar_t *);
    PyStatus (*PyConfig_SetArgv)(PyConfig *, Py_ssize_t, wchar_t *const *);
    void (*PyConfig_Clear)(PyConfig *);
    int (*PyStatus_Exception)(PyStatus);
    void (*PyStatus_Exit)(int);
    PyStatus (*Py_InitializeFromConfig)(const PyConfig *);
    int (*Py_FinalizeEx)(void);
    const char *(*Py_GetVersion)(void);
    void (*PyErr_Print)(void);
    PyObject *(*PyErr_Occurred)(void);
    void (*PyErr_SetString)(PyObject *, const char *);
    PyObject *(*PyRun_StringFlags)(const char *, int, PyObject *, PyObject *, PyCompilerFlags *);
    PyObject *(*PyEval_EvalCode)(PyObject *, PyObject *, PyObject *);
    PyObject *(*PyEval_GetBuiltins)(void);
    PyObject *(*PyImport_AddModule)(const char *);
    PyObject *(*PyModule_GetDict)(PyObject *);
    PyObject *(*PyDict_New)(void);
    int (*PyDict_SetItemString)(PyObject *, const char *, PyObject *);
    PyObject *(*PyDict_GetItemString)(PyObject *, const char *);
    PyObject *(*PyUnicode_FromString)(const char *);
    const char *(*PyUnicode_AsUTF8AndSize)(PyObject *, Py_ssize_t *);
    PyObject *(*PyBytes_FromStringAndSize)(const char *, Py_ssize_t);
    int (*PyBytes_AsStringAndSize)(PyObject *, char **, Py_ssize_t *);
    PyObject *(*PyLong_FromLong)(long);
    PyObject *(*PyLong_FromVoidPtr)(void *);
    PyObject *(*PyTuple_New)(Py_ssize_t);
    int (*PyTuple_SetItem)(PyObject *, Py_ssize_t, PyObject *);
    PyObject *(*PyTuple_GetItem)(PyObject *, Py_ssize_t);
    PyObject *(*PyList_New)(Py_ssize_t);
    int (*PyList_SetItem)(PyObject *, Py_ssize_t, PyObject *);
    int (*PyObject_SetAttrString)(PyObject *, const char *, PyObject *);
    PyObject *(*PyModuleDef_Init)(PyModuleDef *);
    PyObject *(*PyModule_FromDefAndSpec2)(PyModuleDef *, PyObject *, int);
    int (*PyModule_ExecDef)(PyObject *, PyModuleDef *);
    PyObject *(*PyMarshal_ReadObjectFromString)(const char *, Py_ssize_t);
    PyObject *(*Py_CompileStringExFlags)(const char *, const char *, int, PyCompilerFlags *, int);
    PyObject *(*get_raised_exc)(void);
    void (*set_raised_exc)(PyObject *);
    PyObject *(*object_str)(PyObject *);
    int (*PyErr_ExceptionMatches)(PyObject *);
    PyObject *exc_system_exit;
    PyObject *(*new_ref)(PyObject *);
    void (*dec_ref)(PyObject *);
} PyApi;

static PyApi api;
static void *g_pybase;
static char *g_exe_dir;
static int g_verbose;

static void *resolve_sym(const char *name, int *missing) {
    void *p = g_pybase ? mm_get_export(g_pybase, name) : NULL;
    if (!p) {
        fprintf(stderr, "pycker: missing python314.dll export: %s\n", name);
        if (missing) (*missing)++;
    }
    return p;
}

#define RESOLVE_FN(field, name) do { \
        void *p_ = resolve_sym(name, &missing); \
        if (p_) memcpy(&api.field, &p_, sizeof(p_)); \
    } while (0)

static int pyapi_resolve(void) {
    int missing = 0;
    void *p;

    RESOLVE_FN(PyImport_AppendInittab, "PyImport_AppendInittab");
    RESOLVE_FN(PyConfig_InitIsolatedConfig, "PyConfig_InitIsolatedConfig");
    RESOLVE_FN(PyConfig_SetString, "PyConfig_SetString");
    RESOLVE_FN(PyConfig_SetArgv, "PyConfig_SetArgv");
    RESOLVE_FN(PyConfig_Clear, "PyConfig_Clear");
    RESOLVE_FN(PyStatus_Exception, "PyStatus_Exception");
    RESOLVE_FN(PyStatus_Exit, "PyStatus_Exit");
    RESOLVE_FN(Py_InitializeFromConfig, "Py_InitializeFromConfig");
    RESOLVE_FN(Py_FinalizeEx, "Py_FinalizeEx");
    RESOLVE_FN(Py_GetVersion, "Py_GetVersion");
    RESOLVE_FN(PyErr_Print, "PyErr_Print");
    RESOLVE_FN(PyErr_Occurred, "PyErr_Occurred");
    RESOLVE_FN(PyErr_SetString, "PyErr_SetString");
    RESOLVE_FN(PyRun_StringFlags, "PyRun_StringFlags");
    RESOLVE_FN(PyEval_EvalCode, "PyEval_EvalCode");
    RESOLVE_FN(PyEval_GetBuiltins, "PyEval_GetBuiltins");
    RESOLVE_FN(PyImport_AddModule, "PyImport_AddModule");
    RESOLVE_FN(PyModule_GetDict, "PyModule_GetDict");
    RESOLVE_FN(PyDict_New, "PyDict_New");
    RESOLVE_FN(PyDict_SetItemString, "PyDict_SetItemString");
    RESOLVE_FN(PyDict_GetItemString, "PyDict_GetItemString");
    RESOLVE_FN(PyUnicode_FromString, "PyUnicode_FromString");
    RESOLVE_FN(PyUnicode_AsUTF8AndSize, "PyUnicode_AsUTF8AndSize");
    RESOLVE_FN(PyBytes_FromStringAndSize, "PyBytes_FromStringAndSize");
    RESOLVE_FN(PyBytes_AsStringAndSize, "PyBytes_AsStringAndSize");
    RESOLVE_FN(PyLong_FromLong, "PyLong_FromLong");
    RESOLVE_FN(PyLong_FromVoidPtr, "PyLong_FromVoidPtr");
    RESOLVE_FN(PyTuple_New, "PyTuple_New");
    RESOLVE_FN(PyTuple_SetItem, "PyTuple_SetItem");
    RESOLVE_FN(PyTuple_GetItem, "PyTuple_GetItem");
    RESOLVE_FN(PyList_New, "PyList_New");
    RESOLVE_FN(PyList_SetItem, "PyList_SetItem");
    RESOLVE_FN(PyObject_SetAttrString, "PyObject_SetAttrString");
    RESOLVE_FN(PyModuleDef_Init, "PyModuleDef_Init");
    RESOLVE_FN(PyModule_FromDefAndSpec2, "PyModule_FromDefAndSpec2");
    RESOLVE_FN(PyModule_ExecDef, "PyModule_ExecDef");
    RESOLVE_FN(PyMarshal_ReadObjectFromString, "PyMarshal_ReadObjectFromString");
    RESOLVE_FN(Py_CompileStringExFlags, "Py_CompileStringExFlags");
    RESOLVE_FN(get_raised_exc, "PyErr_GetRaisedException");
    RESOLVE_FN(set_raised_exc, "PyErr_SetRaisedException");
    RESOLVE_FN(object_str, "PyObject_Str");
    RESOLVE_FN(PyErr_ExceptionMatches, "PyErr_ExceptionMatches");
    p = resolve_sym("PyExc_SystemExit", &missing);
    if (p) api.exc_system_exit = *(PyObject **)p;
    RESOLVE_FN(new_ref, "Py_NewRef");
    RESOLVE_FN(dec_ref, "Py_DecRef");

    p = resolve_sym("_Py_NoneStruct", &missing);
    api.none = (PyObject *)p;
    p = resolve_sym("PyExc_ImportError", &missing);
    if (p) api.exc_import_error = *(PyObject **)p;
    p = resolve_sym("PyExc_SystemError", &missing);
    if (p) api.exc_system_error = *(PyObject **)p;
    p = resolve_sym("PyModule_Type", &missing);
    api.module_type = (PyTypeObject *)p;
    p = resolve_sym("PyModuleDef_Type", &missing);
    api.moduledef_type = (PyTypeObject *)p;

    if (missing) {
        fprintf(stderr, "pycker: %d python API symbols could not be resolved\n", missing);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Python bootstrap source (executed inside the encodings exec slot)    */
/* ------------------------------------------------------------------ */

static const char kBootstrapSrc[] =
"import sys, marshal, _pycker\n"
"_boot = sys.modules.get('importlib._bootstrap') or sys.modules.get('_frozen_importlib')\n"
"ModuleSpec = _boot.ModuleSpec\n"
"class _PycLoader:\n"
"    def __init__(self, fullname, is_pkg, filename, data):\n"
"        self.fullname = fullname\n"
"        self.is_pkg = is_pkg\n"
"        self.filename = filename\n"
"        self.data = data\n"
"    def create_module(self, spec):\n"
"        return None\n"
"    def exec_module(self, module):\n"
"        code = marshal.loads(self.data[16:])\n"
"        module.__file__ = self.filename\n"
"        if self.is_pkg:\n"
"            module.__path__ = [self.filename.replace('\\\\', '/').rsplit('/', 1)[0]]\n"
"        exec(code, module.__dict__)\n"
"    def is_package(self, fullname):\n"
"        return self.is_pkg\n"
"    def get_filename(self, fullname=None):\n"
"        return self.filename\n"
"    def get_source(self, fullname=None):\n"
"        return None\n"
"    def get_code(self, fullname=None):\n"
"        return marshal.loads(self.data[16:])\n"
"class _ExtLoader:\n"
"    def __init__(self, fullname, filename, data):\n"
"        self.fullname = fullname\n"
"        self.filename = filename\n"
"        self.data = data\n"
"    def create_module(self, spec):\n"
"        return _pycker.load_extension(self.fullname, self.data, spec)\n"
"    def exec_module(self, module):\n"
"        pass\n"
"    def is_package(self, fullname):\n"
"        return False\n"
"    def get_filename(self, fullname=None):\n"
"        return self.filename\n"
"class _MemoryFinder:\n"
"    def find_spec(self, fullname, path=None, target=None):\n"
"        ent = _pycker.lookup(fullname)\n"
"        if ent is None:\n"
"            return None\n"
"        kind, is_pkg, filename, data = ent\n"
"        if kind == 2:\n"
"            return ModuleSpec(fullname, _ExtLoader(fullname, filename, data), origin=filename, is_package=False)\n"
"        loader = _PycLoader(fullname, bool(is_pkg), filename, data)\n"
"        spec = ModuleSpec(fullname, loader, origin=filename, is_package=bool(is_pkg))\n"
"        spec.has_location = True\n"
"        return spec\n"
"sys.meta_path.insert(0, _MemoryFinder())\n";

/* ------------------------------------------------------------------ */
/* Runtime import tracing (opt-in, build-time trimming aid)             */
/* ------------------------------------------------------------------ */

/* PYCKER_TRACE_IMPORTS=<file>  (or "1" -> <exe dir>\<exe name>.imports.txt)
   appends the name of every module the app actually resolves from the pack
   (stdlib pyc, local app module or pyd) to <file>, one per line. Imports
   performed from C (pyd initialization) and dynamic import_module() calls
   go through the same lookup, so they are recorded too. These names can be
   fed back to `pycker build --trim --imports <file>` as extra trim seeds.

   Tracing is disabled unless the variable is set; a normal build never
   touches the disk. */

static int g_trace_state;      /* 0 = not initialised, 1 = writing, -1 = off */
static FILE *g_trace_fp;

static FILE *trace_open(void) {
    const char *v = getenv("PYCKER_TRACE_IMPORTS");
    if (!v || !*v || (v[0] == '0' && v[1] == 0)) return NULL;
    wchar_t path[MAX_PATH * 2];
    if (strcmp(v, "1") == 0) {
        wchar_t exe[MAX_PATH];
        DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) {
            fprintf(stderr, "pycker: PYCKER_TRACE_IMPORTS: cannot determine exe path\n");
            return NULL;
        }
        size_t len = wcslen(exe);
        if (len > 4 && _wcsicmp(exe + len - 4, L".exe") == 0) len -= 4;
        if (len + 13 >= MAX_PATH * 2) return NULL;
        wmemcpy(path, exe, len);
        wcscpy(path + len, L".imports.txt");
    } else {
        if (MultiByteToWideChar(CP_UTF8, 0, v, -1, path, MAX_PATH * 2) <= 0) {
            fprintf(stderr, "pycker: PYCKER_TRACE_IMPORTS: invalid output path\n");
            return NULL;
        }
    }
    FILE *fp = _wfopen(path, L"ab");
    if (!fp) fprintf(stderr, "pycker: PYCKER_TRACE_IMPORTS: cannot open output file\n");
    return fp;
}

static void trace_import(const char *name) {
    if (g_trace_state < 0) return;
    if (g_trace_state == 0) {
        g_trace_fp = trace_open();
        if (!g_trace_fp) { g_trace_state = -1; return; }
        g_trace_state = 1;
    }
    fprintf(g_trace_fp, "%s\n", name);
    fflush(g_trace_fp);   /* keep the trace even if the app crashes or exits hard */
}

/* ------------------------------------------------------------------ */
/* _pycker builtin module                                               */
/* ------------------------------------------------------------------ */

static PyObject *pp_lookup(PyObject *self, PyObject *arg) {
    (void)self;
    const char *name = api.PyUnicode_AsUTF8AndSize(arg, NULL);
    if (!name) return NULL;

    int is_pkg = 0;
    const PackEntry *e = pack_find_app_mod(name, &is_pkg);
    int is_app = (e != NULL);
    if (!e) e = pack_find_mod(name, &is_pkg);
    int kind;
    char fname[1400];
    if (e) {
        kind = 1;
        int n = (int)e->name_len - 4; /* strip ".pyc" */
        if (n < 0) n = 0;
        if (is_app) {
            char rel[300];
            int rn = n;
            if (rn > (int)sizeof(rel) - 1) rn = (int)sizeof(rel) - 1;
            for (int i = 0; i < rn; i++) {
                char c = e->name[i];
                rel[i] = (c == '/') ? '\\' : c;
            }
            rel[rn] = 0;
            if (g_exe_dir)
                _snprintf(fname, sizeof(fname), "%s\\%s.py", g_exe_dir, rel);
            else
                _snprintf(fname, sizeof(fname), "<pycker>/app/%s.py", rel);
        } else {
            _snprintf(fname, sizeof(fname), "<pycker>/Lib/%.*s", n, e->name);
        }
        fname[sizeof(fname) - 1] = 0;
    } else {
        e = pack_find_pyd(name);
        if (!e) return api.new_ref(api.none);
        kind = 2;
        is_pkg = 0;
        _snprintf(fname, sizeof(fname), "<pycker>/DLLs/%s", e->name);
        fname[sizeof(fname) - 1] = 0;
    }
    trace_import(name);

    PyObject *t = api.PyTuple_New(4);
    if (!t) return NULL;
    if (api.PyTuple_SetItem(t, 0, api.PyLong_FromLong(kind)) < 0 ||
        api.PyTuple_SetItem(t, 1, api.PyLong_FromLong(is_pkg ? 1 : 0)) < 0 ||
        api.PyTuple_SetItem(t, 2, api.PyUnicode_FromString(fname)) < 0 ||
        api.PyTuple_SetItem(t, 3, api.PyBytes_FromStringAndSize((const char *)e->data, (Py_ssize_t)e->size)) < 0) {
        api.dec_ref(t);
        return NULL;
    }
    return t;
}

static PyObject *pp_load_extension(PyObject *self, PyObject *args) {
    (void)self;
    if (!args || PyTuple_GET_SIZE(args) != 3) {
        api.PyErr_SetString(api.exc_system_error, "_pycker.load_extension(name, data, spec)");
        return NULL;
    }
    PyObject *oname = api.PyTuple_GetItem(args, 0);
    PyObject *odata = api.PyTuple_GetItem(args, 1);
    PyObject *spec = api.PyTuple_GetItem(args, 2);
    const char *fullname = api.PyUnicode_AsUTF8AndSize(oname, NULL);
    char *blob = NULL;
    Py_ssize_t blob_len = 0;
    if (!fullname || api.PyBytes_AsStringAndSize(odata, &blob, &blob_len) < 0) return NULL;

    /* short name + PyInit symbol */
    const char *shortname = strrchr(fullname, '.');
    shortname = shortname ? shortname + 1 : fullname;
    char sym[220];
    _snprintf(sym, sizeof(sym), "PyInit_%s", shortname);
    sym[sizeof(sym) - 1] = 0;
    for (char *c = sym; *c; c++) if (*c == '-') *c = '_';

    char lower[200];
    _snprintf(lower, sizeof(lower), "%s.pyd", shortname);
    lower[sizeof(lower) - 1] = 0;
    for (char *c = lower; *c; c++) if (*c >= 'A' && *c <= 'Z') *c += 32;

    void *base = NULL;
    if (mm_in_disk_mode()) {
        wchar_t dir[MAX_PATH], full[MAX_PATH + 160];
        if (get_exe_dir_w(dir, MAX_PATH)) {
            _snwprintf(full, MAX_PATH + 160, L"%ls\\pyembed\\%hs", dir, lower);
            full[MAX_PATH + 159] = 0;
            HMODULE h = LoadLibraryExW(full, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
            if (h) base = (void *)h;
        }
    }
    if (!base) base = mm_load_blob(lower, (const uint8_t *)blob, (size_t)blob_len);
    if (!base) {
        char msg[300];
        _snprintf(msg, sizeof(msg), "pycker: failed to load extension %s", fullname);
        msg[sizeof(msg) - 1] = 0;
        api.PyErr_SetString(api.exc_import_error, msg);
        return NULL;
    }

    void *symaddr = mm_get_export(base, sym);
    if (!symaddr) {
        char msg[300];
        _snprintf(msg, sizeof(msg), "pycker: %s does not export %s", fullname, sym);
        msg[sizeof(msg) - 1] = 0;
        api.PyErr_SetString(api.exc_import_error, msg);
        return NULL;
    }

    PyObject *m = ((PyObject *(*)(void))symaddr)();
    if (!m) {
        if (!api.PyErr_Occurred()) {
            char msg[300];
            _snprintf(msg, sizeof(msg), "pycker: initialization of %s failed without an exception", fullname);
            msg[sizeof(msg) - 1] = 0;
            api.PyErr_SetString(api.exc_import_error, msg);
        }
        return NULL;
    }
    if (api.PyErr_Occurred()) return NULL;

    if (Py_TYPE(m) == api.moduledef_type) {
        PyModuleDef *def = (PyModuleDef *)m;
        PyObject *mod = api.PyModule_FromDefAndSpec2(def, spec, PYTHON_API_VERSION);
        if (!mod) return NULL;
        if (api.PyModule_ExecDef(mod, def) < 0) {
            api.dec_ref(mod);
            return NULL;
        }
        return mod;
    }
    if (Py_TYPE(m) == api.module_type) {
        /* single-phase init module: hand it back as-is */
        return m;
    }
    api.PyErr_SetString(api.exc_system_error, "pycker: extension init did not return a module or PyModuleDef");
    return NULL;
}

static PyMethodDef pp_methods[] = {
    {"lookup", pp_lookup, METH_O, "lookup a stdlib pyc / pyd entry by module name"},
    {"load_extension", pp_load_extension, METH_VARARGS, "map a pyd from memory and run its PyInit"},
    {NULL, NULL, 0, NULL},
};

static PyModuleDef pycker_def = {
    PyModuleDef_HEAD_INIT,
    "_pycker",
    "pycker embedded runtime helper",
    0,
    pp_methods,
    NULL, NULL, NULL, NULL,
};

static PyObject *PyInit__pycker(void) {
    return api.PyModuleDef_Init(&pycker_def);
}

/* ------------------------------------------------------------------ */
/* builtin "encodings" bootstrap shim                                   */
/* ------------------------------------------------------------------ */

static int encodings_exec(PyObject *m) {
    PyObject *dict = api.PyModule_GetDict(m);

    /* __path__ so submodule imports (encodings.aliases, ...) work */
    PyObject *path = api.PyList_New(1);
    if (!path) return -1;
    api.PyList_SetItem(path, 0, api.PyUnicode_FromString("<pycker>/Lib/encodings"));
    if (api.PyObject_SetAttrString(m, "__path__", path) < 0) { api.dec_ref(path); return -1; }
    api.dec_ref(path);

    if (api.PyDict_SetItemString(dict, "__file__", api.PyUnicode_FromString("<pycker>/Lib/encodings/__init__.pyc")) < 0) return -1;
    if (api.PyDict_SetItemString(dict, "__package__", api.PyUnicode_FromString("encodings")) < 0) return -1;

    /* 1. install the memory import hook (runs in fresh globals) */
    PyObject *g = api.PyDict_New();
    if (!g) return -1;
    api.PyDict_SetItemString(g, "__builtins__", api.PyEval_GetBuiltins());
    PyObject *r = api.PyRun_StringFlags(kBootstrapSrc, Py_file_input, g, g, NULL);
    api.dec_ref(g);
    if (!r) {
        fprintf(stderr, "pycker: bootstrap failed:\n");
        api.PyErr_Print();
        api.PyErr_SetString(api.exc_import_error, "pycker: memory import bootstrap failed");
        return -1;
    }
    api.dec_ref(r);

    if (g_verbose) fprintf(stderr, "[py] bootstrap installed\n");

    /* 2. execute the real encodings/__init__.pyc inside this module */
    const PackEntry *e = pack_find_name("encodings/__init__.pyc");
    if (!e || e->size < 17) {
        api.PyErr_SetString(api.exc_import_error, "pycker: encodings/__init__.pyc missing from pack");
        return -1;
    }
    PyObject *code = api.PyMarshal_ReadObjectFromString((const char *)e->data + 16, (Py_ssize_t)(e->size - 16));
    if (!code) return -1;
    PyObject *res = api.PyEval_EvalCode(code, dict, dict);
    api.dec_ref(code);
    if (!res) return -1;
    api.dec_ref(res);
    return 0;
}

static PyModuleDef_Slot enc_slots[] = {
    {Py_mod_exec, (void *)encodings_exec},
    {0, NULL},
};

static PyModuleDef encodings_def = {
    PyModuleDef_HEAD_INIT,
    "encodings",
    NULL,
    0,
    NULL,
    enc_slots,
    NULL, NULL, NULL,
};

static PyObject *PyInit_encodings(void) {
    return api.PyModuleDef_Init(&encodings_def);
}

/* ------------------------------------------------------------------ */
/* host entry points                                                    */
/* ------------------------------------------------------------------ */

static char *wide_to_utf8(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0) return NULL;
    char *s = (char *)malloc((size_t)n);
    if (!s) return NULL;
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    return s;
}

static void print_pystatus(const char *what, PyStatus st) {
    fprintf(stderr, "pycker: %s failed\n", what);
    if (st.func) fprintf(stderr, "  func: %s\n", st.func);
    if (st.err_msg) fprintf(stderr, "  error: %s\n", st.err_msg);
    if (st.exitcode) fprintf(stderr, "  exitcode: %d\n", st.exitcode);
    if (stub_is_gui()) {
        char buf[1200];
        _snprintf(buf, sizeof(buf), "%s failed\n%s%s%s", what,
                  st.func ? st.func : "", st.func ? ": " : "",
                  st.err_msg ? st.err_msg : "");
        buf[sizeof(buf) - 1] = 0;
        stub_message_box("Pycker - startup failed", buf);
    }
}

/* Print the pending exception; in GUI builds also show it in a message box
   (there is no console to read it from). SystemExit is never boxed: it is a
   normal exit request that PyErr_Print turns into a process exit. */
static void report_exception(void) {
    int is_exit = 0;
    if (api.PyErr_ExceptionMatches && api.exc_system_exit) {
        is_exit = api.PyErr_ExceptionMatches(api.exc_system_exit);
    }
    if (!is_exit && stub_is_gui() && api.get_raised_exc && api.set_raised_exc && api.object_str) {
        PyObject *ex = api.get_raised_exc();   /* steals and clears */
        if (ex) {
            PyObject *s = api.object_str(ex);
            const char *msg = s ? api.PyUnicode_AsUTF8AndSize(s, NULL) : NULL;
            api.set_raised_exc(ex);           /* steals, restores */
            if (msg) stub_message_box("Pycker - unhandled exception", msg);
            if (s) api.dec_ref(s);
        }
    }
    api.PyErr_Print();
}

int pyhost_start(const wchar_t *exe_path, int argc, wchar_t **argv) {
    const char *v = getenv("PYCKER_VERBOSE");
    g_verbose = (v && *v && *v != '0');

    {
        wchar_t dir[MAX_PATH];
        if (get_exe_dir_w(dir, MAX_PATH)) g_exe_dir = wide_to_utf8(dir);
    }

    g_pybase = mm_get_or_load("python314.dll");
    if (!g_pybase) {
        fprintf(stderr, "pycker: cannot load python314.dll\n");
        return -1;
    }
    if (g_verbose) fprintf(stderr, "[py] python314.dll at %p (%s mode)\n", g_pybase, mm_in_disk_mode() ? "disk" : "memory");
    if (pyapi_resolve() != 0) return -1;

    if (api.PyImport_AppendInittab("_pycker", PyInit__pycker) < 0) {
        fprintf(stderr, "pycker: PyImport_AppendInittab(_pycker) failed\n");
        return -1;
    }
    if (api.PyImport_AppendInittab("encodings", PyInit_encodings) < 0) {
        fprintf(stderr, "pycker: PyImport_AppendInittab(encodings) failed\n");
        return -1;
    }

    PyConfig config;
    api.PyConfig_InitIsolatedConfig(&config);
    config.isolated = 1;
    config.use_environment = 0;
    config.site_import = 0;
    config.write_bytecode = 0;
    config.parse_argv = 0;
    config.install_signal_handlers = 1;
    config.configure_c_stdio = 0;
    config.user_site_directory = 0;
    /* empty, explicit module search path: nothing on disk is consulted */
    config.module_search_paths_set = 1;

    PyStatus st = api.PyConfig_SetString(&config, &config.program_name, exe_path);
    if (api.PyStatus_Exception(st)) { print_pystatus("PyConfig_SetString(program_name)", st); return -1; }
    st = api.PyConfig_SetArgv(&config, (Py_ssize_t)argc, argv);
    if (api.PyStatus_Exception(st)) { print_pystatus("PyConfig_SetArgv", st); return -1; }

    st = api.Py_InitializeFromConfig(&config);
    if (api.PyStatus_Exception(st)) {
        print_pystatus("Py_InitializeFromConfig", st);
        if (st.exitcode) api.PyStatus_Exit(st.exitcode);
        return -1;
    }
    api.PyConfig_Clear(&config);

    /* sys.dllhandle normally refers to python314.dll, which the Windows
       loader does not know about when we mapped it ourselves. Point it at the
       main executable so GetModuleFileName(sys.dllhandle) keeps working
       (sysconfig, zoneinfo, ...). */
    {
        PyObject *sysmod = api.PyImport_AddModule("sys");
        if (sysmod) {
            PyObject *h = api.PyLong_FromVoidPtr((void *)GetModuleHandleW(NULL));
            if (h) {
                api.PyObject_SetAttrString(sysmod, "dllhandle", h);
                api.dec_ref(h);
            }
        }
    }

    if (g_verbose) {
        unsigned long long vec;
        __asm__("movq %%gs:0x58, %0" : "=r"(vec));
        DWORD tidx = *(DWORD *)((uint8_t *)g_pybase + 0x5fbc40);
        uint8_t *blk = (uint8_t *)(uintptr_t)((void **)(uintptr_t)vec)[tidx];
        fprintf(stderr, "[py] interpreter ready: %s", api.Py_GetVersion());
        fprintf(stderr, "[py] python314 tls_index=%lu block=%p\n", (unsigned long)tidx, (void *)blk);
        if (blk) {
            fprintf(stderr, "[py] tls block bytes:");
            for (int i = 0; i < 40; i++) fprintf(stderr, " %02x", blk[i]);
            fprintf(stderr, "\n");
        }
    }
    return 0;
}

int pyhost_run_app(const wchar_t *exe_path) {
    (void)exe_path;
    const PackEntry *app = pack_find_app();
    if (!app) {
        fprintf(stderr, "pycker: no entry script in pack\n");
        return 1;
    }

    /* __file__ = <exe_dir>\<script name> (a conventional, nonexistent path) */
    wchar_t dir[MAX_PATH];
    char *dir_u8 = NULL;
    if (get_exe_dir_w(dir, MAX_PATH)) dir_u8 = wide_to_utf8(dir);
    char fname[1200];
    _snprintf(fname, sizeof(fname), "%s\\%s", dir_u8 ? dir_u8 : ".", app->name);
    fname[sizeof(fname) - 1] = 0;
    free(dir_u8);

    char *src = (char *)malloc((size_t)app->size + 1);
    if (!src) return 1;
    memcpy(src, app->data, (size_t)app->size);
    src[app->size] = 0;

    PyObject *mainmod = api.PyImport_AddModule("__main__");
    if (!mainmod) { report_exception(); free(src); return 1; }
    PyObject *dict = api.PyModule_GetDict(mainmod);

    api.PyDict_SetItemString(dict, "__builtins__", api.PyEval_GetBuiltins());
    api.PyDict_SetItemString(dict, "__file__", api.PyUnicode_FromString(fname));
    api.PyDict_SetItemString(dict, "__cached__", api.new_ref(api.none));
    api.PyDict_SetItemString(dict, "__loader__", api.new_ref(api.none));
    api.PyDict_SetItemString(dict, "__spec__", api.new_ref(api.none));

    if (g_verbose) fprintf(stderr, "[py] running %s\n", fname);

    PyObject *code = api.Py_CompileStringExFlags(src, fname, Py_file_input, NULL, -1);
    free(src);
    if (!code) {
        report_exception();
        return 1;
    }
    PyObject *res = api.PyEval_EvalCode(code, dict, dict);
    api.dec_ref(code);
    if (!res) {
        report_exception(); /* SystemExit terminates the process here */
        return 1;
    }
    api.dec_ref(res);
    return 0;
}

void pyhost_finalize(void) {
    if (api.Py_FinalizeEx) {
        int rc = api.Py_FinalizeEx();
        if (g_verbose) fprintf(stderr, "[py] Py_FinalizeEx -> %d\n", rc);
    }
}