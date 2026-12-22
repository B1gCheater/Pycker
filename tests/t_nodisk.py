import sys, os

# Prove the process is self-contained and never writes next to itself or to TEMP.
here = os.path.dirname(sys.executable)
before_here = sorted(os.listdir(here))
tmp = os.environ.get("TEMP")
before_tmp = sorted(os.listdir(tmp)) if tmp else []
print("exe:", sys.executable)
print("cwd:", os.getcwd())
print("__file__:", __file__, "exists:", os.path.exists(__file__))
assert not os.path.exists(__file__)
mode = sys.argv[1] if len(sys.argv) > 1 else "ok"
if mode == "ok":
    after_here = sorted(os.listdir(here))
    after_tmp = sorted(os.listdir(tmp)) if tmp else []
    assert before_here == after_here, (before_here, after_here)
    assert before_tmp == after_tmp, (before_tmp, after_tmp)
    print("no files were created next to the exe or in TEMP")
elif mode == "raise":
    raise ValueError("boom from memory")
elif mode == "exit":
    sys.exit(7)
elif mode == "kbd":
    raise KeyboardInterrupt()
