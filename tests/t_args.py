import sys, os, json

print("args ok")
print(json.dumps(sys.argv))
print("__file__:", __file__)
print("__file__ exists on disk:", os.path.exists(__file__))
print("sys.path:", sys.path)
print("cwd:", os.getcwd())
