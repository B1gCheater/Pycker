import sys, os, platform

print("hello from pycker!")
print("python:", sys.version.split()[0], platform.architecture()[0])
print("argv:", sys.argv)
print("exe:", sys.executable)
print("file:", __file__)
print("prefix:", sys.prefix)
print("path:", sys.path)
print("cwd:", os.getcwd())
print("1+1 =", 1 + 1)
