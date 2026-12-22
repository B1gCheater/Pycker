import sys, threading, time, queue, asyncio, concurrent.futures

# 1. basic threads (exercises per-thread static TLS + TLS callbacks of python314.dll)
N = 8
results = [None] * N
barrier = threading.Barrier(N)
lock = threading.Lock()

def worker(i):
    barrier.wait()
    total = sum(range(i * 1000, (i + 1) * 1000))
    with lock:
        results[i] = total
    return i * 2

threads = [threading.Thread(target=worker, args=(i,)) for i in range(N)]
for t in threads: t.start()
for t in threads: t.join()
assert all(r == sum(range(i * 1000, (i + 1) * 1000)) for i, r in enumerate(results))
print("threads ok")

# 2. ThreadPoolExecutor
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
    vals = list(ex.map(lambda x: x * x, range(20)))
assert vals == [x * x for x in range(20)]
print("thread pool ok")

# 3. queue
q = queue.Queue()
def producer():
    for i in range(100): q.put(i)
def consumer(out):
    while True:
        v = q.get()
        if v is None: break
        out.append(v)
out = []
tp = threading.Thread(target=producer); tc = threading.Thread(target=consumer, args=(out,))
tp.start(); tc.start(); tp.join(); q.put(None); tc.join()
assert out == list(range(100))
print("queue ok")

# 4. asyncio (event loop + tasks on one thread)
async def agen(n):
    for i in range(n):
        await asyncio.sleep(0)
        yield i
async def main():
    xs = [x async for x in agen(10)]
    res = await asyncio.gather(*(asyncio.to_thread(lambda v: v + 1, x) for x in xs))
    return res
res = asyncio.run(main())
assert res == list(range(1, 11)), res
print("asyncio ok")

# 5. exception in a thread must not kill the process
errs = []
def bad():
    try:
        1 / 0
    except ZeroDivisionError as e:
        errs.append(type(e).__name__)
t = threading.Thread(target=bad); t.start(); t.join()
assert errs == ["ZeroDivisionError"]
print("thread exceptions ok")
print("ALL THREAD TESTS PASSED")
