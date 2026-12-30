"""Local HTTP streaming benchmark; substitute only the upstream HTTPS source.

Run: .venv/bin/python benchmarks/direct_download.py match.dem.zst
"""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from urllib.parse import urlencode
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PORT = 18775

SERVER = (
    r'''
import asyncio, os, sys, resource
import uvicorn
from cs2_demo_sanitizer import api, api_worker
original = asyncio.create_subprocess_exec
worker = """
from contextlib import contextmanager
import os
from cs2_demo_sanitizer import api_worker
@contextmanager
def source(url):
    with open(os.environ['BENCH_OPENS'], 'a') as marker:
        marker.write('open\\n')
    with open(os.environ['BENCH_SOURCE'], 'rb') as stream:
        yield stream
api_worker.sources.open_restricted_url = source
import resource
try:
    api_worker._main()
finally:
    with open(os.environ['BENCH_CPU'], 'w') as metrics:
        metrics.write(str(sum(resource.getrusage(resource.RUSAGE_SELF)[:2])))
"""
async def spawn(*args, **kwargs):
    return await original(sys.executable, '-c', worker, **kwargs)
api_worker.asyncio.create_subprocess_exec = spawn
stream_job = api.stream_job
async def measured_job(url, on_chunk):
    result = await stream_job(url, on_chunk)
    with open(os.environ['BENCH_SERVER_CPU'], 'w') as metrics:
        metrics.write(str(sum(resource.getrusage(resource.RUSAGE_SELF)[:2])))
    return result
api.stream_job = measured_job
'''
    "uvicorn.run(api.create_app(), host='127.0.0.1', "
    "port=int(os.environ['BENCH_PORT']), log_level='error')\n"
)


def main():
    import tempfile

    source = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        marker = Path(tmp) / "opens"
        env = dict(
            os.environ,
            BENCH_SOURCE=str(source),
            BENCH_CPU=tmp + "/worker",
            BENCH_SERVER_CPU=tmp + "/server",
            BENCH_OPENS=str(marker),
            BENCH_PORT=str(PORT),
        )
        server = subprocess.Popen([sys.executable, "-c", SERVER], cwd=ROOT, env=env)
        peak = [0]
        done = threading.Event()

        def monitor():
            while not done.wait(0.1):
                rows = subprocess.run(
                    ["ps", "-axo", "pid=,ppid=,rss="], capture_output=True, text=True
                ).stdout.splitlines()
                processes = [tuple(map(int, row.split())) for row in rows]
                ids = {server.pid}
                while True:
                    expanded = ids | {pid for pid, ppid, _ in processes if ppid in ids}
                    if expanded == ids:
                        break
                    ids = expanded
                peak[0] = max(peak[0], sum(rss for pid, _, rss in processes if pid in ids))

        watcher = threading.Thread(target=monitor, daemon=True)
        watcher.start()
        try:
            for attempt in range(100):
                try:
                    urllib.request.urlopen("http://127.0.0.1:%d/" % PORT, timeout=1).close()
                    break
                except OSError:
                    if server.poll() is not None:
                        raise RuntimeError("server failed to start")
                    time.sleep(0.1)
            start = time.monotonic()
            query = urlencode({"signedUrl": "https://example.com/" + source.name})
            request = urllib.request.Request("http://127.0.0.1:%d/download?%s" % (PORT, query))
            checkpoints = []
            total = 0
            digest = hashlib.sha256()
            with urllib.request.urlopen(request, timeout=600) as response:
                while True:
                    chunk = response.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    digest.update(chunk)
                    checkpoints.append((total, time.monotonic() - start))
            end = time.monotonic() - start
            first = next((t for n, t in checkpoints if n >= 65536), None)
            halfway = next((t for n, t in checkpoints if n >= total / 2), None)
        finally:
            done.set()
            server.terminate()
            server.wait()
            watcher.join()
        worker = float((Path(tmp) / "worker").read_text())
        parent = float((Path(tmp) / "server").read_text())
        opens = len(marker.read_text().splitlines())
        first_display = f"{first:.3f}s" if first is not None else "n/a"
        halfway_display = f"{halfway:.3f}s" if halfway is not None else "n/a"
        print(
            f"file={source.name} bytes={total} first_64k={first_display} halfway={halfway_display} "
            f"complete={end:.3f}s peak_rss={peak[0] / 1024:.1f}MiB opens={opens} "
            f"worker_cpu={worker:.3f}s server_cpu={parent:.3f}s sha256={digest.hexdigest()}"
        )


if __name__ == "__main__":
    main()
