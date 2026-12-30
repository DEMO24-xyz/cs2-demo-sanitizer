"""Profile forward streaming with a counting discard sink.

    .venv/bin/python benchmarks/profile_cpu.py INPUT --stats /tmp/name.pstats

Use --unprofiled for a baseline.
Use --no-id, --replace or both to measure the corresponding native stream.
"""

import argparse
import cProfile
from pathlib import Path
import sys
from time import perf_counter, process_time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cs2_demo_sanitizer import forward


class CountingSink:
    def __init__(self):
        self.bytes = 0
        self.writes = 0

    def write(self, data):
        size = len(data)
        self.bytes += size
        self.writes += 1
        return size


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--stats", type=Path)
    mode.add_argument("--unprofiled", action="store_true")
    parser.add_argument("--no-id", action="store_true", help="replace player IDs")
    parser.add_argument("--replace", action="store_true", help="use the bundled voice replacement")
    args = parser.parse_args()
    if args.replace:
        from cs2_demo_sanitizer._replacement_stream_native import stream
    else:
        stream = forward.stream
    sink = CountingSink()
    profiler = cProfile.Profile() if args.stats else None
    with args.input.open("rb") as source:
        options = {"no_id": True} if args.no_id else {}
        wall, cpu = perf_counter(), process_time()
        if profiler:
            profiler.runcall(stream, source, sink, **options)
        else:
            stream(source, sink, **options)
        elapsed_wall, elapsed_cpu = perf_counter() - wall, process_time() - cpu
    if profiler:
        profiler.dump_stats(str(args.stats))
    print(
        f"input={args.input} profiled={not args.unprofiled} "
        f"no_id={args.no_id} replace={args.replace} "
        f"wall={elapsed_wall:.3f}s cpu={elapsed_cpu:.3f}s "
        f"bytes={sink.bytes} writes={sink.writes}",
        flush=True,
    )


if __name__ == "__main__":
    main()
