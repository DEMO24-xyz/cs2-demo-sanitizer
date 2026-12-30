"""Synthetic exact-size Snappy identity encoder benchmark.

Generates seeded records containing random literals and short and long copies.
From the project root run

    PYTHONPATH=. .venv/bin/python benchmarks/identity_snappy.py

To measure another build, use its absolute package parent as PYTHONPATH.
"""

import argparse
import hashlib
import json
import random
import statistics
import time

from cs2_demo_sanitizer import _snappy_native as native

SIZES = (4096, 16384, 65536)
ENCODES = 2


def record(size):
    rng = random.Random(86217 + size)
    data = bytearray(rng.randbytes(256))
    while len(data) < size:
        data.extend(rng.randbytes(rng.randrange(8, 33)))
        for length in (rng.randrange(4, 12), rng.randrange(48, 193)):
            start = rng.randrange(max(0, len(data) - 8192), len(data))
            data.extend(data[start : start + length])
    return bytes(data[:size])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--repeats", type=int, default=7)
    args = parser.parse_args()
    if args.warmups < 0 or args.repeats < 1:
        parser.error("warmups must be nonnegative and repeats must be positive")
    results = []
    for size in SIZES:
        data = record(size)
        # Every byte can be represented in literal fragments within this budget.
        budget = max(1, (size.bit_length() + 6) // 7) + size + (size + 59) // 60
        signature = None
        timings = []
        for iteration in range(args.warmups + args.repeats):
            cpu, wall = time.process_time(), time.perf_counter()
            outputs = [native.encode_identity_block(data, budget) for _ in range(ENCODES)]
            cpu, wall = time.process_time() - cpu, time.perf_counter() - wall
            digest = hashlib.sha256()
            for output in outputs:
                digest.update(output)
            observed = digest.hexdigest()
            if signature is not None and signature != observed:
                raise RuntimeError("encoder output changed between repetitions")
            signature = observed
            if iteration >= args.warmups:
                timings.append({"cpu_s": cpu, "wall_s": wall})
        results.append(
            {
                "size": size,
                "budget": budget,
                "encodes": ENCODES,
                "output_sha256": signature,
                "runs": timings,
                "median_cpu_s": statistics.median(t["cpu_s"] for t in timings),
                "median_wall_s": statistics.median(t["wall_s"] for t in timings),
            }
        )
    print(
        json.dumps(
            {
                "native": native.__file__,
                "warmups": args.warmups,
                "repeats": args.repeats,
                "results": results,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
