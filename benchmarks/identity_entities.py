"""Measure native entity updates on a seeded stream of synthetic packets.

From the project root run

    PYTHONPATH=. .venv/bin/python benchmarks/identity_entities.py

To measure another build, set PYTHONPATH to its package parent directory.
Generation, decoder setup and output fingerprinting are outside the timer.
"""

import argparse
import gc
import hashlib
import json
import random
import resource
import statistics
import sys
import time

from cs2_demo_sanitizer import _identity_native as native
from cs2_demo_sanitizer.identity_entities import IdentityEntities, _attribute, _attribute_value
from cs2_demo_sanitizer.identity_paths import _TREE


def codes(node, prefix=()):
    if isinstance(node, int):
        return {node: prefix}
    return codes(node[0], prefix + (0,)) | codes(node[1], prefix + (1,))


CODES = codes(_TREE)
FIXED_WIDTHS = {0: 8, 1: 16, 4: 1, 5: 32, 7: 12, 8: 64, 9: 5, 11: 24}


class Bits:
    def __init__(self):
        self.bits = []

    def put(self, value, width):
        self.bits.extend((value >> i) & 1 for i in range(width))

    def opcode(self, value):
        self.bits.extend(CODES[value])

    def fpvar(self, value):
        if value < 4:
            self.put(1, 1)
            self.put(value, 2)
        elif value < 16:
            self.put(2, 2)
            self.put(value, 4)
        else:
            raise ValueError(value)

    def varint(self, value):
        while value >= 128:
            self.put((value & 127) | 128, 8)
            value >>= 7
        self.put(value, 8)

    def bytes(self):
        out = bytearray((len(self.bits) + 7) // 8)
        for i, bit in enumerate(self.bits):
            out[i // 8] |= bit << (i % 8)
        return bytes(out)


class Aliases:
    def owner(self, value):
        return value ^ 0x01010101

    def steam(self, value):
        return value ^ 0x0101010101010101


def owner(root_count):
    def fixed(width):
        return native.ValueDecoder(native.ValueKind.FIXED, width)

    result = IdentityEntities(Aliases())
    varint = native.ValueDecoder(native.ValueKind.VARINT)
    # Nested attribute and raw value exercise ordered, persistent state.
    result.descriptors = [
        ("scalar", fixed(8), None),
        ("scalar", fixed(16), None),
        ("scalar", varint, None),
        ("pointer", ("child", 0), None),
        ("scalar", fixed(1), None),
        ("scalar", fixed(32), None),
        ("scalar", varint, None),
        ("scalar", fixed(12), None),
        ("scalar", result._fixed_id, None),
        ("scalar", fixed(5), None),
        ("scalar", varint, None),
        ("scalar", fixed(24), None),
        ("scalar", _attribute, None),
        ("scalar", _attribute_value, None),
        ("scalar", fixed(10), None),
        ("scalar", varint, None),
    ]
    result.serializers = {(f"root{i}", 0): list(range(12)) for i in range(root_count)}
    result.serializers[("child", 0)] = list(range(12, 16))
    result.classes = {i: f"root{i}" for i in range(root_count)}
    result.max_classes = root_count
    return result


def update(bits, rng, create, entity, root_count, identity_rate, reused_paths):
    bits.put(0, 6)  # contiguous entity index
    bits.put(2 if create else 0, 2)
    if create:
        bits.put(entity % root_count, root_count.bit_length())
        bits.put(0, 17)
        bits.varint(0)
    # Reused sets contain no identity fields. Values still vary per update.
    if reused_paths is not None:
        paths = reused_paths
    else:
        scalar_fields = rng.sample([0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11], rng.choice([5, 6, 7, 8, 9]))
        if 8 in scalar_fields and rng.random() >= identity_rate:
            scalar_fields.remove(8)
        paths = [(field,) for field in scalar_fields]
        if rng.random() < identity_rate:
            paths.extend([(3, 0), (3, 1)])
            if rng.random() < 0.3:
                paths.extend([(3, 2), (3, 3)])
        paths.sort()
    prev = -1
    depth = 0
    for path in paths:
        root = path[0]
        if len(path) == 2 and not depth:
            delta = root - prev
            bits.opcode(7 if delta == 1 else 9)
            if delta != 1:
                bits.fpvar(delta)
            prev, depth = root, 1
        elif len(path) == 2:
            delta = path[1] - child
            bits.opcode(delta - 1)
        elif depth:
            delta = root - prev
            bits.opcode(29 if delta == 1 else 30)
            if delta != 1:
                bits.fpvar(delta - 1)
            prev, depth = root, 0
        else:
            delta = root - prev
            if delta <= 4:
                bits.opcode(delta - 1)
            else:
                bits.opcode(4)
                bits.fpvar(delta - 5)
            prev = root
        if len(path) == 2:
            child = path[1]
    bits.opcode(39)
    for path in paths:
        if len(path) == 2:
            child = path[1]
            if child == 0:
                bits.varint(317 if rng.random() < 0.65 else 42)
            elif child == 1:
                bits.put(rng.getrandbits(32), 32)
            elif child == 2:
                bits.put(rng.getrandbits(10), 10)
            else:
                bits.varint(rng.randrange(30000))
        else:
            index = path[0]
            if index in (2, 6, 10):
                bits.varint(rng.randrange(30000))
            else:
                width = FIXED_WIDTHS[index]
                bits.put(rng.getrandbits(width), width)
    return len(paths)


def workload(seed, packets, entities, root_count, identity_rate, reuse_rate):
    rng = random.Random(seed)
    reusable = [
        tuple((field,) for field in sorted(rng.sample([0, 1, 2, 4, 5, 6, 7, 9, 10, 11], 7)))
        for _ in range(16)
    ]
    data, fields = [], 0
    for packet in range(packets):
        bits = Bits()
        for entity in range(entities):
            paths = rng.choice(reusable) if rng.random() < reuse_rate else None
            fields += update(
                bits,
                rng,
                packet == 0 or packet % 29 == 0,
                entity + (packet // 29) * entities,
                root_count,
                identity_rate,
                paths,
            )
        data.append((bits.bytes(), len(bits.bits)))
    return data, fields


def run(data, entities, decoder):
    output = []
    for raw, _ in data:
        reader = native.EntityBits(raw)
        native.entity_updates(decoder, reader, entities, False, _attribute, _attribute_value)
        output.append((reader.pos, reader.result()))
    return output


def fingerprint(result, data):
    digest = hashlib.sha256()
    consumed = 0
    for (position, chunk), (_, expected) in zip(result, data):
        if position != expected:
            raise RuntimeError(f"bit position mismatch: {position} != {expected}")
        consumed += position
        digest.update(chunk)
    return consumed, digest.hexdigest()


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def nonnegative(value):
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be nonnegative")
    return number


def probability(value):
    number = float(value)
    if not 0 <= number <= 1:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packets", type=positive, default=4096)
    parser.add_argument("--entities", type=positive, default=25)
    parser.add_argument("--roots", type=positive, default=8, help="number of distinct class roots")
    parser.add_argument("--identity-rate", type=probability, default=0.03)
    parser.add_argument(
        "--reuse-rate",
        type=probability,
        default=0.2,
        help="fraction of updates drawn from a small reusable path pool",
    )
    parser.add_argument("--seed", type=int, default=1729)
    parser.add_argument("--warmups", type=nonnegative, default=1)
    parser.add_argument("--repeats", type=positive, default=5)
    args = parser.parse_args()
    if args.entities > 16384:
        parser.error("--entities must be at most 16384")
    if args.roots > 16384:
        parser.error("--roots must be at most 16384")
    data, fields = workload(
        args.seed,
        args.packets,
        args.entities,
        args.roots,
        args.identity_rate,
        args.reuse_rate,
    )
    signature = None
    for _ in range(args.warmups):
        signature = fingerprint(run(data, args.entities, owner(args.roots)), data)
    timings = []
    for _ in range(args.repeats):
        # The descriptors include a bound method that can keep a previous
        # decoder and its native cache alive until cyclic garbage collection.
        gc.collect()
        decoder = owner(args.roots)
        cpu, elapsed = time.process_time(), time.perf_counter()
        observed = run(data, args.entities, decoder)
        elapsed, cpu = time.perf_counter() - elapsed, time.process_time() - cpu
        del decoder
        observed = fingerprint(observed, data)
        if signature is not None and signature != observed:
            raise RuntimeError("output changed between repetitions")
        signature = observed
        timings.append({"cpu_s": round(cpu, 6), "elapsed_s": round(elapsed, 6)})
    median = statistics.median(t["cpu_s"] for t in timings)
    peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak_rss_mib = peak_rss / (1024 * 1024 if sys.platform == "darwin" else 1024)
    print(
        json.dumps(
            {
                "native": native.__file__,
                "seed": args.seed,
                "packets": args.packets,
                "roots": args.roots,
                "identity_rate": args.identity_rate,
                "reuse_rate": args.reuse_rate,
                "updates": args.packets * args.entities,
                "fields": fields,
                "fields_per_update": round(fields / (args.packets * args.entities), 3),
                "input_bytes": sum(len(raw) for raw, _ in data),
                "consumed_bits": signature[0],
                "output_sha256": signature[1],
                "warmups": args.warmups,
                "runs": timings,
                "median_cpu_s": median,
                "median_wall_s": statistics.median(t["elapsed_s"] for t in timings),
                "updates_per_cpu_s": round(args.packets * args.entities / median)
                if median
                else None,
                "peak_rss_mib": round(peak_rss_mib, 3),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
