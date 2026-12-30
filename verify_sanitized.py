#!/usr/bin/env python3
"""Independently verify voice and player chat sanitization in a demo."""

import argparse
import itertools
from collections import Counter
from contextlib import ExitStack
from dataclasses import dataclass, field
from io import BytesIO
import struct
import sys

from bitarray import bitarray
from cs2_demo_sanitizer import archive_codec, demo


@dataclass
class Audit:
    types: Counter = field(default_factory=Counter)
    duration_samples: Counter = field(default_factory=Counter)
    voices: int = 0
    audio_fields: int = 0
    chats: int = 0
    chats_cleared: int = 0
    affected_frames: int = 0
    snappy_changed: int = 0
    snappy_grown: int = 0


class OpusAudit:
    """Decode both streams and require canonical zero Opus padding."""

    def __init__(self):
        import ctypes
        import ctypes.util
        from pathlib import Path

        self.ctypes = ctypes
        name = ctypes.util.find_library("opus")
        if not name:
            try:
                import av

                candidates = list((Path(av.__file__).parent / ".dylibs").glob("libopus*.dylib"))
                name = str(candidates[0]) if candidates else None
            except ImportError:
                pass
        if not name:
            raise ValueError("independent audit requires libopus")
        self.lib = lib = ctypes.CDLL(name)
        lib.opus_decoder_create.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_int),
        ]
        lib.opus_decoder_create.restype = ctypes.c_void_p
        lib.opus_decoder_destroy.argtypes = [ctypes.c_void_p]
        lib.opus_decode.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ubyte),
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_int16),
            ctypes.c_int,
            ctypes.c_int,
        ]
        lib.opus_packet_unpad.argtypes = [ctypes.POINTER(ctypes.c_ubyte), ctypes.c_int]
        lib.opus_packet_pad.argtypes = [ctypes.POINTER(ctypes.c_ubyte), ctypes.c_int, ctypes.c_int]
        self.decoders = {}

    def close(self):
        for decoder in self.decoders.values():
            self.lib.opus_decoder_destroy(decoder)
        self.decoders.clear()

    def decoder(self, key):
        if key not in self.decoders:
            err = self.ctypes.c_int()
            decoder = self.lib.opus_decoder_create(48000, 1, self.ctypes.byref(err))
            if not decoder or err.value:
                raise ValueError("cannot create Opus decoder")
            self.decoders[key] = decoder
        return self.decoders[key]

    def decode(self, data, key):
        c = self.ctypes
        if not data or len(data) > 1275 * 48:
            raise ValueError("invalid Opus packet length")
        packet = (c.c_ubyte * len(data)).from_buffer_copy(data)
        pcm = (c.c_int16 * 5760)()
        count = self.lib.opus_decode(self.decoder(key), packet, len(data), pcm, 5760, 0)
        if count <= 0:
            raise ValueError("Opus decode failed")
        return count, pcm[:count]

    def check(self, original, candidate, speaker):
        c = self.ctypes
        # Re-encoding padding through libopus catches nonzero unused bytes and
        # noncanonical padding, including bytes hidden in unused packet space.
        padded = (c.c_ubyte * len(candidate)).from_buffer_copy(candidate)
        length = self.lib.opus_packet_unpad(padded, len(candidate))
        if (
            length != 3
            or bytes(padded[:length]) != bytes.fromhex("f0fffe")
            or self.lib.opus_packet_pad(padded, length, len(candidate)) != 0
            or bytes(padded) != candidate
        ):
            raise ValueError("invalid or nonzero Opus padding")
        n, _ = self.decode(original, ("original", speaker))
        m, samples = self.decode(candidate, ("candidate", speaker))
        if n != m:
            raise ValueError("voice duration changed")
        if any(samples):
            raise ValueError("decoded voice is not silent")
        return n


def voice_expected(payload, candidate, audit):
    def fields(data, schema):
        result = list(demo.fields(data))
        seen = set()
        for number, wire, start, end, value in result:
            if number in seen or schema.get(number) != wire:
                raise ValueError("unexpected or duplicate voice field")
            seen.add(number)
        return result

    outer_schema = {1: 2, 2: 0, 3: 0, 4: 1, 5: 0, 6: 0, 7: 0, 8: 0, 9: 0}
    inner_schema = {1: 0, 2: 2, 3: 0, 4: 0, 5: 0, 7: 0, 8: 2, 9: 5}

    def compare(left, right, schema, audio_number, nested):
        a, b = fields(left, schema), fields(right, schema)
        if len(a) != len(b):
            raise ValueError("voice field count changed")
        previous = 0
        replacement = None
        for x, y in zip(a, b):
            number, wire, start, end, value = x
            if x[:4] != y[:4]:
                raise ValueError("voice field layout changed")
            if number == audio_number:
                begin = end - len(value)
                if left[previous:begin] != right[previous:begin]:
                    raise ValueError("voice metadata changed")
                replacement = (value, y[4])
                previous = end
        if left[previous:] != right[previous:]:
            raise ValueError("voice metadata changed")
        if replacement is None:
            raise ValueError("missing recognized audio field")
        if nested:
            audio_fields = fields(replacement[0], inner_schema)
            values = {n: v for n, _, _, _, v in audio_fields}
            if not {1, 2, 5, 7, 8} <= values.keys():
                raise ValueError("missing voice audio field")
            if (values[1], values.get(3, 0), values[5], values[7]) != (2, 0, 48000, 1):
                raise ValueError("unsupported voice codec")
            data = compare(*replacement, inner_schema, 2, False)
            original, candidate_packet = data
            if len(original) != 3 and not 5 <= len(original) <= 1276:
                raise ValueError("unsupported Opus packet length")
            # An already silent packet can have a padded TOC. OpusAudit
            # independently validates canonical silence on every candidate.
            if original != candidate_packet and original[0] not in (0x70, 0xF0):
                raise ValueError("unsupported Opus packet format")
            offsets = BytesIO(values[8])
            sizes = [demo.varint(offsets) for _ in range(4)]
            if offsets.read(1) or sizes[:3] != [len(data[0]), 0, 0]:
                raise ValueError("inconsistent voice packet size")
            return data
        return replacement

    data = compare(payload, candidate, outer_schema, 1, True)
    outer = {n: v for n, _, _, _, v in fields(payload, outer_schema)}
    xuid = outer.get(4, bytes(8))
    speaker = ("xuid", xuid) if any(xuid) else ("client", outer.get(2, 0))
    duration = audit.decoder.check(*data, speaker)
    audit.duration_samples[duration] += 1
    audit.audio_fields += 1


def chat_expected(payload, candidate, kind, audit):
    """Check player text against the original while preserving all metadata."""
    fields = list(demo.fields(payload))
    if kind in (118, 306):
        is_chat = any(n == 2 and w == 0 and value for n, w, _, _, value in fields)
        is_chat |= any(
            n == 3 and w == 2 and b"Cstrike_Chat_" in value for n, w, _, _, value in fields
        )
        target = 5 if kind == 118 else 4
        if not is_chat:
            target = None
    elif kind in (117, 305):
        notice = any(n == 3 and w == 0 and not value for n, w, _, _, value in fields)
        target = None if notice else 2
    else:
        target = 3

    previous = occurrence = 0
    found = False
    for number, wire, _, end, value in fields:
        if number != target or wire != 2:
            continue
        occurrence += 1
        # The repeated parameters of SayText2 include the player's name.
        # Only the second parameter contains their message.
        if kind == 306 and occurrence != 2:
            continue
        found = True
        begin = end - len(value)
        if payload[previous:begin] != candidate[previous:begin]:
            raise ValueError("chat metadata or non-target text changed")
        if any(candidate[begin:end]):
            raise ValueError("player chat text is not cleared")
        previous = end
    if payload[previous:] != candidate[previous:]:
        raise ValueError("chat metadata or non-target text changed")
    if found:
        audit.chats += 1
        audit.chats_cleared += payload != candidate


def packet(original, candidate, audit):
    if len(original) != len(candidate):
        raise ValueError("packet length changed")
    a, b = bitarray(endian="little"), bitarray(endian="little")
    a.frombytes(original)
    b.frombytes(candidate)
    pos = 0
    changed = False

    def read(n):
        nonlocal pos
        if pos + n > len(a):
            raise ValueError("truncated packet header")
        value = sum(int(a[pos + i]) << i for i in range(n))
        pos += n
        return value

    while len(a) - pos > 7:
        start = pos
        code = read(6)
        selector = code & 48
        kind = code & 15
        if selector:
            kind |= read({16: 4, 32: 8, 48: 28}[selector]) << 4
        length = 0
        for i in range(5):
            byte = read(8)
            if i == 4 and byte & 0xF0:
                raise ValueError("packet length exceeds uint32")
            length |= (byte & 127) << (7 * i)
            if not byte & 128:
                break
        else:
            raise ValueError("invalid packet length")
        end = pos + length * 8
        if end > len(a):
            raise ValueError("truncated packet payload")
        audit.types[kind] += 1
        if kind in (47, 117, 118, 119, 305, 306):
            if a[start:pos] != b[start:pos]:
                raise ValueError("message header changed")
            before, after = a[pos:end].tobytes(), b[pos:end].tobytes()
            if kind == 47:
                voice_expected(before, after, audit)
                audit.voices += 1
            else:
                chat_expected(before, after, kind, audit)
            changed |= before != after
        elif a[start:end] != b[start:end]:
            raise ValueError("unrelated message changed")
        pos = end
    if a[pos:] != b[pos:]:
        raise ValueError("packet tail bits changed")
    return changed


def compare_fields(a, b, path, audit):
    if len(a) != len(b):
        raise ValueError("decoded frame length changed")
    left, right = list(demo.fields(a)), list(demo.fields(b))
    if len(left) != len(right):
        raise ValueError("protobuf field count changed")
    previous = 0
    changed = False
    for x, y in zip(left, right):
        number, wire, start, end, value = x
        if x[:4] != y[:4]:
            raise ValueError("protobuf field layout changed")
        if number == path[0]:
            if wire != 2:
                raise ValueError("unexpected packet field type")
            value_start = end - len(value)
            if a[previous:value_start] != b[previous:value_start]:
                raise ValueError("protobuf metadata changed")
            other = y[4]
            changed |= (
                compare_fields(value, other, path[1:], audit)
                if len(path) > 1
                else packet(value, other, audit)
            )
            previous = end
    if a[previous:] != b[previous:]:
        raise ValueError("non-packet frame data changed")
    return changed


def frame_prefix(header):
    stream = BytesIO(header)
    demo.varint(stream)
    demo.varint(stream)
    return header[: stream.tell()]


def _audit_streams(original, candidate, audit):
    preambles = [demo.read_exact(s, 16) for s in (original, candidate)]
    if any(p[:8] != demo.MAGIC for p in preambles):
        raise ValueError("expected Source 2 demos")
    offsets = [struct.unpack("<II", p[8:]) for p in preambles]
    stopped = finished = False
    for pair in itertools.zip_longest(demo.frames(original), demo.frames(candidate)):
        if None in pair:
            raise ValueError("frame count changed")
        a, b = pair
        off, command, tick, header, raw = a
        other_off, other_command, other_tick, other_header, other_raw = b
        kind = command & ~64
        if command != other_command or tick != other_tick:
            raise ValueError("frame command or tick changed")
        if finished or kind > 18 or kind in (10, 11, 14):
            raise ValueError("unsupported or trailing frame")
        if (off == 16) != (kind == 1):
            raise ValueError("expected a single initial file header")
        if stopped and kind not in (15, 2):
            raise ValueError("unexpected frame after stop")
        if kind == 0:
            if (
                raw
                or other_raw
                or any(
                    o + len(h) != expected[1]
                    for o, h, expected in (
                        (off, header, offsets[0]),
                        (other_off, other_header, offsets[1]),
                    )
                )
            ):
                raise ValueError("invalid stop or trailer offset")
            stopped = True
        if kind == 2:
            if not stopped or off != offsets[0][0] or other_off != offsets[1][0]:
                raise ValueError("invalid file-info offset")
            finished = True
        if kind == 1:
            metadata = {n: v for n, _, _, _, v in demo.fields(demo.unpack(raw, command & 64))}
            if (
                metadata.get(1) != demo.MAGIC
                or metadata.get(6, b"").rstrip(b"/").split(b"/")[-1] != b"csgo"
            ):
                raise ValueError("expected CS2 header")
        decoded = demo.unpack(raw, command & 64)
        other_decoded = demo.unpack(other_raw, command & 64)
        changed = (
            compare_fields(decoded, other_decoded, demo.PACKETS[kind], audit)
            if kind in demo.PACKETS
            else False
        )
        if kind not in demo.PACKETS and decoded != other_decoded:
            raise ValueError("non-packet frame changed")
        if changed:
            audit.affected_frames += 1
            if command & 64:
                audit.snappy_changed += len(raw) != len(other_raw)
                audit.snappy_grown += len(other_raw) > len(raw)
        elif raw != other_raw:
            raise ValueError("unaffected frame bytes changed")
        # The command and tick encodings must always be retained; length may
        # change only in a compressed frame with sanitized payload changes.
        if frame_prefix(header) != frame_prefix(other_header):
            raise ValueError("frame header changed")
        if (
            not changed or not command & 64 or len(raw) == len(other_raw)
        ) and header != other_header:
            raise ValueError("frame length header changed unexpectedly")
    if not finished:
        raise ValueError("missing demo trailer")
    return audit


def audit_streams(original, candidate):
    audit = Audit()
    audit.decoder = OpusAudit()
    try:
        return _audit_streams(original, candidate, audit)
    finally:
        audit.decoder.close()


def audit_files(original, candidate):
    with ExitStack() as stack:
        streams = []
        for path in (original, candidate):
            raw = stack.enter_context(open(path, "rb"))
            streams.append(stack.enter_context(archive_codec.reader(raw)))
        return audit_streams(*streams)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original")
    parser.add_argument("candidate")
    args = parser.parse_args()
    try:
        result = audit_files(args.original, args.candidate)
    except Exception as error:
        print(f"audit failed: {error}", file=sys.stderr)
        return 1
    print(
        f"voice messages: {result.voices}; audio fields: {result.audio_fields}; "
        f"affected frames: {result.affected_frames}"
    )
    print(f"player chat messages: {result.chats}; chats cleared: {result.chats_cleared}")
    for samples, count in sorted(result.duration_samples.items()):
        print(
            f"{count} original and sanitized packets of {samples} samples "
            f"({samples / 48:g} ms at 48 kHz)"
        )
    print(f"Snappy stored sizes changed: {result.snappy_changed}; grew: {result.snappy_grown}")
    print("message types: " + ", ".join(f"{k}={v}" for k, v in sorted(result.types.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
