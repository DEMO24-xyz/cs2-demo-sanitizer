import random
import unittest
from io import BytesIO
from unittest.mock import patch

from bitarray import bitarray

from tests.fixtures import message, packet, voice
from cs2_demo_sanitizer import packets
from cs2_demo_sanitizer.demo import LIMIT, _cursor_varint, encode, fields, read_exact, varint
from cs2_demo_sanitizer.packets import scrub


def packet_reference(data):
    bits = bitarray(endian="little")
    bits.frombytes(data)
    total = len(bits)
    pos = count = 0

    def read(n):
        nonlocal pos
        if pos + n > total:
            raise ValueError("truncated packet message header")
        value = 0
        for i in range(n):
            value |= bits[pos + i] << i
        pos += n
        return value

    while total - pos > 7:
        value = read(6)
        selector = value & 48
        kind = value & 15
        if selector == 16:
            kind |= read(4) << 4
        elif selector == 32:
            kind |= read(8) << 4
        elif selector == 48:
            kind |= read(28) << 4
        length = 0
        for i in range(5):
            byte = read(8)
            if i == 4 and byte & 0xf0:
                raise ValueError("packet message length exceeds uint32")
            length |= (byte & 127) << (7 * i)
            if not byte & 128:
                break
        else:
            raise ValueError("invalid packet message length")
        end = pos + length * 8
        if end > total:
            raise ValueError("truncated packet message payload")
        if kind == packets.VOICE_DATA or kind in packets._CHAT_TYPES:
            payload = bits[pos:end].tobytes()
            clean = (packets._sanitize_voice(payload) if kind == packets.VOICE_DATA
                     else packets._sanitize_chat(payload, kind))
            if clean != payload:
                replacement = bitarray(endian="little")
                replacement.frombytes(clean)
                bits[pos:end] = replacement
                count += 1
        pos = end
    return (bits.tobytes() if count else data), count


class FastBitsTests(unittest.TestCase):
    def assert_matches(self, data):
        def outcome(fn):
            try:
                return ("ok", fn(data))
            except ValueError as exc:
                return ("error", str(exc))
        self.assertEqual(outcome(packets._scrub_python), outcome(packet_reference), data.hex())

    def test_selectors_alignments_and_trailing_bits(self):
        # Every reachable header alignment: all header widths are even.
        for prefix_count in range(4):
            for kind in (0, 15, 16, 47, 255, 256, 4095, 4096, 0xffffffff):
                for length in (0, 1, 127, 128):
                    parts = [message(1, b"")] * prefix_count
                    parts.append(message(kind, bytes([42]) * length))
                    data = bytearray(packet(*parts))
                    # Preserve nonzero padding as well as zero padding.
                    padding = (-sum(map(len, parts))) % 8
                    if padding:
                        data[-1] |= ((1 << padding) - 1) << (8 - padding)
                    with patch.object(packets, "_sanitize_voice", side_effect=lambda p: bytes(x ^ 0xff for x in p)):
                        self.assert_matches(bytes(data))

    def test_truncation_and_overflow(self):
        for kind in (0, 16, 256, 4096, 0xffffffff):
            data = packet(message(kind, b"abc"))
            for end in range(len(data) + 1):
                self.assert_matches(data[:end])
        for encoded in ((255, 255, 255, 255, 16), (128, 128, 128, 128, 128),
                        (255, 255, 255, 255, 15), (128,)):
            bits = bitarray('000000', endian='little')
            for byte in encoded:
                bits.extend(bool(byte & (1 << i)) for i in range(8))
            bits.fill()
            self.assert_matches(bits.tobytes())

    def test_random_inputs(self):
        rng = random.Random(827)
        with patch.object(packets, "_sanitize_voice", side_effect=lambda p: p):
            for _ in range(300):
                self.assert_matches(rng.randbytes(rng.randrange(32)))


def field_reference(data):
    stream = BytesIO(data)
    while stream.tell() < len(data):
        key = varint(stream)
        number, wire = divmod(key, 8)
        start = stream.tell()
        if not number:
            raise ValueError("invalid protobuf key")
        if wire == 0:
            value = varint(stream, 64)
        elif wire == 2:
            value = read_exact(stream, varint(stream))
        elif wire in (1, 5):
            value = read_exact(stream, 8 if wire == 1 else 4)
        else:
            raise ValueError("unsupported protobuf wire type")
        yield number, wire, start, stream.tell(), value


def field_outcome(fn, data):
    values = []
    try:
        for item in fn(data):
            values.append(item)
    except ValueError as exc:
        return values, str(exc)
    return values, None


class FieldCursorTests(unittest.TestCase):
    def assert_matches(self, data):
        self.assertEqual(field_outcome(fields, data), field_outcome(field_reference, data), repr(data))

    def test_valid_fields_and_offsets(self):
        data = (b'\x08' + encode(2**64 - 1) + b'\x11abcdefgh' +
                b'\x1a' + encode(130) + bytes(range(130)) + b'\x25abcd')
        for value in (data, bytearray(data), memoryview(data)):
            self.assert_matches(value)
        for end in range(len(data) + 1):
            self.assert_matches(data[:end])

    def test_malformed_fields(self):
        cases = [b'\0', b'\x0b', b'\x08\x80', b'\x0a\x80',
                 b'\x08' + b'\xff' * 9 + b'\x02',
                 b'\x08' + b'\x80' * 10,
                 b'\x80' * 5, b'\xff\xff\xff\xff\x10',
                 b'\x0a' + encode(LIMIT + 1), b'\x0a\x02x',
                 b'\x09abc', b'\x0dabc']
        for data in cases:
            self.assert_matches(data)

    def test_random_differential(self):
        rng = random.Random(429)
        for _ in range(300):
            self.assert_matches(rng.randbytes(rng.randrange(40)))

    def test_varints_at_offsets(self):
        for bits in (32, 64):
            for value in (0, 1, 127, 128, (1 << bits) - 1):
                data = b'prefix' + encode(value) + b'suffix'
                self.assertEqual(_cursor_varint(data, 6, bits), (value, 6 + len(encode(value))))
            for data in (b'\x80', b'\xff' * ((bits + 6) // 7)):
                with self.assertRaises(ValueError) as expected:
                    varint(BytesIO(data), bits)
                with self.assertRaises(ValueError) as actual:
                    _cursor_varint(data, 0, bits)
                self.assertEqual(str(actual.exception), str(expected.exception))


class PacketTests(unittest.TestCase):
    def test_unaligned_and_consecutive_voice(self):
        a, b = message(3, b"abc"), message(300, b"keep")
        voices = [voice(), voice(variant=1)]
        source = packet(a, *voices, b)
        cleaned, count = scrub(source)
        self.assertEqual(count, 2)
        self.assertEqual(cleaned, packet(a, voice(True), voice(True), b))
        self.assertEqual(scrub(cleaned), (cleaned, 0))

    def test_voice_only_and_empty(self):
        self.assertEqual(scrub(packet(voice())), (packet(voice(True)), 1))
        self.assertEqual(scrub(b""), (b"", 0))

    def test_truncation_and_padding(self):
        with self.assertRaises(ValueError):
            scrub(packet(message(47, b"abc"))[:-1])
        data = bytearray(packet(message(1, b"")))
        data[-1] |= 0x80
        self.assertEqual(scrub(bytes(data)), (bytes(data), 0))
        changed = bytearray(packet(voice(), message(16, b"")))
        changed[-1] |= 0x80
        expected = bytearray(packet(voice(True), message(16, b"")))
        expected[-1] |= 0x80
        self.assertEqual(scrub(bytes(changed)), (bytes(expected), 1))

    def test_invalid_voice_payloads(self):
        for payload in (b'', b'\x0a\x01', b'\x0a\x00\x0a\x00',
                        b'\x0a\x00\x7a\x00', b'\x7a\x01x', b'\x52\x00',
                        b'\x08\x00', b'\x8a\x00\x00', b'\x0a\x80',
                        b'\x0a\x00\x20\x01', b'\x0a\x00\x10\x80'):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                packets.scrub(packet(message(47, payload)))
