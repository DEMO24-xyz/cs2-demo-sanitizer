import io
import random
import struct
import tempfile
import unittest
from pathlib import Path

import zstandard

from tests.fixtures import demo, field, message, voice
from verify_sanitized import audit_files, audit_streams
from cs2_demo_sanitizer.demo import MAGIC, encode, run, scrub_stream


class WriteOnlyOutput(io.BytesIO):
    def read(self, *args):
        raise AssertionError('output must not be read')

    def readable(self):
        return False


class FastScrubTests(unittest.TestCase):
    def test_zstd(self):
        for size in (0, 1, 127, 128, 4096, 16_384):
            payload = random.Random(size).randbytes(size)
            keep = message(55, payload)
            original = demo([voice(), keep])
            expected = demo([voice(silent=True), keep])
            with self.subTest(size=size):
                source = zstandard.ZstdCompressor(write_checksum=True).compress(original)
                output = WriteOnlyOutput()
                summary = scrub_stream(io.BufferedReader(io.BytesIO(source)), output, verify=False)
                self.assertEqual(summary.messages, 3)
                result = output.getvalue()
                params = zstandard.get_frame_parameters(result)
                self.assertFalse(params.has_checksum)
                decoder = zstandard.ZstdDecompressor().decompressobj()
                result = decoder.decompress(result)
                self.assertTrue(decoder.eof)
                self.assertEqual(decoder.unused_data, b'')
                self.assertEqual(params.content_size, len(result))
                self.assertEqual(result, expected)

    def test_chat_only_sanitization_preserves_metadata(self):
        metadata = field(3, b'Cstrike_Chat_All')
        original = demo([message(118, metadata + field(5, b'hello'))])
        expected = demo([message(118, metadata + field(5, bytes(5)))])
        output = io.BytesIO()
        archive = zstandard.ZstdCompressor().compress(original)
        summary = scrub_stream(io.BufferedReader(io.BytesIO(archive)), output)
        actual = zstandard.ZstdDecompressor().decompress(output.getvalue())
        self.assertEqual((summary.messages, summary.affected), (3, 3))
        self.assertEqual(actual, expected)
        result = audit_streams(io.BytesIO(original), io.BytesIO(actual))
        self.assertEqual((result.chats, result.chats_cleared, result.voices), (3, 3, 0))

    def test_plain_input_is_rejected(self):
        with self.assertRaises(ValueError):
            scrub_stream(io.BufferedReader(io.BytesIO(demo([voice()]))), WriteOnlyOutput())

    def test_malformed_input(self):
        original = demo([voice()])
        archive = zstandard.ZstdCompressor(write_checksum=True).compress(original)
        for source in (zstandard.ZstdCompressor().compress(b'bad demo'),
                       zstandard.ZstdCompressor().compress(original[:-1]), archive[:-1], archive + b'junk',
                       archive[:-1] + bytes([archive[-1] ^ 1])):
            with self.subTest(source=source[-10:]), self.assertRaises(ValueError):
                scrub_stream(io.BufferedReader(io.BytesIO(source)), WriteOnlyOutput(), verify=False)


class DemoTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / "source.dem.zst"
        self.output = Path(tmp.name) / "clean.dem.zst"

    def test_rewrite_and_offsets(self):
        keep = message(55, b"entity data")
        original = demo([voice(), keep])
        self.source.write_bytes(zstandard.ZstdCompressor().compress(original))
        source_bytes = self.source.read_bytes()
        self.assertEqual(run(self.source).messages, 3)
        self.assertFalse(self.output.exists())
        self.assertEqual(run(self.source, self.output).affected, 3)
        self.assertEqual(self.source.read_bytes(), source_bytes)
        self.assertEqual(zstandard.ZstdDecompressor().decompress(self.output.read_bytes()), demo([voice(silent=True), keep]))
        other = self.output.with_name("second.dem.zst")
        self.assertEqual(run(self.output, other).messages, 0)
        self.assertEqual(other.read_bytes(), self.output.read_bytes())

    def test_invalid_input_never_published(self):
        good = demo([voice()])
        for data in (good[:-1], b"bad", good + b"x", MAGIC + bytes(8) + good[16:]):
            self.source.write_bytes(zstandard.ZstdCompressor().compress(data))
            with self.assertRaises(ValueError):
                run(self.source, self.output)
            self.assertEqual(list(self.source.parent.iterdir()), [self.source])

    def test_no_overwrite(self):
        self.source.write_bytes(zstandard.ZstdCompressor().compress(demo([])))
        self.output.write_bytes(b"existing")
        for target in (self.source, self.output):
            with self.assertRaises(FileExistsError):
                run(self.source, target)
        self.assertEqual(self.output.read_bytes(), b"existing")


def varint_field(number, value):
    return encode(number * 8) + encode(value)


def audit_voice(audio, speaker=b'12345678', rate=48000):
    inner = (varint_field(1, 2) + field(2, audio) + varint_field(5, rate)
             + varint_field(7, 1) + field(8, encode(len(audio)) + bytes(3)))
    return field(1, inner) + b'\x21' + speaker


def audit_fixture(payload):
    return demo([message(3, b'unchanged'), message(47, payload), message(8, b'end')])


class SanitizedAuditTests(unittest.TestCase):
    # One valid 10 ms silent CELT packet padded to 50 bytes.
    silence = bytes.fromhex('f3 41 2d ff fe') + bytes(45)

    def test_chat_types_and_mixed_voice(self):
        cases = {
            117: (field(2, b'hello'), field(2, bytes(5))),
            118: (varint_field(2, 1) + field(5, b'hello'), varint_field(2, 1) + field(5, bytes(5))),
            119: (field(3, b'hello'), field(3, bytes(5))),
            305: (field(2, b'hello'), field(2, bytes(5))),
            306: (varint_field(2, 1) + field(4, b'name') + field(4, b'hello'),
                  varint_field(2, 1) + field(4, b'name') + field(4, bytes(5))),
        }
        for kind, (original, cleared) in cases.items():
            with self.subTest(kind=kind):
                before = demo([message(kind, original), voice()])
                after = demo([message(kind, cleared), voice(silent=True)])
                result = audit_streams(io.BytesIO(before), io.BytesIO(after))
                self.assertEqual((result.chats, result.chats_cleared, result.voices), (3, 3, 3))
                for invalid in (original, cleared[:-1] + b'x'):
                    with self.assertRaises(ValueError):
                        audit_streams(io.BytesIO(before), io.BytesIO(demo([message(kind, invalid), voice(silent=True)])))

    def test_chat_notices_and_unrelated_edits(self):
        notices = [(117, varint_field(3, 0) + field(2, b'notice')),
                   (305, varint_field(3, 0) + field(2, b'notice')),
                   (118, field(5, b'notice')),
                   (306, field(4, b'name') + field(4, b'notice'))]
        for kind, payload in notices:
            with self.subTest(kind=kind):
                data = demo([message(kind, payload)])
                result = audit_streams(io.BytesIO(data), io.BytesIO(data))
                self.assertEqual((result.chats, result.chats_cleared), (0, 0))
                with self.assertRaises(ValueError):
                    audit_streams(io.BytesIO(data), io.BytesIO(demo([message(kind, payload[:-1] + b'X')])))
        data = demo([message(55, b'unchanged')])
        with self.assertRaises(ValueError):
            audit_streams(io.BytesIO(data), io.BytesIO(demo([message(55, b'unchangeX')])))

    def test_already_cleared_chat_count(self):
        data = demo([message(119, field(3, bytes(5)))])
        result = audit_streams(io.BytesIO(data), io.BytesIO(data))
        self.assertEqual((result.chats, result.chats_cleared), (3, 0))

    def test_valid_unaligned_voice_and_zstd(self):
        data = audit_fixture(audit_voice(self.silence))
        result = audit_streams(io.BytesIO(data), io.BytesIO(data))
        self.assertEqual(result.duration_samples, {480: 3})
        self.assertEqual((result.voices, result.audio_fields, result.types[47]), (3, 3, 3))
        with tempfile.TemporaryDirectory() as directory:
            a = Path(directory) / 'a.dem.zst'
            a.write_bytes(zstandard.ZstdCompressor().compress(data))
            self.assertEqual(audit_files(a, a).voices, 3)

    def test_actual_tone_and_multibyte_packet_size(self):
        original = demo([voice()])
        silent = demo([voice(silent=True)])
        self.assertEqual(audit_streams(io.BytesIO(original), io.BytesIO(silent)).voices, 3)
        with self.assertRaises(ValueError):
            audit_streams(io.BytesIO(original), io.BytesIO(original))
        large = audit_fixture(audit_voice(bytes.fromhex('f3 41 7c ff fe') + bytes(124)))
        self.assertEqual(audit_streams(io.BytesIO(large), io.BytesIO(large)).voices, 3)

    def test_rejects_hidden_field_metadata_and_padding(self):
        original = audit_fixture(audit_voice(self.silence))
        invalid = [field(15, bytes(len(audit_voice(self.silence)))),
                   audit_voice(self.silence, speaker=b'12345679'),
                   audit_voice(self.silence[:-1] + b'X'),
                   audit_voice(self.silence, rate=24000)]
        for payload in invalid:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                audit_streams(io.BytesIO(original), io.BytesIO(audit_fixture(payload)))

    def test_rejects_bad_offsets_and_truncation(self):
        original = audit_fixture(audit_voice(self.silence))
        candidate = bytearray(original)
        candidate[8:12] = struct.pack('<I', 0)
        for broken in (bytes(candidate), original[:-1], original + b'x'):
            with self.assertRaises(ValueError):
                audit_streams(io.BytesIO(original), io.BytesIO(broken))
