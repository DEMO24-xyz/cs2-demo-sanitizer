import errno
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import zstandard as zstd

from tests.fixtures import demo, message, voice
from cs2_demo_sanitizer import archive_codec as codec
from cs2_demo_sanitizer.demo import run, scrub_archive
from cs2_demo_sanitizer.one_pass import scrub_archive as scrub_one_pass


class ShortReads:
    def __init__(self, data):
        self.source = io.BytesIO(data)

    def read(self, n):
        return self.source.read(min(n, 3))


class ArchiveCodecTests(unittest.TestCase):
    def test_round_trip_and_raw_remains_open(self):
        data = b'voice-free demo' * 100
        raw = io.BytesIO()
        with codec.writer(raw, len(data)) as stream:
            stream.write(data[:23])
            stream.write(data[23:])
        self.assertFalse(raw.closed)
        self.assertTrue(zstd.get_frame_parameters(raw.getvalue()).has_checksum)
        source = ShortReads(raw.getvalue())
        with codec.reader(source) as stream:
            self.assertEqual(stream.read(3), data[:3])
            self.assertEqual(stream.read(len(data)), data[3:])
            self.assertEqual(stream.read(1), b'')
        self.assertFalse(source.source.closed)

    def test_empty_frame(self):
        output = io.BytesIO()
        with codec.writer(output, 0):
            pass
        with codec.reader(io.BytesIO(output.getvalue())) as stream:
            self.assertEqual(stream.read(1), b'')

    def test_rejects_truncation_corruption_and_trailing_frames(self):
        frame = zstd.ZstdCompressor(write_checksum=True).compress(b'hello' * 10)
        corrupt = frame[:-1] + bytes([frame[-1] ^ 1])
        for invalid in (frame[:-1], corrupt, frame + b'x', frame + frame, b'bad'):
            with self.subTest(invalid=invalid[-10:]):
                with self.assertRaises(ValueError):
                    with codec.reader(io.BytesIO(invalid)) as stream:
                        stream.read(1)

    def test_output_limit_with_unknown_content_size(self):
        frame = zstd.ZstdCompressor(write_content_size=False).compress(b'x' * 100)
        with self.assertRaises(ValueError):
            with codec.reader(io.BytesIO(frame), max_output_size=99) as stream:
                stream.read(1)

    def test_writer_preserves_original_exception(self):
        with self.assertRaisesRegex(RuntimeError, "original"):
            with codec.writer(io.BytesIO(), 10) as stream:
                stream.write(b'a')
                raise RuntimeError("original")

    def test_rejects_large_window(self):
        frame = zstd.ZstdCompressor().compress(b'x' * 2048)
        with patch.object(codec, 'MAX_WINDOW_SIZE', 1024), self.assertRaises(ValueError):
            with codec.reader(io.BytesIO(frame)):
                pass

    def test_declared_size_must_match(self):
        for size, data in ((3, b'ab'), (1, b'ab')):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    with codec.writer(io.BytesIO(), size) as stream:
                        stream.write(data)


class SinglePassInput:
    """Expose bounded, short reads without any seek or tell operations."""

    def __init__(self, data):
        self.stream = io.BytesIO(data)

    def read(self, size=-1):
        if size < 0:
            raise AssertionError("input reads must be bounded")
        return self.stream.read(min(size, 37))


class OnePassTests(unittest.TestCase):
    def assert_matches_existing(self, original):
        archive = zstd.ZstdCompressor(write_checksum=True).compress(original)
        expected = io.BytesIO()
        expected_summary = scrub_archive(io.BytesIO(archive), expected)
        output = io.BytesIO()
        summary = scrub_one_pass(SinglePassInput(archive), output)
        self.assertEqual(summary, expected_summary)

        result = output.getvalue()
        parameters = zstd.get_frame_parameters(result)
        self.assertTrue(parameters.has_checksum)
        decoder = zstd.ZstdDecompressor().decompressobj()
        decoded = decoder.decompress(result)
        self.assertTrue(decoder.eof)
        self.assertEqual(decoder.unused_data, b'')
        self.assertEqual(parameters.content_size, len(decoded))
        self.assertEqual(decoded, zstd.ZstdDecompressor().decompress(expected.getvalue()))
        return summary, decoded

    def test_voice_is_sanitized(self):
        keep = message(55, b'entity data')
        summary, decoded = self.assert_matches_existing(demo([voice(), keep]))
        self.assertEqual((summary.messages, summary.affected), (3, 3))
        self.assertEqual(decoded, demo([voice(silent=True), keep]))

    def test_clean_demo(self):
        original = demo([message(55, b'entity data')])
        summary, decoded = self.assert_matches_existing(original)
        self.assertEqual(summary.messages, 0)
        self.assertEqual(decoded, original)

    def test_invalid_input(self):
        original = demo([voice()])
        archive = zstd.ZstdCompressor(write_checksum=True).compress(original)
        broken_checksum = archive[:-1] + bytes([archive[-1] ^ 1])
        for invalid in (archive[:-1], broken_checksum, archive + b'junk', archive + archive,
                        b'not zstd', zstd.ZstdCompressor().compress(b'not a demo'),
                        zstd.ZstdCompressor().compress(original[:-1])):
            with self.subTest(invalid=invalid[-10:]), self.assertRaises(ValueError):
                scrub_one_pass(SinglePassInput(invalid), io.BytesIO())


class ZstdDemoTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.source = self.directory / "source.dem.zst"
        self.output = self.directory / "clean.dem.zst"
        self.keep = message(55, b"entity data")
        self.original = demo([voice(), self.keep])
        self.archive = zstd.ZstdCompressor(write_checksum=True).compress(self.original)
        self.source.write_bytes(self.archive)

    def assert_only_source(self):
        self.assertEqual(set(self.directory.iterdir()), {self.source})
        self.assertEqual(self.source.read_bytes(), self.archive)

    def test_dry_run_creates_no_files(self):
        with patch("tempfile.NamedTemporaryFile", side_effect=AssertionError):
            result = run(self.source)
        self.assertEqual((result.messages, result.affected), (3, 3))
        self.assert_only_source()

    def test_changed_source_between_passes(self):
        # Only the voice payload changes, leaving the cleaned result identical.
        changed = demo([voice(variant=1), self.keep])
        replacement = zstd.ZstdCompressor(write_checksum=True).compress(changed)

        class ChangingInput(io.BytesIO):
            def seek(self, pos):
                super().seek(0)
                self.truncate()
                self.write(replacement)
                return super().seek(pos)

        with self.assertRaisesRegex(ValueError, "changed between passes"):
            scrub_archive(ChangingInput(self.archive), io.BytesIO())

    def test_only_compressed_bytes_written_to_staging(self):
        class WriteAudit(io.BytesIO):
            def write(self, chunk):
                if self.tell() == 0 and chunk:
                    if bytes(chunk[:4]) != zstd.FRAME_HEADER:
                        raise AssertionError("expected a Zstandard frame")
                return super().write(chunk)

        staged = WriteAudit()
        scrub_archive(io.BytesIO(self.archive), staged)
        self.assertEqual(zstd.ZstdDecompressor().decompress(staged.getvalue()),
                         demo([voice(silent=True), self.keep]))

    def test_scrub_preserves_demo_and_second_run_is_identical(self):
        result = run(self.source, self.output)
        self.assertEqual((result.messages, result.affected), (3, 3))
        self.assertEqual(self.source.read_bytes(), self.archive)
        cleaned = zstd.ZstdDecompressor().decompress(self.output.read_bytes())
        self.assertEqual(cleaned, demo([voice(silent=True), self.keep]))
        second = self.directory / "second.dem.zst"
        self.assertEqual(run(self.output, second).messages, 0)
        self.assertEqual(second.read_bytes(), self.output.read_bytes())
        self.assertEqual(set(self.directory.iterdir()), {self.source, self.output, second})

    def test_voice_free_archive_is_copied_byte_for_byte(self):
        self.archive = zstd.ZstdCompressor(level=7, write_checksum=True).compress(demo([self.keep]))
        self.source.write_bytes(self.archive)
        self.assertEqual(run(self.source, self.output).messages, 0)
        self.assertEqual(self.output.read_bytes(), self.archive)
        self.assertEqual(self.source.read_bytes(), self.archive)
        self.assertEqual(set(self.directory.iterdir()), {self.source, self.output})

    def test_invalid_output_suffixes_and_existing_destinations(self):
        for name in ("plain.dem", "plain.zst", "plain.dem.zstd"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                run(self.source, self.directory / name)
            self.assert_only_source()
        with self.assertRaises(FileExistsError):
            run(self.source, self.source)
        self.output.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            run(self.source, self.output)
        self.assertEqual(self.output.read_bytes(), b"existing")
        self.assertEqual(self.source.read_bytes(), self.archive)

    def test_invalid_archives_are_rejected_without_publishing(self):
        broken_checksum = bytearray(self.archive)
        broken_checksum[-1] ^= 1
        cases = {
            "truncated": self.archive[:-1],
            "checksum": bytes(broken_checksum),
            "extra frame": self.archive + zstd.ZstdCompressor().compress(b"extra"),
            "trailing bytes": self.archive + b"garbage",
            "not zstd": b"not a zstd archive",
            "invalid demo": zstd.ZstdCompressor().compress(b"not a demo"),
            "truncated demo": zstd.ZstdCompressor().compress(self.original[:-1]),
        }
        for name, data in cases.items():
            with self.subTest(name=name):
                self.archive = data
                self.source.write_bytes(data)
                with self.assertRaises(ValueError):
                    run(self.source)
                with self.assertRaises(ValueError):
                    run(self.source, self.output)
                self.assert_only_source()

    def test_publication_failure_cleans_staging(self):
        with patch("os.link", side_effect=OSError(errno.ENOSPC, "disk full")):
            with self.assertRaises(OSError):
                run(self.source, self.output)
        self.assert_only_source()
