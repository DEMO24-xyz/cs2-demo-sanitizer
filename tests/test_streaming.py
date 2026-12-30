import io
import struct
import tempfile
from pathlib import Path
from unittest.mock import patch
import unittest

import zstandard as zstd

from tests.fixtures import demo, message, voice
from cs2_demo_sanitizer import demo as demo_module, forward


class Sink:
    def __init__(self):
        self.chunks = []

    def write(self, data):
        self.chunks.append(bytes(data))
        return len(data)


class ForwardTests(unittest.TestCase):
    def test_raw_and_archive(self):
        original = demo([voice(), message(55, b"entity")])
        for raw in (True, False):
            with self.subTest(raw=raw):
                data = zstd.ZstdCompressor().compress(original)
                sink = Sink()
                self.assertIsNone(forward.stream(io.BytesIO(data), sink, raw=raw))
                result = b"".join(sink.chunks)
                if not raw:
                    with zstd.ZstdDecompressor().stream_reader(io.BytesIO(result)) as reader:
                        result = reader.read()
                self.assertEqual(len(result), len(original))
                self.assertEqual(demo_module.transform(io.BytesIO(result))[0].messages, 0)
                actual = list(demo_module.frames(io.BytesIO(result[16:])))
                expected = list(demo_module.frames(io.BytesIO(demo([voice(silent=True), message(55, b"entity")])[16:])))
                self.assertEqual([demo_module.unpack(f[4], f[1] & 64) for f in actual],
                                 [demo_module.unpack(f[4], f[1] & 64) for f in expected])
                self.assertGreater(len(sink.chunks), 1)

    def test_bad_header_writes_nothing(self):
        data = bytearray(demo([]))
        data[0] = 0
        sink = Sink()
        with self.assertRaises(ValueError):
            forward.stream(io.BytesIO(zstd.ZstdCompressor().compress(data)), sink, raw=True)
        self.assertEqual(sink.chunks, [])

    def test_late_error_leaves_incomplete_archive(self):
        compressed = zstd.ZstdCompressor().compress(demo([])[:-1])
        sink = Sink()
        with self.assertRaises(ValueError):
            forward.stream(io.BytesIO(compressed), sink)
        self.assertTrue(sink.chunks)
        with self.assertRaises(zstd.ZstdError):
            zstd.ZstdDecompressor().decompress(b"".join(sink.chunks))

    def test_unknown_size_streaming_consumer(self):
        original = demo([])
        data = zstd.ZstdCompressor(write_content_size=False).compress(original)
        sink = Sink()
        self.assertIsNone(forward.stream(io.BytesIO(data), sink))
        with zstd.ZstdDecompressor().stream_reader(io.BytesIO(b"".join(sink.chunks))) as reader:
            self.assertEqual(reader.read(), original)

    def test_short_write_fails(self):
        class Short:
            def write(self, data):
                return 0
        with self.assertRaises(OSError):
            forward.stream(io.BytesIO(zstd.ZstdCompressor().compress(demo([]))), Short(), raw=True)

    def test_bad_trailer_rejected(self):
        data = bytearray(demo([]))
        struct.pack_into("<I", data, 8, 1)
        with self.assertRaisesRegex(ValueError, "file-info offset"):
            forward.stream(io.BytesIO(zstd.ZstdCompressor().compress(data)), Sink(), raw=True)


class PublicationTests(unittest.TestCase):
    def test_racing_destination_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.dem.zst"
            destination = Path(directory) / "output.dem.zst"
            archive = zstd.ZstdCompressor().compress(demo([voice()]))
            source.write_bytes(archive)

            def race(staged, target):
                self.assertEqual(Path(target), destination)
                self.assertTrue(Path(staged).exists())
                destination.write_bytes(b"racer")
                raise FileExistsError("destination appeared")

            with patch.object(demo_module.os, "link", side_effect=race) as link:
                with self.assertRaises(FileExistsError):
                    demo_module.run(source, destination)
            link.assert_called_once()
            self.assertEqual(destination.read_bytes(), b"racer")
            self.assertEqual(source.read_bytes(), archive)
            self.assertEqual(set(Path(directory).iterdir()), {source, destination})
