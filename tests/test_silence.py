import ctypes
import ctypes.util
import glob
import os
import unittest

from cs2_demo_sanitizer.demo import encode, fields
from cs2_demo_sanitizer.silence import sanitize_audio


def fixture(packet):
    def blob(number, data):
        return encode(number * 8 + 2) + encode(len(data)) + data
    return (b'\x08\x02' + blob(2, packet) + b'\x18\x00\x20\x01'
            + b'\x28' + encode(48000) + b'\x38\x01'
            + blob(8, encode(len(packet)) + b'\x00\x00\x01')
            + b'\x4d\x00\x00\xb4\xc2')


class SilenceTests(unittest.TestCase):
    def test_preserves_metadata_length_and_repeats(self):
        for n in (31, 50, 150, 255, 256, 260, 511, 1276):
            source = fixture(b'\x70' + b'\x44' * (n - 1))
            result = sanitize_audio(source)
            self.assertEqual(len(result), len(source))
            before = list(fields(source))
            after = list(fields(result))
            for a, b in zip(before, after):
                if a[0] != 2:
                    self.assertEqual(a, b)
            self.assertEqual(sanitize_audio(result), result)

    def test_invalid_formats_rejected(self):
        for source in (b'', fixture(b'\x78' + b'x' * 30), fixture(b'\x70'),
                       fixture(b'\x70' + b'x' * 30) + b'\x08\x02',
                       fixture(b'\x70' + b'x' * 30)[:-1]):
            with self.assertRaises(ValueError):
                sanitize_audio(source)

    def test_generated_packets_decode_to_silence(self):
        paths = []
        found = ctypes.util.find_library('opus')
        if found:
            paths.append(found)
        try:
            import av
            paths += glob.glob(os.path.join(os.path.dirname(av.__file__), '.dylibs', '*opus*'))
        except ImportError:
            pass
        if not paths:
            self.skipTest('libopus not available')
        lib = ctypes.CDLL(paths[0])
        lib.opus_decoder_create.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
        lib.opus_decoder_create.restype = ctypes.c_void_p
        lib.opus_decoder_destroy.argtypes = [ctypes.c_void_p]
        lib.opus_decode.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int,
                                    ctypes.POINTER(ctypes.c_short), ctypes.c_int, ctypes.c_int]
        error = ctypes.c_int()
        decoder = lib.opus_decoder_create(48000, 1, ctypes.byref(error))
        self.assertEqual(error.value, 0)
        try:
            for n in (31, 50, 150, 255, 256, 260, 511, 1276):
                data = next(v for k, _, _, _, v in fields(sanitize_audio(fixture(b'\x70' + b'x'*(n-1)))) if k == 2)
                pcm = (ctypes.c_short * 480)()
                self.assertEqual(lib.opus_decode(decoder, data, len(data), pcm, 480, 0), 480)
                self.assertEqual(max(map(abs, pcm)), 0)
        finally:
            lib.opus_decoder_destroy(decoder)
