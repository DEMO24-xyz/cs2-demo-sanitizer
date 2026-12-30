"""One-pass compressed-input archive scrubber with a patchable Zstd frame."""

import struct

import xxhash
import zstandard as zstd

from . import archive_codec, demo


class _BodyWriter:
    """Strip the unknown-size streaming frame header while retaining its blocks."""

    def __init__(self, output):
        self.output = output
        self.header = bytearray()
        self.window = None

    def write(self, data):
        length = len(data)
        if self.window is None:
            needed = 6 - len(self.header)
            self.header.extend(data[:needed])
            data = data[needed:]
            if len(self.header) == 6:
                # Unknown size, no dictionary, no checksum, with a window descriptor.
                if self.header[:5] != b"\x28\xb5\x2f\xfd\x00":
                    raise ValueError("unexpected streaming Zstandard header")
                self.window = self.header[5]
        if data:
            if self.output.write(data) != len(data):
                raise OSError("short write to archive")
        return length

    def flush(self):
        pass


def scrub_archive(raw, pending, *, verify=True):
    """Read one compressed input stream and write a seekable archive with optional verification."""
    pending.seek(0)
    pending.truncate()
    # Eight-byte content size, explicit window, and a non-final 16-byte raw block.
    pending.write(b"\x28\xb5\x2f\xfd\xc0\x00" + bytes(8) + b"\x80\x00\x00" + bytes(16))
    body = _BodyWriter(pending)
    compressor = zstd.ZstdCompressor(write_checksum=False, write_content_size=False)
    with compressor.stream_writer(body, closefd=False) as encoder:
        with archive_codec.reader(raw) as stream:
            summary, preamble, digest, size = demo.transform(stream, encoder.write,
                                                              hash_output=verify)
    if body.window is None or size > archive_codec.MAX_OUTPUT_SIZE:
        raise ValueError("invalid encoded archive size or header")
    end = pending.tell()
    pending.seek(5)
    pending.write(bytes([body.window]) + struct.pack("<Q", size))
    pending.seek(17)
    pending.write(preamble)
    if not verify:
        pending.seek(end)
        return summary
    pending.seek(0)
    # The checksum covers the corrected preamble. Hash decoded chunks here,
    # then run the semantic verification once on the finalized archive.
    hasher = xxhash.xxh64()
    with archive_codec.reader(pending) as stream:
        while chunk := stream.read(128 * 1024):
            hasher.update(chunk)
    checksum = hasher.intdigest() & 0xffffffff
    pending.seek(4)
    pending.write(b"\xc4")
    pending.seek(end)
    pending.write(struct.pack("<I", checksum))
    pending.flush()
    pending.seek(0)
    with archive_codec.reader(pending) as stream:
        verified, header, actual, length = demo.transform(stream)
    if verified.messages or (header, actual, length) != (preamble, digest, size):
        raise ValueError("archive failed verification")
    return summary
