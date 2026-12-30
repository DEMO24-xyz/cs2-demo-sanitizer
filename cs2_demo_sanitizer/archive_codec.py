"""Bounded, single-frame Zstandard streams for demo archives."""

from contextlib import contextmanager

import zstandard as zstd

MAX_OUTPUT_SIZE = 4 * 1024**3
MAX_WINDOW_SIZE = 64 * 1024**2
_COMPRESSED_CHUNK = 1024
_SINGLE_BYTES = tuple(bytes([value]) for value in range(256))


class _Reader:
    def __init__(self, raw, max_output_size):
        self.raw = raw
        self.limit = max_output_size
        self.total = 0
        self.pending = bytearray()
        self.finished = False
        header = bytearray()
        while len(header) < 18:
            part = raw.read(18 - len(header))
            if not part:
                break
            header.extend(part)
        try:
            params = zstd.get_frame_parameters(header)
            if params.dict_id:
                raise ValueError("Zstandard dictionaries are not supported")
            if params.window_size > MAX_WINDOW_SIZE:
                raise ValueError("Zstandard window exceeds limit")
            if (
                params.content_size not in (zstd.CONTENTSIZE_UNKNOWN, zstd.CONTENTSIZE_ERROR)
                and params.content_size > self.limit
            ):
                raise ValueError("decoded archive exceeds limit")
            self.content_size = params.content_size
            self.decoder = zstd.ZstdDecompressor().decompressobj()
            self._decode(bytes(header))
        except zstd.ZstdError as exc:
            raise ValueError("invalid Zstandard frame") from exc

    def _decode(self, data):
        try:
            result = self.decoder.decompress(data)
        except zstd.ZstdError as exc:
            raise ValueError("invalid Zstandard frame") from exc
        self.total += len(result)
        if self.total > self.limit:
            raise ValueError("decoded archive exceeds limit")
        self.pending.extend(result)
        if self.decoder.eof:
            if self.decoder.unused_data or self.raw.read(1):
                raise ValueError("trailing data after Zstandard frame")
            self.finished = True

    def read(self, n=-1):
        if n is None or n < 0:
            raise ValueError("a bounded read size is required")
        while len(self.pending) < n and not self.finished:
            data = self.raw.read(_COMPRESSED_CHUNK)
            if not data:
                raise ValueError("truncated Zstandard frame")
            self._decode(data)
        if not n or not self.pending:
            result = b""
        elif n == 1:
            result = _SINGLE_BYTES[self.pending[0]]
        elif n >= len(self.pending):
            result = bytes(self.pending)
        else:
            with memoryview(self.pending) as pending_view:
                with pending_view[:n] as requested_view:
                    result = bytes(requested_view)
        del self.pending[:n]
        return result

    def finish(self):
        while not self.finished:
            self.read(65536)
        self.pending.clear()


@contextmanager
def reader(raw, max_output_size=MAX_OUTPUT_SIZE):
    if max_output_size < 0:
        raise ValueError("decoded size limit must be nonnegative")
    stream = _Reader(raw, max_output_size)
    yield stream
    stream.finish()


class _Writer:
    def __init__(self, raw, size):
        self.size = size
        self.total = 0
        self.stream = zstd.ZstdCompressor(write_checksum=True).stream_writer(
            raw, size=size, closefd=False
        )

    def write(self, data):
        if self.total + len(data) > self.size:
            raise ValueError("encoded data exceeds declared size")
        written = self.stream.write(data)
        self.total += written
        return written


@contextmanager
def writer(raw, size):
    if size < 0 or size > MAX_OUTPUT_SIZE:
        raise ValueError("invalid declared size")
    stream = _Writer(raw, size)
    try:
        yield stream
        if stream.total != size:
            raise ValueError("encoded data does not match declared size")
    except BaseException:
        try:
            stream.stream.close()
        except Exception:
            pass
        raise
    else:
        try:
            stream.stream.close()
        except zstd.ZstdError as exc:
            raise ValueError("could not finalize Zstandard frame") from exc
