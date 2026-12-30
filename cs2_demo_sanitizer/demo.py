"""Sanitize player voice messages in CS2 SourceTV demos."""

import hashlib
import os
import struct
import tempfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit

from cramjam import DecompressionError, snappy

from . import archive_codec, packets

MAGIC = b"PBDEMS2\0"
LIMIT = 128 * 1024 * 1024

_native_rewrite = packets._native_rewrite

PACKETS = {7: (3,), 8: (3,), 13: (2, 3), 15: (3,), 18: (2,)}
_PACKET_PATHS = tuple(PACKETS.values())


def read_exact(stream, size):
    if size > LIMIT:
        raise ValueError("oversized frame or field")
    if size <= 0:
        return b""
    chunk = stream.read(size)
    if not chunk:
        raise ValueError("truncated data")
    if len(chunk) >= size:
        return bytes(chunk)
    data = bytearray(chunk)
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            raise ValueError("truncated data")
        data.extend(chunk)
    return bytes(data)


def varint(stream, bits=32):
    value = 0
    for shift in range(0, bits, 7):
        b = read_exact(stream, 1)[0]
        value |= (b & 127) << shift
        if b < 128 and value < 1 << bits:
            return value
    raise ValueError("invalid varint")


def encode(value):
    result = bytearray()
    while value >= 128:
        result.append(128 | (value & 127))
        value >>= 7
    result.append(value)
    return bytes(result)


def _cursor_varint(data, pos, bits=32):
    """Read a bounded varint from an in-memory buffer and return its end."""
    if pos >= len(data):
        raise ValueError("truncated data")
    value = data[pos]
    pos += 1
    if value < 128:
        return value, pos
    value &= 127
    for shift in range(7, bits, 7):
        if pos >= len(data):
            raise ValueError("truncated data")
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128 and value < 1 << bits:
            return value, pos
    raise ValueError("invalid varint")


def fields(data):
    """Yield protobuf field number, wire type, offset after key and value."""
    pos = 0
    total = len(data)
    while pos < total:
        key, pos = _cursor_varint(data, pos)
        number, wire = divmod(key, 8)
        start = pos
        if not number:
            raise ValueError("invalid protobuf key")
        if wire == 0:
            value, pos = _cursor_varint(data, pos, 64)
        elif wire == 2:
            size, pos = _cursor_varint(data, pos)
            if size > LIMIT:
                raise ValueError("oversized frame or field")
            end = pos + size
            if end > total:
                raise ValueError("truncated data")
            value = bytes(data[pos:end])
            pos = end
        elif wire in (1, 5):
            end = pos + (8 if wire == 1 else 4)
            if end > total:
                raise ValueError("truncated data")
            value = bytes(data[pos:end])
            pos = end
        else:
            raise ValueError("unsupported protobuf wire type")
        yield number, wire, start, pos, value


def rewrite(data, path):
    if _native_rewrite is not None and isinstance(data, bytes) and path in _PACKET_PATHS:
        return _native_rewrite(data, path)
    # Splice only the length and value of each affected field.
    parts = []
    count = last = 0
    for number, wire, start, end, value in fields(data):
        if number != path[0]:
            continue
        if wire != 2:
            raise ValueError("unexpected packet field type")
        if len(path) > 1:
            clean, changed = rewrite(value, path[1:])
        else:
            clean, changed = packets.scrub(value)
        if changed:
            if len(clean) != len(value):
                raise ValueError("sanitization changed decoded packet length")
            parts.extend((data[last : end - len(value)], clean))
            last = end
            count += changed
    if not count:
        return data, 0
    parts.append(data[last:])
    return b"".join(parts), count


def unpack(raw, compressed):
    if not compressed:
        return raw
    if snappy.decompress_raw_len(raw) > LIMIT:
        raise ValueError("oversized compressed frame")
    return bytes(snappy.decompress_raw(raw))


def frames(stream):
    offset = 16
    while True:
        first = stream.read(1)
        if not first:
            return
        header = bytearray()

        def read_varint(initial=None):
            value = 0
            for shift in range(0, 32, 7):
                byte = initial if initial is not None else read_exact(stream, 1)
                initial = None
                header.extend(byte)
                value |= (byte[0] & 127) << shift
                if byte[0] < 128 and value < 1 << 32:
                    return value
            raise ValueError("invalid varint")

        command = read_varint(first)
        tick = read_varint()
        length = read_varint()
        raw = read_exact(stream, length)
        yield offset, command, tick, bytes(header), raw
        offset += len(header) + length


@dataclass
class Summary:
    messages: int = 0
    affected: int = 0
    first: int = None
    last: int = None


def transform(stream, emit=None, *, hash_output=True):
    preamble = read_exact(stream, 16)
    if preamble[:8] != MAGIC:
        raise ValueError("expected a Source 2 demo")
    info, trailer = struct.unpack("<II", preamble[8:])
    summary = Summary()
    digest = hashlib.sha256() if hash_output else None
    size = 16
    stopped = finished = False
    for offset, command, tick, header, raw in frames(stream):
        kind = command & ~64
        compressed = command & 64
        if finished or kind > 18 or kind in (10, 11, 14):
            raise ValueError(f"unsupported command {command} at {offset}")
        if (offset == 16) != (kind == 1):
            raise ValueError("expected a single initial file header")
        if stopped and kind not in (15, 2):
            raise ValueError("unexpected command after stop")
        if kind == 1:
            metadata = {n: v for n, _, _, _, v in fields(unpack(raw, compressed))}
            if (
                metadata.get(1) != MAGIC
                or metadata.get(6, b"").rstrip(b"/").split(b"/")[-1] != b"csgo"
            ):
                raise ValueError("expected a CS2 file header")
        elif kind == 0:
            if raw or offset + len(header) != trailer:
                raise ValueError("invalid stop or trailer offset")
            stopped = True
            new_trailer = size + len(header)
        elif kind == 2:
            if not stopped or offset != info:
                raise ValueError("invalid file-info offset")
            finished = True
            new_info = size
        elif kind in PACKETS:
            try:
                clean, changed = rewrite(unpack(raw, compressed), PACKETS[kind])
            except (ValueError, DecompressionError) as error:
                raise ValueError(f"frame {offset}, tick {tick}: {error}") from error
            if changed:
                summary.messages += changed
                summary.affected += 1
                if summary.first is None:
                    summary.first = tick
                summary.last = tick
                original_length = len(raw)
                raw = bytes(snappy.compress_raw(clean)) if compressed else clean
                if len(raw) != original_length:
                    prefix = BytesIO(header)
                    varint(prefix)
                    varint(prefix)
                    header = header[: prefix.tell()] + encode(len(raw))
        for chunk in (header, raw):
            if digest is not None:
                digest.update(chunk)
            if emit is not None:
                emit(chunk)
            size += len(chunk)
    if not finished:
        raise ValueError("missing demo trailer")
    corrected = preamble[:8] + struct.pack("<II", new_info, new_trailer)
    return summary, corrected, digest.digest() if digest is not None else None, size


class HashedInput:
    """Track the original archive bytes, including data changed by the scrubber."""

    def __init__(self, raw):
        self.raw = raw
        self.digest = hashlib.sha256()

    def read(self, size):
        chunk = self.raw.read(size)
        self.digest.update(chunk)
        return chunk


def scrub_archive(raw, pending=None):
    # Count the cleaned byte offsets before writing the non-seekable Zstd frame.
    first = HashedInput(raw)
    with archive_codec.reader(first) as stream:
        plan = transform(stream)
    summary, preamble, digest, size = plan
    if pending is None:
        return summary

    raw.seek(0)
    second = HashedInput(raw)
    if summary.messages:
        with archive_codec.writer(pending, size) as encoder:
            encoder.write(preamble)
            with archive_codec.reader(second) as stream:
                if transform(stream, encoder.write) != plan:
                    raise ValueError("inconsistent demo between passes")
    else:
        # An already clean archive must retain its exact compression and metadata.
        while chunk := second.read(128 * 1024):
            pending.write(chunk)
    if first.digest.digest() != second.digest.digest():
        raise ValueError("source archive changed between passes")

    pending.seek(0)
    with archive_codec.reader(pending) as stream:
        verified, header, actual, length = transform(stream)
    if verified.messages or (header, actual, length) != (preamble, digest, size):
        raise ValueError("archive failed verification")
    return summary


def scrub_stream(stream, output, *, verify=True):
    """Scrub a Zstandard input into a seekable output and return its summary."""
    from .one_pass import scrub_archive as scrub

    return scrub(stream, output, verify=verify)


def run(source, destination=None):
    """Scrub a local demo or a demo fetched from an HTTPS URL."""
    destination = Path(destination) if destination is not None else None
    if destination is not None and not destination.name.lower().endswith(".dem.zst"):
        raise ValueError("output must have a .dem.zst extension")
    if destination is not None and os.path.lexists(destination):
        raise FileExistsError(f"refusing to overwrite {destination}")

    remote = False
    if isinstance(source, str):
        try:
            parsed = urlsplit(source)
        except ValueError:
            raise ValueError("invalid source URL") from None
        if parsed.scheme:
            if parsed.scheme.lower() != "https":
                raise ValueError("only HTTPS source URLs are supported")
            remote = True
        elif source.startswith("//"):
            raise ValueError("source URL must use HTTPS")
    if remote:
        from .sources import open_url

        opened = open_url(source)
    else:
        source_path = Path(source)
        opened = source_path.open("rb")

    with opened as stream:
        if destination is None:
            return scrub_archive(stream)
        with tempfile.NamedTemporaryFile(
            dir=destination.parent, suffix=".partial", delete=False
        ) as pending:
            temp = Path(pending.name)
            try:
                if remote:
                    result = scrub_stream(stream, pending)
                else:
                    result = scrub_archive(stream, pending)
                pending.close()
                # Never replace a destination created during the run.
                os.link(temp, destination)
                return result
            finally:
                temp.unlink(missing_ok=True)
