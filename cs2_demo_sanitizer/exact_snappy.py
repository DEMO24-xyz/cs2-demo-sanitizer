"""Bounded exact-size rewriting of raw Snappy blocks.

An unsupported size budget raises ValueError; callers must never fall back to
passing through the original frame when its decoded contents changed.
"""

import os

from cramjam import snappy

_VERIFY_ALL = os.environ.get("DEBUG_VERIFY_SNAPPY") == "1"
_native_transplant = None
_native_transplant_classified = None
if os.environ.get("DEBUG_PYTHON_ONLY") != "1":
    try:
        from ._snappy_native import transplant as _native_transplant
        from . import _snappy_native

        _native_transplant_classified = getattr(_snappy_native, "transplant_classified", None)
    except ModuleNotFoundError as exc:
        if exc.name != __package__ + "._snappy_native":
            raise

MAX_DECODED = 128 * 1024 * 1024
MAX_GAP = 4096
MAX_CHOICES = 8192


def _literal(data):
    n = len(data)
    if not n:
        return b""
    v = n - 1
    if n <= 60:
        return bytes([v << 2]) + data
    width = (v.bit_length() + 7) // 8
    return bytes([(59 + width) << 2]) + v.to_bytes(width, "little") + data


def _parse_header(raw):
    pos = size = shift = 0
    while True:
        if pos >= len(raw) or shift >= 35:
            raise ValueError("invalid Snappy length")
        b = raw[pos]
        pos += 1
        size |= (b & 127) << shift
        if b < 128:
            break
        shift += 7
    if size > MAX_DECODED or size >= 1 << 32:
        raise ValueError("oversized Snappy block")
    return pos, size


def _parse(raw):
    pos, size = _parse_header(raw)
    prefix = raw[:pos]

    def tokens():
        nonlocal pos
        out = 0
        while pos < len(raw):
            start = pos
            tag = raw[pos]
            pos += 1
            kind = tag & 3
            if kind == 0:
                n = tag >> 2
                if n >= 60:
                    width = n - 59
                    if pos + width > len(raw):
                        raise ValueError("truncated literal length")
                    n = int.from_bytes(raw[pos : pos + width], "little")
                    pos += width
                n += 1
                if pos + n > len(raw):
                    raise ValueError("truncated literal")
                data_pos = pos
                pos += n
                offset = 0
            else:
                width = (1, 2, 4)[kind - 1]
                if pos + width > len(raw):
                    raise ValueError("truncated copy")
                if kind == 1:
                    n = 4 + ((tag >> 2) & 7)
                    offset = ((tag & 0xE0) << 3) | raw[pos]
                else:
                    n = 1 + (tag >> 2)
                    offset = int.from_bytes(raw[pos : pos + width], "little")
                pos += width
                data_pos = None
                if not offset or offset > out:
                    raise ValueError("invalid copy offset")
            if out + n > size:
                raise ValueError("decoded length exceeded")
            yield (start, pos, out, n, offset, data_pos)
            out += n
        if out != size:
            raise ValueError("decoded length mismatch")

    return prefix, tokens(), size


def _transplant(raw, target, pos, size):
    if _native_transplant is not None and isinstance(raw, bytes) and isinstance(target, bytes):
        return _native_transplant(raw, target, pos, size)
    return _transplant_python(raw, target, pos, size)


def _transplant_python(raw, target, pos, size):
    """Decode tokens and transplant them in one pass over the raw block."""
    result = bytearray(raw)
    out = searches = 0
    conflict = False
    while pos < len(raw):
        start = pos
        tag = raw[pos]
        pos += 1
        kind = tag & 3
        if kind == 0:
            n = tag >> 2
            if n >= 60:
                width = n - 59
                if pos + width > len(raw):
                    raise ValueError("truncated literal length")
                n = int.from_bytes(raw[pos : pos + width], "little")
                pos += width
            n += 1
            if pos + n > len(raw):
                raise ValueError("truncated literal")
            if out + n > size:
                raise ValueError("decoded length exceeded")
            result[pos : pos + n] = target[out : out + n]
            pos += n
        else:
            width = (1, 2, 4)[kind - 1]
            if pos + width > len(raw):
                raise ValueError("truncated copy")
            if kind == 1:
                n = 4 + ((tag >> 2) & 7)
                offset = ((tag & 0xE0) << 3) | raw[pos]
            else:
                n = 1 + (tag >> 2)
                offset = int.from_bytes(raw[pos : pos + width], "little")
            pos += width
            if not offset or offset > out:
                raise ValueError("invalid copy offset")
            if out + n > size:
                raise ValueError("decoded length exceeded")
            # Compare against the target so overlapping copies work too.
            # After a conflict, keep validating the remaining tokens but
            # skip repairs since this block will need the fallback.
            if not conflict and target[out : out + n] != target[out - offset : out - offset + n]:
                searches += 1
                if searches > 256:
                    conflict = True
                else:
                    maximum = (2047, 65535, 65535)[kind - 1]
                    match = target.rfind(target[out : out + n], max(0, out - maximum), out + n - 1)
                    if match < 0 or match >= out:
                        conflict = True
                    else:
                        new_offset = out - match
                        if kind == 1:
                            result[start] = (tag & 0x1F) | ((new_offset >> 8) << 5)
                            result[start + 1] = new_offset & 255
                        else:
                            result[start + 1 : pos] = new_offset.to_bytes(width, "little")
        out += n
    if out != size:
        raise ValueError("decoded length mismatch")
    return None if conflict else bytes(result)


def _choices(target, token):
    _, _, out, n, offset, data_pos = token
    if data_pos is not None:
        data = target[out : out + n]
        # Splits around length-header boundaries cover common padding costs.
        for cut in {1, 2, 59, 60, 61, n // 2, n - 61, n - 60, n - 59, n - 2, n - 1}:
            if 0 < cut < n:
                yield _literal(data[:cut]) + _literal(data[cut:])
    else:
        yield _literal(target[out : out + n])
        if n <= 64 and offset < 1 << 16:
            yield bytes([((n - 1) << 2) | 2]) + offset.to_bytes(2, "little")
        if n <= 64:
            yield bytes([((n - 1) << 2) | 3]) + offset.to_bytes(4, "little")


def _pad(raw, target, desired):
    prefix, tokens, _ = _parse(raw)
    gap = desired - len(raw)
    if gap < 0 or gap > MAX_GAP:
        return None
    if not gap:
        return raw
    # Sparse subset search; each entry refers to a prior token, so no token is
    # used twice. Both state and candidate counts are capped.
    states = {0: None}
    count = 0
    for token in tokens:
        start, end, *_ = token
        options = {}
        for replacement in _choices(target, token):
            delta = len(replacement) - (end - start)
            if 0 < delta <= gap:
                options.setdefault(delta, replacement)
        if not options:
            continue
        previous = list(states.items())
        for total, chain in previous:
            for delta, replacement in options.items():
                count += 1
                if count > MAX_CHOICES * 32:
                    return None
                new = total + delta
                if new <= gap and new not in states:
                    states[new] = (chain, start, end, replacement)
                    if new == gap:
                        patches = []
                        item = states[new]
                        while item is not None:
                            item, a, b, replacement = item
                            patches.append((a, b, replacement))
                        parts = []
                        cursor = 0
                        for a, b, replacement in reversed(patches):
                            parts.extend((raw[cursor:a], replacement))
                            cursor = b
                        parts.append(raw[cursor:])
                        return b"".join(parts)
        if len(states) > MAX_CHOICES:
            return None
    return None


def rewrite(raw: bytes, target: bytes, *, previously_decoded: bool = False) -> bytes:
    """Return a valid raw Snappy block of exactly the original stored size."""
    try:
        pos, size = _parse_header(raw)
        if size != len(target):
            raise ValueError("replacement length mismatch")
        literal_only = False
        if (
            _native_transplant_classified is not None
            and isinstance(raw, bytes)
            and isinstance(target, bytes)
        ):
            result, literal_only = _native_transplant_classified(raw, target, pos, size)
        else:
            result = _transplant(raw, target, pos, size)
        if result is None:
            literal_only = False
            candidate = bytes(snappy.compress_raw(target))
            result = _pad(candidate, target, len(raw))
        if result is None or len(result) != len(raw):
            raise ValueError("unsupported exact-size Snappy block")
        # A previously decoded layout is reusable only when every copy still
        # matches the target at its original offset, including overlapping copies.
        verify = _VERIFY_ALL or not previously_decoded or not literal_only
        if verify and bytes(snappy.decompress_raw(result)) != target:
            raise ValueError("Snappy verification failed")
        return result
    except ValueError:
        raise
    except Exception as error:
        raise ValueError("invalid Snappy block") from error
