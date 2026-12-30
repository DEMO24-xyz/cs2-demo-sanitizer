"""Sanitize server voice and player chat messages in place."""

import os

from bitarray import bitarray

_native_scrub = None
_native_rewrite = None
if os.environ.get("DEBUG_PYTHON_ONLY") != "1":
    try:
        from ._packet_native import scrub as _native_scrub
        from . import _packet_native

        _native_rewrite = getattr(_packet_native, "rewrite", None)
    except ModuleNotFoundError as exc:
        # The packet extension imports the voice parser through Cython's C API.
        if exc.name not in {__package__ + "._packet_native", __package__ + "._voice_native"}:
            raise


VOICE_DATA = 47
_VOICE_WIRES = {1: 2, 2: 0, 3: 0, 4: 1, 5: 0, 6: 0, 7: 0, 8: 0, 9: 0}


def _sanitize_voice(payload):
    from .demo import fields
    from .silence import sanitize_audio

    seen = set()
    audio = None
    for number, wire, _, end, value in fields(payload):
        if _VOICE_WIRES.get(number) != wire or number in seen:
            raise ValueError("unexpected or duplicate voice field")
        seen.add(number)
        if number == 1:
            audio = value
            stop = end
    if audio is None:
        raise ValueError("missing voice audio")
    replacement = sanitize_audio(audio)
    if len(replacement) != len(audio):
        raise ValueError("sanitization changed audio length")
    return payload[: stop - len(audio)] + replacement + payload[stop:]


_CHAT_TYPES = {117, 118, 119, 305, 306}


def _sanitize_chat(payload, msg_type):
    """Zero player-authored text without changing protobuf field lengths."""
    from .demo import fields

    if msg_type in (118, 306):
        # SayText2 uses a format token and parameters for both player chat and
        # game notices. The second parameter is the player's message.
        is_chat = any(n == 2 and w == 0 and value for n, w, _, _, value in fields(payload))
        is_chat |= any(
            n == 3 and w == 2 and b"Cstrike_Chat_" in value for n, w, _, _, value in fields(payload)
        )
        if not is_chat:
            return payload
        target = 5 if msg_type == 118 else 4
    elif msg_type in (117, 305):
        if any(n == 3 and w == 0 and not value for n, w, _, _, value in fields(payload)):
            return payload
        target = 2
    else:
        target = 3

    result = None
    occurrence = 0
    for number, wire, _, end, value in fields(payload):
        if number != target or wire != 2:
            continue
        occurrence += 1
        if msg_type == 306 and occurrence != 2:
            continue
        if any(value):
            if result is None:
                result = bytearray(payload)
            result[end - len(value) : end] = bytes(len(value))
    return bytes(result) if result is not None else payload


def scrub(data: bytes) -> tuple[bytes, int]:
    """Retain message headers, bit offsets, metadata and trailing packet bits."""
    if _native_scrub is not None and isinstance(data, bytes):
        return _native_scrub(data)
    return _scrub_python(data)


def _scrub_python(data):
    bits = None
    total = len(data) * 8
    pos = 0
    count = 0

    def read(n):
        nonlocal pos
        if pos + n > total:
            raise ValueError("truncated packet message header")
        offset = pos & 7
        start = pos >> 3
        if n == 6 or n == 8:
            result = data[start] >> offset
            if offset + n > 8:
                result |= data[start + 1] << (8 - offset)
            result &= (1 << n) - 1
        else:
            size = (offset + n + 7) >> 3
            result = (int.from_bytes(data[start : start + size], "little") >> offset) & (
                (1 << n) - 1
            )
        pos += n
        return result

    while total - pos > 7:
        value = read(6)
        selector = value & 48
        msg_type = value & 15
        if selector == 16:
            msg_type |= read(4) << 4
        elif selector == 32:
            msg_type |= read(8) << 4
        elif selector == 48:
            msg_type |= read(28) << 4

        length = 0
        for i in range(5):
            byte = read(8)
            if i == 4 and (byte & 0xF0):
                raise ValueError("packet message length exceeds uint32")
            length |= (byte & 127) << (7 * i)
            if not byte & 128:
                break
        else:
            raise ValueError("invalid packet message length")
        end = pos + length * 8
        if end > total:
            raise ValueError("truncated packet message payload")
        payload_start = pos
        pos = end
        if msg_type == VOICE_DATA or msg_type in _CHAT_TYPES:
            # Header reads always use the original input. Only message payloads
            # change, and they never overlap later headers.
            if bits is None:
                bits = bitarray(endian="little")
                bits.frombytes(data)
            payload = bits[payload_start:end].tobytes()
            clean = (
                _sanitize_voice(payload)
                if msg_type == VOICE_DATA
                else _sanitize_chat(payload, msg_type)
            )
            if clean != payload:
                replacement = bitarray(endian="little")
                replacement.frombytes(clean)
                bits[payload_start:end] = replacement
                count += 1
    return (bits.tobytes() if count else data), count
