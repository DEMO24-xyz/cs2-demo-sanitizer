"""Replace the supported CS2 Opus voice layout with encoded silence.

The replacement is a 10 ms mono CELT frame encoded by libopus, repacketized
with RFC 6716 code-3 padding. No original codec bytes are retained.
"""

_VOICE_AUDIO_SCHEMA = {1: 0, 2: 2, 3: 0, 4: 0, 5: 0, 7: 0, 8: 2, 9: 5}


def _silent_packet(length):
    # libopus's 48 kHz mono 10 ms all-zero frame, followed by zero padding.
    if length == 3:
        return b"\xf0\xff\xfe"
    if length < 5 or length > 1276:
        raise ValueError("unsupported Opus packet length")
    padding = length - 5
    # Each 255 padding-length octet represents 254 padding bytes.
    extensions, remainder = divmod(padding, 255)
    zero_count = padding - extensions
    return b"\xf3\x41" + b"\xff" * extensions + bytes([remainder]) + b"\xff\xfe" + bytes(zero_count)


def sanitize_audio(audio: bytes) -> bytes:
    """Sanitize a serialized CMsgVoiceAudio, preserving its protobuf layout.

    Only the observed mono, 48 kHz, 10 ms Opus format is supported. Unknown,
    duplicate or malformed fields are rejected rather than passed through.
    """
    from .demo import _cursor_varint, fields

    seen = {}
    try:
        for number, wire, start, end, value in fields(audio):
            if number in seen or _VOICE_AUDIO_SCHEMA.get(number) != wire:
                raise ValueError("unsupported or duplicate voice audio field")
            seen[number] = value
            if number == 2:
                packet_start, packet_end = end - len(value), end
    except (IndexError, OverflowError) as exc:
        raise ValueError("invalid voice audio field") from exc
    if len(seen) != len(_VOICE_AUDIO_SCHEMA):
        raise ValueError("missing voice audio field")
    if (seen[1], seen[3], seen[5], seen[7]) != (2, 0, 48000, 1):
        raise ValueError("unsupported voice audio format")
    packet = seen[2]
    offsets = seen[8]
    pos = 0
    first, pos = _cursor_varint(offsets, pos)
    second, pos = _cursor_varint(offsets, pos)
    third, pos = _cursor_varint(offsets, pos)
    _, pos = _cursor_varint(offsets, pos)
    if pos != len(offsets) or (first, second, third) != (len(packet), 0, 0):
        raise ValueError("unsupported voice packet framing")
    silent = _silent_packet(len(packet))
    if packet != silent and (not packet or packet[0] not in (0x70, 0xF0)):
        raise ValueError("unsupported Opus packet format")
    return audio[:packet_start] + silent + audio[packet_end:]
