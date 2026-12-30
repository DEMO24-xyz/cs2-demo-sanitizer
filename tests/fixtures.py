import struct

from bitarray import bitarray
from cramjam import snappy

from cs2_demo_sanitizer.demo import MAGIC, encode


def message(kind, payload):
    bits = bitarray(endian="little")

    def put(value, n):
        bits.extend(bool(value & (1 << i)) for i in range(n))

    if kind < 16:
        put(kind, 6)
    elif kind < 256:
        put((kind & 15) | 16, 6)
        put(kind >> 4, 4)
    elif kind < 4096:
        put((kind & 15) | 32, 6)
        put(kind >> 4, 8)
    else:
        put((kind & 15) | 48, 6)
        put(kind >> 4, 28)
    length = len(payload)
    while length >= 128:
        put((length & 127) | 128, 8)
        length >>= 7
    put(length, 8)
    payload_bits = bitarray(endian="little")
    payload_bits.frombytes(payload)
    bits.extend(payload_bits)
    return bits


def packet(*messages):
    bits = bitarray(endian="little")
    for item in messages:
        bits.extend(item)
    bits.fill()
    return bits.tobytes()


def field(number, value):
    return encode(number * 8 + 2) + encode(len(value)) + value


def frame(kind, data):
    if kind & 64:
        data = bytes(snappy.compress_raw(data))
    return encode(kind) + encode(42) + encode(len(data)) + data


def demo(messages):
    header = frame(1, field(1, MAGIC) + field(6, b"csgo"))
    payload = field(3, packet(*messages)) + field(9, b"preserve")
    body = (header + frame(8, payload) + frame(71, payload)
            + frame(77, field(1, b"tables") + field(2, payload)) + frame(0, b""))
    trailer = frame(79, field(3, packet(message(8, b"spawn"))))
    start = 16 + len(body)
    return (MAGIC + struct.pack("<II", start + len(trailer), start)
            + body + trailer + frame(2, b"\x10\x2a"))




def voice(silent=False, size=48, variant=0):
    """10 ms mono Opus tones encoded at 38.4 kbps, or their silent replacement."""
    tones = (
        'f0b50bfab0edbf0fbf3dfc23b9981c33fff248689a0c0997803fee96773c62f7ee55067106fe474adb30b5845d44312c',
        'f0b4aa6dcf51d6cbbe91fac12935ba08a3d86e6cfc7dcc0994091004172ad1debe929e56cace9c59335a706becddc510',
    )
    data = bytes.fromhex(tones[variant])
    if silent:
        data = b'\xf3\x41' + bytes([size - 5]) + b'\xff\xfe' + bytes(size - 5)
    assert len(data) == size
    audio = (b'\x08\x02' + field(2, data) + b'\x18\0\x20\x01\x28' + encode(48000)
             + b'\x38\x01' + field(8, encode(size) + bytes(3)) + b'\x4d' + bytes(4))
    return message(47, field(1, audio) + b'\x10\x02\x21' + b'12345678')
