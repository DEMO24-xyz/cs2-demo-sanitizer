"""Skip Source 2 scalar entity values using flattened serializer metadata.

Encoding decisions follow demoinfocs-golang's sendtables decoder and reader
(https://github.com/markus-wa/demoinfocs-golang), including its quantized-float
flag normalization. The caller resolves field paths and collection structure.
"""

import math
import struct

from .identity import fields, varint
from ._identity_native import ValueDecoder, ValueKind


def _float32(value):
    try:
        return struct.unpack("<f", struct.pack("<f", value))[0]
    except OverflowError:
        raise ValueError("invalid quantized float range")


def _metadata(encoded):
    values = {}
    for number, wire, start, end in fields(encoded):
        if number not in (3, 4, 5, 6):
            continue
        if number in values or wire != (5 if number in (4, 5) else 0):
            raise ValueError("invalid field encoding metadata")
        if wire == 5:
            values[number] = struct.unpack("<f", encoded[start:end])[0]
        else:
            value, pos = varint(encoded, start)
            if pos != end:
                raise ValueError("invalid field encoding integer")
            value &= 0xFFFFFFFF
            values[number] = value - (1 << 32) if value & 0x80000000 else value
    return values


def _fixed(bits):
    return ValueDecoder(ValueKind.FIXED, bits)


_varint = ValueDecoder(ValueKind.VARINT)
_string = ValueDecoder(ValueKind.STRING)
_binary = ValueDecoder(ValueKind.BINARY)
_coord = ValueDecoder(ValueKind.COORD)
_normal = ValueDecoder(ValueKind.NORMAL)


def _quantized(bits, flags, low, high):
    if not math.isfinite(low) or not math.isfinite(high):
        raise ValueError("invalid quantized float range")
    flags &= 0xFFFFFFFF
    if (low == 0 and flags & 1) or (high == 0 and flags & 2):
        flags &= ~4
    if low == 0 and flags & 4:
        flags = (flags | 1) & ~4
    if high == 0 and flags & 4:
        flags = (flags | 2) & ~4
    if low > 0 or high < 0:
        flags &= ~4
    if flags & 8:
        flags &= ~7
    if flags & 3 == 3:
        raise ValueError("conflicting quantized float flags")
    steps = 1 << bits
    if flags & 1:
        high = _float32(high - _float32(_float32(high - low) / _float32(steps)))
    elif flags & 2:
        low = _float32(low + _float32(_float32(high - low) / _float32(steps)))
    if flags & 8:
        delta = max(_float32(high - low), 1.0)
        log = math.ceil(math.log2(delta))
        if log > 31:
            raise ValueError("invalid quantized integer range")
        range2 = 1 << log
        while (1 << bits) <= range2:
            bits += 1
        steps = 1 << bits
        high = _float32(
            _float32(low + _float32(range2)) - _float32(_float32(range2) / _float32(steps))
        )
    span = _float32(high - low)
    high_int = 0xFFFFFFFE if bits == 32 else (1 << bits) - 1
    high_float = _float32(high_int)
    multiplier = high_float if span == 0 else _float32(high_float / span)
    product = _float32(multiplier * span)
    if product > high_float or product > high_int:
        for factor in (0.9999, 0.99, 0.9, 0.8, 0.7):
            multiplier = _float32(_float32(high_float / span) * _float32(factor))
            product = _float32(multiplier * span)
            if product <= high_float and product <= high_int:
                break
    if multiplier == 0:
        raise ValueError("invalid quantized float multiplier")
    # The reference converts steps to uint32 when assigning the multiplier.
    denominator = (steps & 0xFFFFFFFF) - 1
    if denominator < 0:
        denominator = 0xFFFFFFFF
    dec_mul = _float32(1.0 / _float32(denominator))

    def quantize(value):
        if value < low:
            if not flags & 2:
                raise ValueError("quantized value outside range")
            return low
        if value > high:
            if not flags & 1:
                raise ValueError("quantized value outside range")
            return high
        index = int(_float32(_float32(_float32(value - low) * multiplier) + 0.5))
        return _float32(low + _float32(span * _float32(_float32(index) * dec_mul)))

    if flags & 1 and quantize(low) == low:
        flags &= ~1
    if flags & 2 and quantize(high) == high:
        flags &= ~2
    if flags & 4 and quantize(0.0) == 0.0:
        flags &= ~4

    if not flags & 7:
        return _fixed(bits)

    return ValueDecoder(ValueKind.QUANTIZED, bits, flags)


def _float_decoder(encoder, values, quantized_only=False):
    if not quantized_only:
        if encoder == "coord":
            return _coord
        if encoder == "simtime":
            return _varint
        if encoder == "runetime":
            return _fixed(4)
    bits = values.get(3, 0)
    if bits <= 0 or bits >= 32:
        return _fixed(32)
    return _quantized(bits, values.get(6, 0), values.get(4, 0.0), values.get(5, 1.0))


def _vector(decoder, count):
    width = decoder.width
    if width is not None:
        return _fixed(width * count)
    return ValueDecoder(ValueKind.VECTOR, count, child=decoder)


def _qangle(encoder, bits):
    if encoder == "qangle_precise":
        return ValueDecoder(ValueKind.PRECISE_ANGLE)
    if bits:
        return _fixed(3 * (32 if bits >= 32 else bits))
    return ValueDecoder(ValueKind.ANGLE)


_FACTORIES = {
    "float32",
    "CNetworkedQuantizedFloat",
    "uint64",
    "CStrongHandle",
    "Vector",
    "VectorWS",
    "Vector2D",
    "Vector4D",
    "Quaternion",
    "CTransform",
    "QAngle",
}
_NON_INTEGER = {
    "bool",
    "char",
    "CUtlString",
    "CUtlSymbolLarge",
    "CGlobalSymbol",
    "GameTime_t",
    "CUtlBinaryBlock",
    "CBodyComponent",
    "CPhysicsComponent",
    "CLightComponent",
    "CRenderComponent",
    "ResourceId_t",
}


def make_decoder(refs, encoded, base_type):
    """Build a bit-consuming decoder for one scalar or array element."""
    values = _metadata(encoded)
    encoder = refs.get(10, "")
    if refs.get(2) in ("m_flSimulationTime", "m_flAnimTime"):
        encoder = "simtime"
    if (
        encoder in ("fixed8", "fixed16", "fixed32")
        and base_type not in _FACTORIES
        and base_type not in _NON_INTEGER
    ):
        return _fixed(int(encoder[5:]))
    if base_type in ("uint64", "CStrongHandle"):
        return _fixed(64) if encoder == "fixed64" else _varint
    if base_type in ("float32", "CNetworkedQuantizedFloat"):
        return _float_decoder(encoder, values, base_type == "CNetworkedQuantizedFloat")
    counts = {
        "Vector": 3,
        "VectorWS": 3,
        "Vector2D": 2,
        "Vector4D": 4,
        "Quaternion": 4,
        "CTransform": 6,
    }
    if base_type in counts:
        if counts[base_type] == 3 and encoder == "normal":
            return _normal
        return _vector(_float_decoder(encoder, values), counts[base_type])
    if base_type == "QAngle":
        return _qangle(encoder, values.get(3, 0))
    if refs.get(2) == "m_iClip1":
        return _varint
    if base_type in (
        "bool",
        "CBodyComponent",
        "CPhysicsComponent",
        "CLightComponent",
        "CRenderComponent",
    ):
        return _fixed(1)
    if base_type in ("char", "CUtlString", "CUtlSymbolLarge", "CGlobalSymbol"):
        return _string
    if base_type == "CUtlBinaryBlock":
        return _binary
    if base_type == "GameTime_t":
        return _fixed(32)
    return _varint
