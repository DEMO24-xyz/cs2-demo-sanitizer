"""Bounded native parser for packet message framing."""

from libc.stdint cimport uint32_t, uint64_t, uint8_t

from ._identity_proto_native cimport identity_handles
from ._replacement_native cimport Replacement
from ._packet_native cimport edit_chat, edit_identity, finish_tables


cdef inline uint32_t _read(const uint8_t *data, uint64_t total,
                           uint64_t *pos, unsigned int n) except? -1:
    cdef uint64_t start
    cdef unsigned int offset, size, i
    cdef uint64_t value = 0
    if n > total - pos[0]:
        raise ValueError("truncated packet message header")
    start = pos[0] >> 3
    offset = <unsigned int>(pos[0] & 7)
    size = (offset + n + 7) >> 3
    for i in range(size):
        value |= (<uint64_t>data[start + i]) << (8 * i)
    pos[0] += n
    return <uint32_t>((value >> offset) & ((<uint64_t>1 << n) - 1))


cdef Py_ssize_t _scrub_range(
    uint8_t *buf, Py_ssize_t size, Replacement state, object ids, object edits, uint8_t *base
) except -1:
    cdef uint64_t total = <uint64_t>size * 8
    cdef uint64_t pos = 0
    cdef uint64_t end, payload_start
    cdef uint32_t value, selector, msg_type, length, byte
    cdef unsigned int i, shift
    cdef Py_ssize_t count = 0, xuid

    while total - pos > 7:
        value = _read(buf, total, &pos, 6)
        selector = value & 48
        msg_type = value & 15
        if selector == 16:
            msg_type |= _read(buf, total, &pos, 4) << 4
        elif selector == 32:
            msg_type |= _read(buf, total, &pos, 8) << 4
        elif selector == 48:
            msg_type |= _read(buf, total, &pos, 28) << 4

        length = 0
        for i in range(5):
            byte = _read(buf, total, &pos, 8)
            if i == 4 and (byte & 0xf0):
                raise ValueError("packet message length exceeds uint32")
            length |= (byte & 127) << (7 * i)
            if not byte & 128:
                break
        else:
            raise ValueError("invalid packet message length")
        if <uint64_t>length * 8 > total - pos:
            raise ValueError("truncated packet message payload")
        end = pos + <uint64_t>length * 8
        payload_start = pos
        pos = end
        if msg_type == 47:
            shift = <unsigned int>(payload_start & 7)
            xuid = -1
            count += state.edit(buf + (payload_start >> 3), <Py_ssize_t>length, shift, &xuid)
            if ids is not None and xuid >= 0:
                count += edit_identity(
                    buf + (payload_start >> 3) + xuid,
                    8,
                    shift,
                    47,
                    ids,
                    edits,
                    (buf - base) * 8 + <Py_ssize_t>payload_start + xuid * 8
                )
        elif msg_type in (117, 118, 119, 305, 306):
            shift = <unsigned int>(payload_start & 7)
            count += edit_chat(buf + (payload_start >> 3), <Py_ssize_t>length, shift, msg_type)
        if ids is not None and identity_handles(msg_type):
            shift = <unsigned int>(payload_start & 7)
            count += edit_identity(
                buf + (payload_start >> 3),
                <Py_ssize_t>length,
                shift,
                msg_type,
                ids,
                edits,
                (buf - base) * 8 + <Py_ssize_t>payload_start
            )
    if ids is not None and ids.pending_offset is not None:
        count += finish_tables(base, ids, edits)
    return count


cdef uint64_t _varint(const uint8_t *buf, Py_ssize_t end,
                      Py_ssize_t *pos, unsigned int bits) except? -1:
    cdef uint64_t value = 0
    cdef unsigned int shift, byte
    for shift in range(0, bits, 7):
        if pos[0] >= end:
            raise ValueError("truncated data")
        byte = buf[pos[0]]
        pos[0] += 1
        if shift == 28 and bits == 32 and (byte & 0x70):
            raise ValueError("invalid varint")
        if shift == 63 and (byte & 0x7e):
            raise ValueError("invalid varint")
        value |= (<uint64_t>(byte & 127)) << shift
        if byte < 128:
            return value
    raise ValueError("invalid varint")


cdef Py_ssize_t _rewrite_range(
    uint8_t *buf,
    Py_ssize_t start,
    Py_ssize_t end,
    unsigned int first,
    unsigned int second,
    unsigned int depth,
    Replacement state,
    object ids,
    object edits
) except -1:
    cdef Py_ssize_t pos = start, value_start, value_end, count = 0
    cdef uint64_t key, size
    cdef unsigned int wire
    cdef unsigned int field_number = first if depth == 0 else second
    while pos < end:
        key = _varint(buf, end, &pos, 32)
        wire = <unsigned int>(key & 7)
        if not key >> 3:
            raise ValueError("invalid protobuf key")
        if wire == 0:
            _varint(buf, end, &pos, 64)
        elif wire == 2:
            size = _varint(buf, end, &pos, 32)
            if size > 128 * 1024 * 1024:
                raise ValueError("oversized frame or field")
            if size > <uint64_t>(end - pos):
                raise ValueError("truncated data")
            value_start = pos
            value_end = pos + <Py_ssize_t>size
            pos = value_end
        elif wire == 1 or wire == 5:
            size = 8 if wire == 1 else 4
            if size > <uint64_t>(end - pos):
                raise ValueError("truncated data")
            pos += <Py_ssize_t>size
        else:
            raise ValueError("unsupported protobuf wire type")
        if key >> 3 == field_number:
            if wire != 2:
                raise ValueError("unexpected packet field type")
            if depth == 0 and second:
                count += _rewrite_range(
                    buf, value_start, value_end, first, second, 1, state, ids, edits
                )
            else:
                count += _scrub_range(
                    buf + value_start, value_end - value_start, state, ids, edits, buf
                )
    return count


cdef Py_ssize_t edit_replacement_packet(
    unsigned char* data,
    Py_ssize_t size,
    unsigned int kind,
    Replacement state,
    object ids=None,
    object edits=None
) except -1:
    if kind == 7 or kind == 8 or kind == 15:
        return _rewrite_range(data, 0, size, 3, 0, 0, state, ids, edits)
    if kind == 13:
        return _rewrite_range(data, 0, size, 2, 3, 0, state, ids, edits)
    if kind == 18:
        return _rewrite_range(data, 0, size, 2, 0, 0, state, ids, edits)
    raise ValueError("unsupported packet kind")
