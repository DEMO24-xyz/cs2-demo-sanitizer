"""Typed protobuf traversal shared by identity rewriting and packet walkers."""

from libc.stdint cimport uint64_t, uint8_t
from cpython.bytes cimport PyBytes_AS_STRING, PyBytes_GET_SIZE, PyBytes_FromStringAndSize


cdef bint identity_handles(unsigned int kind) noexcept:
    return kind in (7, 40, 41, 42, 44, 45, 51, 55, 60, 70, 72, 78,
                    205, 207, 350, 352, 361, 363, 365, 367, 368, 373,
                    375, 376, 379, 381, 388)


def handles(unsigned int kind):
    return bool(identity_handles(kind))


cdef uint64_t read_varint(const uint8_t *buf, Py_ssize_t size,
                          Py_ssize_t *pos) except? -1:
    cdef uint64_t value = 0
    cdef unsigned int shift, byte
    for shift in range(0, 70, 7):
        if pos[0] >= size:
            raise ValueError("truncated protobuf varint")
        byte = buf[pos[0]]
        pos[0] += 1
        if shift == 63 and byte > 1:
            raise ValueError("protobuf varint exceeds uint64")
        value |= (<uint64_t>(byte & 127)) << shift
        if not byte & 128:
            return value
    raise ValueError("invalid protobuf varint")


def varint(data, pos):
    cdef bytes raw = bytes(data)
    cdef Py_ssize_t offset = pos
    cdef uint64_t value
    # Match Python indexing for negative positions, including IndexError.
    if offset < 0:
        value = 0
        for shift in range(0, 70, 7):
            if offset >= len(data):
                raise ValueError("truncated protobuf varint")
            byte = data[offset]
            offset += 1
            if shift == 63 and byte > 1:
                raise ValueError("protobuf varint exceeds uint64")
            value |= (<uint64_t>(byte & 127)) << shift
            if not byte & 128:
                return value, offset
        raise ValueError("invalid protobuf varint")
    value = read_varint(<const uint8_t *>PyBytes_AS_STRING(raw), len(raw), &offset)
    return value, offset


cdef class FieldIterator:
    cdef bytes data
    cdef Py_ssize_t pos

    def __init__(self, data):
        self.data = bytes(data)
        self.pos = 0

    def __iter__(self):
        return self

    def __next__(self):
        cdef unsigned int number, wire
        cdef Py_ssize_t start
        if not self.advance(&number, &wire, &start):
            raise StopIteration
        return number, wire, start, self.pos

    cdef bint advance(self, unsigned int *field, unsigned int *kind, Py_ssize_t *begin) except -1:
        cdef const uint8_t *buf = <const uint8_t *>PyBytes_AS_STRING(self.data)
        cdef Py_ssize_t size = PyBytes_GET_SIZE(self.data)
        cdef Py_ssize_t start, end
        cdef uint64_t tag, number, length
        cdef unsigned int wire
        if self.pos >= size:
            return False
        tag = read_varint(buf, size, &self.pos)
        number, wire = tag >> 3, tag & 7
        if not number or number > 0x1fffffff:
            raise ValueError("invalid protobuf field number")
        if wire == 2:
            length = read_varint(buf, size, &self.pos)
            start = self.pos
            if length > <uint64_t>(size - start):
                raise ValueError("truncated protobuf field")
            end = start + <Py_ssize_t>length
        elif wire == 0:
            start = self.pos
            read_varint(buf, size, &self.pos)
            end = self.pos
        elif wire == 1 or wire == 5:
            start = self.pos
            if size - start < (8 if wire == 1 else 4):
                raise ValueError("truncated protobuf field")
            end = start + (8 if wire == 1 else 4)
        else:
            raise ValueError("unsupported protobuf wire type")
        self.pos = end
        field[0], kind[0], begin[0] = <unsigned int>number, wire, start
        return True


def entity_packet_header(data):
    """Return update count, visibility flags and the entity span, or -1 offsets if absent."""
    cdef FieldIterator cursor = FieldIterator(data)
    cdef const uint8_t *buf = <const uint8_t *>PyBytes_AS_STRING(cursor.data)
    cdef unsigned int number, wire
    cdef Py_ssize_t start, pos, a = -1, b = -1
    cdef uint64_t count = 0, vis = 0, value
    while cursor.advance(&number, &wire, &start):
        if number == 2 or number == 16:
            if wire != 0:
                raise ValueError("invalid entity metadata integer")
            pos = start
            value = read_varint(buf, cursor.pos, &pos)
            if pos != cursor.pos or value > 0x7fffffff:
                raise ValueError("invalid entity metadata integer")
            if number == 2:
                count = value
            else:
                vis = value
        elif number == 7:
            if wire != 2 or a >= 0:
                raise ValueError("invalid entity data")
            a, b = start, cursor.pos
        elif number == 23 and cursor.pos > start:
            raise ValueError("unsupported out-of-PVS entity updates")
    return count, vis, a, b


def fields(data):
    return FieldIterator(data)


cpdef bytes encode(uint64_t value):
    cdef char buf[10]
    cdef int n = 0
    while value >= 128:
        buf[n] = <char>((value & 127) | 128)
        n += 1
        value >>= 7
    buf[n] = <char>value
    return PyBytes_FromStringAndSize(buf, n + 1)


cdef bytes accounts(ids, bytes data):
    cdef const uint8_t *buf = <const uint8_t *>PyBytes_AS_STRING(data)
    cdef Py_ssize_t pos = 0, start
    cdef uint64_t value
    cdef bytes replacement
    cdef bytearray result = bytearray()
    while pos < len(data):
        start = pos
        value = read_varint(buf, len(data), &pos)
        replacement = encode(ids.account(value))
        if len(replacement) != pos - start:
            raise ValueError("account ID width changed")
        result.extend(replacement)
    return bytes(result)


def rewrite(ids, data, dict rules):
    cdef FieldIterator cursor = FieldIterator(data)
    cdef const uint8_t *buf = <const uint8_t *>PyBytes_AS_STRING(cursor.data)
    cdef bytearray result = None
    cdef Py_ssize_t start, end, pos
    cdef unsigned int number, wire
    cdef uint64_t value
    cdef object expected, action
    cdef bytes replacement
    while cursor.advance(&number, &wire, &start):
        if number not in rules:
            continue
        expected, action = rules[number]
        if wire != expected and not (expected == (0, 2) and wire in expected):
            raise ValueError("unexpected identity field wire type")
        end = cursor.pos
        if callable(action):
            replacement = action(cursor.data[start:end])
        elif action == "accounts" and wire == 2:
            replacement = accounts(ids, cursor.data[start:end])
        elif action == "fixed":
            replacement = ids.steam(
                int.from_bytes(cursor.data[start:end], "little")
            ).to_bytes(8, "little")
        elif wire == 0:
            pos = start
            value = read_varint(buf, end, &pos)
            if action == "steam":
                replacement = encode(ids.steam(value))
            elif action == "account" and value > 0xffffffff:
                if value >> 32 != 0xffffffff or not (value & 0x80000000):
                    raise ValueError("invalid signed account ID")
                replacement = encode(
                    (<uint64_t>0xffffffff << 32) | <uint64_t>ids.account(value & 0xffffffff)
                )
            elif action == "account" or action == "accounts":
                replacement = encode(ids.account(value))
            else:
                raise ValueError("invalid identity field rule")
        else:
            raise ValueError("invalid identity field rule")
        if len(replacement) != end - start:
            raise ValueError("identity field width changed")
        if result is None:
            result = bytearray(cursor.data)
        result[start:end] = replacement
    return bytes(result) if result is not None else cursor.data
