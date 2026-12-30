"""Checked, allocation-light parser for the supported voice protobufs."""

import random
from libc.stdint cimport uint64_t
from libc.string cimport memcpy, memset
from cpython.bytes cimport PyBytes_AS_STRING

# One bit per required audio field (1 through 9 except 6).
cdef unsigned int AUDIO_FIELDS = 0x3be


cdef inline unsigned int _byte(const unsigned char* data, Py_ssize_t pos,
                               unsigned int shift) noexcept:
    if shift == 0:
        return data[pos]
    return ((<unsigned int>data[pos] >> shift) |
            (<unsigned int>data[pos + 1] << (8 - shift))) & 255


cdef uint64_t _varint(const unsigned char* data, Py_ssize_t* pos,
                      Py_ssize_t end, int bits, unsigned int shift) except? -1:
    cdef uint64_t value = 0
    cdef unsigned int byte
    cdef int bit
    for bit in range(0, bits, 7):
        if pos[0] >= end:
            raise ValueError("truncated data")
        byte = _byte(data, pos[0], shift)
        pos[0] += 1
        # Reject overflow before shifting into a fixed-width integer.
        if bit + 7 > bits and (byte & 127) >= (1 << (bits - bit)):
            raise ValueError("invalid varint")
        value |= (<uint64_t>(byte & 127)) << bit
        if byte < 128:
            return value
    raise ValueError("invalid varint")


cdef int _field(const unsigned char* data, Py_ssize_t* pos, Py_ssize_t end,
                 unsigned int* number, unsigned int* wire, uint64_t* value,
                 Py_ssize_t* start, Py_ssize_t* stop, unsigned int shift) except -1:
    cdef uint64_t key = _varint(data, pos, end, 32, shift)
    cdef uint64_t size
    number[0] = <unsigned int>(key >> 3)
    wire[0] = <unsigned int>(key & 7)
    if not number[0]:
        raise ValueError("invalid protobuf key")
    if wire[0] == 0:
        value[0] = _varint(data, pos, end, 64, shift)
        start[0] = stop[0] = pos[0]
        return 0
    if wire[0] == 2:
        size = _varint(data, pos, end, 32, shift)
        if size > 128 * 1024 * 1024:
            raise ValueError("oversized frame or field")
    elif wire[0] == 1:
        size = 8
    elif wire[0] == 5:
        size = 4
    else:
        raise ValueError("unsupported protobuf wire type")
    if size > <uint64_t>(end - pos[0]):
        raise ValueError("truncated data")
    start[0] = pos[0]
    pos[0] += <Py_ssize_t>size
    stop[0] = pos[0]
    return 0


cdef class Replacement:
    def __init__(self, bytes packets):
        if not packets or len(packets) % 40:
            raise ValueError("replacement packets have an invalid size")
        self.packets = packets
        self.positions = {}

    cdef int edit(self, unsigned char* data, Py_ssize_t length,
                  unsigned int shift, Py_ssize_t* xuid) except -1:
        cdef Py_ssize_t pos = 0, end = length, start, stop
        cdef Py_ssize_t audio_start = -1, audio_end = -1
        cdef Py_ssize_t packet_start = -1, packet_end = -1
        cdef Py_ssize_t offsets_start = -1, offsets_end = -1
        cdef unsigned int number, wire, seen = 0, expected
        cdef bint invalid_format = False
        cdef Py_ssize_t packet_size, i
        cdef uint64_t value, first, second, third
        cdef unsigned int mask
        cdef unsigned char byte
        cdef unsigned char output[1276]
        cdef Py_ssize_t extensions, prefix_size, packet_index, count
        cdef uint64_t speaker = 0, client = 0
        cdef bint has_speaker = False
        cdef object key, position
        cdef const unsigned char* replacement

        while pos < end:
            _field(data, &pos, end, &number, &wire, &value, &start, &stop, shift)
            if number < 1 or number > 9:
                raise ValueError("unexpected or duplicate voice field")
            expected = 2 if number == 1 else (1 if number == 4 else 0)
            if wire != expected or seen & (1 << number):
                raise ValueError("unexpected or duplicate voice field")
            seen |= 1 << number
            if number == 1:
                audio_start, audio_end = start, stop
            elif number == 2:
                client = value
            elif number == 4:
                xuid[0] = start
                for i in range(8):
                    speaker |= (<uint64_t>_byte(data, start + i, shift)) << (8 * i)
                has_speaker = speaker != 0
        if audio_start < 0:
            raise ValueError("missing voice audio")

        pos = audio_start
        seen = 0
        while pos < audio_end:
            _field(data, &pos, audio_end, &number, &wire, &value, &start, &stop, shift)
            if number < 1 or number > 9 or number == 6:
                raise ValueError("unsupported or duplicate voice audio field")
            expected = 2 if number == 2 or number == 8 else (5 if number == 9 else 0)
            if wire != expected or seen & (1 << number):
                raise ValueError("unsupported or duplicate voice audio field")
            seen |= 1 << number
            if number == 2:
                packet_start, packet_end = start, stop
            elif number == 8:
                offsets_start, offsets_end = start, stop
            elif (number == 1 and value != 2 or number == 3 and value != 0 or
                  number == 5 and value != 48000 or number == 7 and value != 1):
                # Defer format rejection until all fields have been validated.
                invalid_format = True
        if seen != AUDIO_FIELDS:
            raise ValueError("missing voice audio field")
        if invalid_format:
            raise ValueError("unsupported voice audio format")
        packet_size = packet_end - packet_start
        pos = offsets_start
        first = _varint(data, &pos, offsets_end, 32, shift)
        second = _varint(data, &pos, offsets_end, 32, shift)
        third = _varint(data, &pos, offsets_end, 32, shift)
        _varint(data, &pos, offsets_end, 32, shift)
        if pos != offsets_end or first != <uint64_t>packet_size or second != 0 or third != 0:
            raise ValueError("unsupported voice packet framing")
        if packet_size != 3 and (packet_size < 5 or packet_size > 1276):
            raise ValueError("unsupported Opus packet length")
        if packet_size == 3:
            output[0], output[1], output[2] = 0xf0, 0xff, 0xfe
        else:
            extensions = (packet_size - 5) // 255
            prefix_size = 5 + extensions
            output[0], output[1] = 0xf3, 0x41
            memset(output + 2, 0xff, extensions)
            output[2 + extensions] = <unsigned char>((packet_size - 5) % 255)
            output[3 + extensions], output[4 + extensions] = 0xff, 0xfe
            memset(output + prefix_size, 0, packet_size - prefix_size)
        key = (has_speaker, speaker if has_speaker else client)
        count = len(self.packets) // 40
        position = self.positions.get(key)
        if position is None:
            # Bound storage even if an input changes identity every packet.
            if len(self.positions) >= 4096:
                del self.positions[next(iter(self.positions))]
            packet_index = random.randrange(count)
        else:
            packet_index = position
        self.positions[key] = (packet_index + 1) % count
        for i in range(packet_size):
            if _byte(data, packet_start + i, shift) != output[i]:
                break
        else:
            return 0
        if _byte(data, packet_start, shift) not in (0x70, 0xf0):
            raise ValueError("unsupported Opus packet format")
        if packet_size < 40:
            self.silenced += 1
        else:
            replacement = <const unsigned char*>PyBytes_AS_STRING(self.packets) + packet_index * 40
            if packet_size == 40:
                memcpy(output, replacement, 40)
            elif packet_size == 41:
                output[0], output[1] = 0xf3, 0x01
                memcpy(output + 2, replacement + 1, 39)
            else:
                # Code 3, one frame. Each 255 adds 254 padding bytes
                # plus the byte used to encode that extension.
                extensions = (packet_size - 42) // 255
                prefix_size = 3 + extensions
                output[0], output[1] = 0xf3, 0x41
                memset(output + 2, 0xff, extensions)
                output[2 + extensions] = <unsigned char>((packet_size - 42) % 255)
                memcpy(output + prefix_size, replacement + 1, 39)
                memset(output + prefix_size + 39, 0, packet_size - prefix_size - 39)
            self.replaced += 1
        if shift == 0:
            memcpy(data + packet_start, output, packet_size)
        else:
            mask = (1 << shift) - 1
            for i in range(packet_size):
                byte = output[i]
                data[packet_start + i] = <unsigned char>(
                    (data[packet_start + i] & mask) | (byte << shift)
                )
                data[packet_start + i + 1] = <unsigned char>(
                    (data[packet_start + i + 1] & ~mask) | (byte >> (8 - shift))
                )
        return 1
