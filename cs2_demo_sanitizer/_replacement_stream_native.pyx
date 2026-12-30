"""Native, bounded browser archive transformation."""

import os

from .replacement import load_packets

from libc.stdint cimport uint32_t, uint64_t
from libc.stdlib cimport free, realloc
from libc.string cimport memcmp, memcpy
from cpython.bytes cimport PyBytes_AS_STRING, PyBytes_FromStringAndSize
from cpython.bytearray cimport PyByteArray_AS_STRING

from ._replacement_native cimport Replacement
from ._replacement_packet_native cimport edit_replacement_packet
from ._archive_native cimport Archive
from ._packet_native cimport edit_packet
from ._snappy_native cimport Snappy
from ._stream_native cimport identity_lookahead

cdef uint64_t FRAME_LIMIT = 128 * 1024 * 1024


cdef uint64_t read_varint(
    Archive archive, unsigned char* header, Py_ssize_t* used, int initial
) except? -1:
    cdef uint64_t value = 0
    cdef unsigned char byte
    cdef int shift
    for shift in range(0, 32, 7):
        if initial >= 0:
            byte = <unsigned char>initial
            initial = -1
        elif archive.read(&byte, 1) != 1:
            raise ValueError("truncated data")
        header[used[0]] = byte
        used[0] += 1
        value |= (<uint64_t>(byte & 127)) << shift
        if byte < 128 and value < ((<uint64_t>1) << 32):
            return value
    raise ValueError("invalid varint")


cdef uint64_t field_varint(
    const unsigned char* data, Py_ssize_t size, Py_ssize_t* pos, int bits
) except? -1:
    cdef uint64_t value = 0
    cdef unsigned char b
    cdef int shift
    for shift in range(0, bits, 7):
        if pos[0] >= size:
            raise ValueError("truncated data")
        b = data[pos[0]]
        pos[0] += 1
        if shift == 63 and (b & 127) > 1:
            raise ValueError("invalid varint")
        value |= (<uint64_t>(b & 127)) << shift
        if b < 128 and (bits == 64 or value < ((<uint64_t>1) << bits)):
            return value
    raise ValueError("invalid varint")


cdef void validate_metadata(const unsigned char* data, Py_ssize_t size) except *:
    cdef Py_ssize_t pos = 0, start, end, last
    cdef uint64_t key, length
    cdef unsigned int field, wire
    cdef bint magic = False, game = False
    while pos < size:
        key = field_varint(data, size, &pos, 32)
        field = <unsigned int>(key >> 3)
        wire = <unsigned int>(key & 7)
        if not field:
            raise ValueError("invalid protobuf key")
        if wire == 0:
            field_varint(data, size, &pos, 64)
            if field == 1: magic = False
            if field == 6: game = False
        elif wire == 2:
            length = field_varint(data, size, &pos, 32)
            if length > FRAME_LIMIT:
                raise ValueError("oversized frame or field")
            if length > <uint64_t>(size - pos):
                raise ValueError("truncated data")
            start = pos
            pos += <Py_ssize_t>length
            if field == 1:
                magic = length == 8 and memcmp(data + start, b"PBDEMS2\0", 8) == 0
            elif field == 6:
                end = pos
                while end > start and data[end - 1] == 47:
                    end -= 1
                last = end
                while last > start and data[last - 1] != 47:
                    last -= 1
                game = end - last == 4 and memcmp(data + last, b"csgo", 4) == 0
        elif wire == 1 or wire == 5:
            length = 8 if wire == 1 else 4
            if length > <uint64_t>(size - pos):
                raise ValueError("truncated data")
            pos += <Py_ssize_t>length
            if field == 1: magic = False
            if field == 6: game = False
        else:
            raise ValueError("unsupported protobuf wire type")
    if not magic or not game:
        raise ValueError("expected a CS2 file header")


cdef uint32_t little32(const unsigned char* p) noexcept:
    return (<uint32_t>p[0] | (<uint32_t>p[1] << 8) |
            (<uint32_t>p[2] << 16) | (<uint32_t>p[3] << 24))


cdef void apply_identity_edits(unsigned char* data, Py_ssize_t size, object edits) except *:
    cdef Py_ssize_t bit_offset, i, byte_offset
    cdef unsigned int shift, delta
    cdef bytes before, after
    for bit_offset, before, after in edits:
        if bit_offset < 0 or bit_offset + len(before) * 8 > size * 8 or len(before) != len(after):
            raise ValueError("invalid identity patch")
        byte_offset = bit_offset >> 3
        shift = <unsigned int>(bit_offset & 7)
        for i in range(len(before)):
            delta = (
                (<unsigned char*>PyBytes_AS_STRING(before))[i]
                ^ (<unsigned char*>PyBytes_AS_STRING(after))[i]
            )
            data[byte_offset + i] ^= <unsigned char>(delta << shift)
            if shift:
                data[byte_offset + i + 1] ^= <unsigned char>(delta >> (8 - shift))


def stream(source, sink, *, raw=False, no_id=False):
    cdef object ids = None
    if no_id:
        from .identity_stream import IdentityStream
        ids = IdentityStream()
    cdef bytes identity_before, identity_after, buffered_header
    cdef bytearray buffered_payload
    cdef list buffered_frames = []
    cdef Py_ssize_t buffered_index = 0
    cdef bint replaying = False
    cdef Py_ssize_t identity_changed
    cdef Replacement state = Replacement(load_packets())
    cdef Archive archive = Archive(source, sink, raw)
    cdef Snappy snappy = Snappy()
    cdef bint verify_snappy = os.environ.get("DEBUG_VERIFY_SNAPPY") == "1"
    cdef unsigned char preamble[16]
    cdef unsigned char header[15]
    cdef unsigned char first
    cdef unsigned char* frame_data = NULL
    cdef unsigned char* scratch = NULL
    cdef unsigned char* grown
    cdef unsigned char* decoded
    cdef Py_ssize_t capacity = 0, header_len, decoded_len, changed
    cdef long long replaced_before
    cdef object edits
    cdef bytes original
    cdef uint64_t offset = 16, info, trailer, command, tick, length, kind
    cdef bint stopped = False, finished = False, compressed, packet_error = False
    try:
        if archive.read(preamble, 16) != 16:
            raise ValueError("truncated data")
        if memcmp(preamble, b"PBDEMS2\0", 8) != 0:
            raise ValueError("expected a Source 2 demo")
        info = little32(preamble + 8)
        trailer = little32(preamble + 12)
        archive.write(preamble, 16, False)
        while True:
            replaying = buffered_index < len(buffered_frames)
            if replaying:
                buffered_header, buffered_payload, command, tick, length = (
                    buffered_frames[buffered_index]
                )
                buffered_frames[buffered_index] = None
                buffered_index += 1
                header_len = len(buffered_header)
                memcpy(header, PyBytes_AS_STRING(buffered_header), header_len)
            else:
                if archive.read(&first, 1) != 1:
                    break
                header_len = 0
                command = read_varint(archive, header, &header_len, first)
                tick = read_varint(archive, header, &header_len, -1)
                length = read_varint(archive, header, &header_len, -1)
            kind = command & ~(<uint64_t>64)
            compressed = (command & 64) != 0
            if finished or kind > 18 or kind == 10 or kind == 11 or kind == 14:
                raise ValueError(f"unsupported command {command} at {offset}")
            if (offset == 16) != (kind == 1):
                raise ValueError("expected a single initial file header")
            if stopped and kind != 15 and kind != 2:
                raise ValueError("unexpected command after stop")
            if kind == 0:
                if length or offset + header_len != trailer:
                    raise ValueError("invalid stop or trailer offset")
                stopped = True
            elif kind == 2:
                if not stopped or offset != info:
                    raise ValueError("invalid file-info offset")
                finished = True
            if length > FRAME_LIMIT:
                raise ValueError("oversized frame or field")
            if replaying:
                frame_data = <unsigned char*>PyByteArray_AS_STRING(buffered_payload)
            elif length <= archive.decoded_len - archive.decoded_pos:
                frame_data = archive.decoded + archive.decoded_pos
                archive.decoded_pos += <size_t>length
            else:
                if length > <uint64_t>capacity:
                    grown = <unsigned char*>realloc(scratch, <size_t>length)
                    if grown == NULL:
                        raise MemoryError()
                    scratch = grown
                    capacity = <Py_ssize_t>length
                frame_data = scratch
                if archive.read(frame_data, <Py_ssize_t>length) != <Py_ssize_t>length:
                    raise ValueError("truncated data")
            if kind == 1:
                if compressed:
                    decoded = snappy.decode(frame_data, <Py_ssize_t>length, &decoded_len)
                    validate_metadata(decoded, decoded_len)
                else:
                    validate_metadata(frame_data, <Py_ssize_t>length)
            elif (
                kind == 7 or kind == 8 or kind == 13 or kind == 15 or kind == 18
                or (ids is not None and (kind == 6 or ((kind == 4 or kind == 5) and not replaying)))
            ):
                packet_error = True
                if compressed:
                    decoded = snappy.decode(frame_data, <Py_ssize_t>length, &decoded_len)
                else:
                    decoded = frame_data
                    decoded_len = <Py_ssize_t>length
                identity_changed = 0
                edits = [] if ids is not None else None
                if ids is not None and (kind == 4 or kind == 5 or kind == 6 or kind == 13):
                    identity_before = PyBytes_FromStringAndSize(<char*>decoded, decoded_len)
                    identity_after = ids.command(<int>kind, identity_before)
                    if len(identity_after) != decoded_len:
                        raise ValueError("identity edit changed frame length")
                    if identity_after != identity_before:
                        edits.append((0, identity_before, identity_after))
                        memcpy(decoded, PyBytes_AS_STRING(identity_after), <size_t>decoded_len)
                        identity_changed = 1
                replaced_before = state.replaced
                changed = identity_changed
                if kind == 7 or kind == 8 or kind == 13 or kind == 15 or kind == 18:
                    changed += edit_replacement_packet(
                        decoded, decoded_len, <unsigned int>kind, state, ids, edits
                    )
                if changed and compressed:
                    # The editor only touched decoded bytes. Snappy may mutate the
                    # compressed input even when it cannot fit the new payload.
                    original = PyBytes_FromStringAndSize(<char*>frame_data, <Py_ssize_t>length)
                    try:
                        snappy.rewrite(
                            frame_data,
                            <Py_ssize_t>length,
                            decoded_len,
                            verify_snappy,
                            ids is not None
                        )
                    except ValueError as error:
                        if str(error) != "unsupported exact-size Snappy block":
                            raise
                        memcpy(frame_data, PyBytes_AS_STRING(original), <size_t>length)
                        decoded = snappy.decode(frame_data, <Py_ssize_t>length, &decoded_len)
                        if kind == 7 or kind == 8 or kind == 13 or kind == 15 or kind == 18:
                            edit_packet(decoded, decoded_len, <unsigned int>kind)
                        if edits is not None:
                            apply_identity_edits(decoded, decoded_len, edits)
                        snappy.rewrite(
                            frame_data,
                            <Py_ssize_t>length,
                            decoded_len,
                            verify_snappy,
                            ids is not None
                        )
                        state.silenced += state.replaced - replaced_before
                        state.replaced = replaced_before
                    original = None
                packet_error = False
            archive.write(header, header_len, False)
            archive.write(frame_data, <Py_ssize_t>length, kind == 1)
            offset += header_len + length
            if ids is not None and kind == 1:
                buffered_frames = identity_lookahead(archive, snappy, ids, offset)
                buffered_index = 0
        if not finished:
            raise ValueError("missing demo trailer")
        archive.finish()
        return {"replaced": state.replaced, "silenced": state.silenced}
    except ValueError as error:
        if packet_error:
            raise ValueError(f"frame {offset}, tick {tick}: {error}") from error
        raise
    finally:
        free(scratch)
