# cython: language_level=3
"""Native implementation of the raw Snappy transplant pass."""

from libc.string cimport memcpy, memcmp
from libc.stdlib cimport malloc, realloc, free
from libc.stddef cimport size_t
from libc.stdint cimport uint32_t
from cpython.bytes cimport PyBytes_AS_STRING, PyBytes_FromStringAndSize
from cpython.pyport cimport PY_SSIZE_T_MAX


def transplant(bytes raw not None, bytes target not None, Py_ssize_t pos, Py_ssize_t size):
    """Preserve the original bytes-or-None transplant interface."""
    return transplant_classified(raw, target, pos, size)[0]


def transplant_classified(
    bytes raw not None, bytes target not None, Py_ssize_t pos, Py_ssize_t size
):
    """Return the transplant and whether no copy offsets required repair."""
    cdef Py_ssize_t n = len(raw)
    cdef bytes result
    cdef int status
    if pos < 0 or pos > n or size != len(target):
        raise ValueError("invalid transplant bounds")
    result = PyBytes_FromStringAndSize(NULL, n)
    if n:
        memcpy(PyBytes_AS_STRING(result), PyBytes_AS_STRING(raw), n)
    status = _transplant(<const unsigned char*>PyBytes_AS_STRING(raw),
                         <unsigned char*>PyBytes_AS_STRING(result),
                         <const unsigned char*>PyBytes_AS_STRING(target), pos, n, size)
    return (None, False) if status == 0 else (result, status == 1)


cdef int _transplant(const unsigned char* raw, unsigned char* dest,
                     const unsigned char* target, Py_ssize_t pos,
                     Py_ssize_t n, Py_ssize_t size) except -1:
    cdef Py_ssize_t out = 0, start, width, length, offset, i, j, match, maximum, searches = 0
    cdef unsigned int tag, kind
    cdef unsigned long long value
    cdef bint conflict = False, repaired = False
    while pos < n:
        start = pos
        tag = raw[pos]
        pos += 1
        kind = tag & 3
        if kind == 0:
            length = tag >> 2
            if length >= 60:
                width = length - 59
                if width > n-pos:
                    raise ValueError("truncated literal length")
                value = 0
                for i in range(width):
                    value |= (<unsigned long long>raw[pos+i]) << (8*i)
                pos += width
                value += 1
                if value > <unsigned long long>(n-pos):
                    raise ValueError("truncated literal")
                length = <Py_ssize_t>value
            else:
                length += 1
                if length > n-pos:
                    raise ValueError("truncated literal")
            if length > size-out:
                raise ValueError("decoded length exceeded")
            memcpy(dest+pos, target+out, length)
            pos += length
        else:
            width = 1 if kind == 1 else (2 if kind == 2 else 4)
            if width > n-pos:
                raise ValueError("truncated copy")
            if kind == 1:
                length = 4 + ((tag >> 2) & 7)
                offset = ((tag & 0xe0) << 3) | raw[pos]
            else:
                length = 1 + (tag >> 2)
                value = 0
                for i in range(width):
                    value |= (<unsigned long long>raw[pos+i]) << (8*i)
                if value > <unsigned long long>out:
                    raise ValueError("invalid copy offset")
                offset = <Py_ssize_t>value
            pos += width
            if offset == 0 or offset > out:
                raise ValueError("invalid copy offset")
            if length > size-out:
                raise ValueError("decoded length exceeded")
            if not conflict and memcmp(target+out, target+out-offset, length) != 0:
                searches += 1
                match = -1
                if searches <= 256:
                    maximum = 2047 if kind == 1 else 65535
                    j = out - 1
                    while j >= 0 and out-j <= maximum:
                        if memcmp(target+j, target+out, length) == 0:
                            match = j
                            break
                        j -= 1
                if match < 0:
                    conflict = True
                else:
                    repaired = True
                    offset = out-match
                    if kind == 1:
                        dest[start] = <unsigned char>((tag & 31) | ((offset >> 8) << 5))
                        dest[start+1] = <unsigned char>offset
                    else:
                        for i in range(width):
                            dest[start+1+i] = <unsigned char>(offset >> (8*i))
        out += length
    if out != size:
        raise ValueError("decoded length mismatch")
    return 0 if conflict else (2 if repaired else 1)

cdef extern from "snappy-c.h":
    int snappy_uncompress(const char*, size_t, char*, size_t*)
    size_t snappy_max_compressed_length(size_t)
    int snappy_compress(const char*, size_t, char*, size_t*)


cdef unsigned char* _grow(unsigned char* p, Py_ssize_t* cap, Py_ssize_t need) except NULL:
    cdef void* q
    if need < 1:
        need = 1
    if need > cap[0]:
        q = realloc(p, <size_t>need)
        if q == NULL:
            raise MemoryError()
        p = <unsigned char*>q
        cap[0] = need
    return p


cdef Py_ssize_t _header(const unsigned char* raw, Py_ssize_t n, Py_ssize_t* size) except -1:
    cdef Py_ssize_t pos = 0
    cdef unsigned long long value = 0
    cdef int shift = 0, b
    while True:
        if pos >= n or shift >= 35:
            raise ValueError("invalid Snappy length")
        b = raw[pos]
        pos += 1
        value |= (<unsigned long long>(b & 127)) << shift
        if b < 128:
            break
        shift += 7
    if value > 128 * 1024 * 1024:
        raise ValueError("oversized Snappy block")
    size[0] = <Py_ssize_t>value
    return pos


cdef Py_ssize_t _literal_header(unsigned char* dst, Py_ssize_t n) noexcept:
    cdef unsigned long long v = n - 1
    cdef int width = 0, i
    if n <= 60:
        dst[0] = <unsigned char>(v << 2)
        return 1
    while (v >> (8 * width)) != 0:
        width += 1
    dst[0] = <unsigned char>((59 + width) << 2)
    for i in range(width):
        dst[i + 1] = <unsigned char>(v >> (8 * i))
    return width + 1

# Limit the fallback's memory and worst-case work independently of the input
# block limit. Positions outside this bound retain the normal failure behavior.
cdef Py_ssize_t _IDENTITY_LIMIT = 256 * 1024


cdef inline unsigned int _match_hash(const unsigned char* data) noexcept:
    cdef uint32_t v = (<uint32_t>data[0] | (<uint32_t>data[1] << 8) |
                       (<uint32_t>data[2] << 16) | (<uint32_t>data[3] << 24))
    return (v * <uint32_t>2654435761) >> 16


cdef void _identity_encode(const unsigned char* data, Py_ssize_t size,
                           unsigned char* dest, Py_ssize_t target) except *:
    cdef int *cost = NULL
    cdef int *step = NULL
    cdef int *offsets = NULL
    cdef int *prev = NULL
    cdef int *heads = NULL
    cdef Py_ssize_t i, j, k, length, maximum, distance, best, candidate
    cdef Py_ssize_t prefix = -1, fragments = 0, remain, chunks, pos, width
    cdef int h, match, attempts, copy_cost
    cdef int window[64]  # Power-of-two ring for at most 60 literal ends.
    cdef int first = 0, count = 0, last, covered
    cdef unsigned long long value
    if size > _IDENTITY_LIMIT:
        raise ValueError("unsupported exact-size Snappy block")
    try:
        cost = <int*>malloc((size + 1) * sizeof(int))
        step = <int*>malloc((size + 1) * sizeof(int))
        offsets = <int*>malloc((size + 1) * sizeof(int))
        prev = <int*>malloc((size + 1) * sizeof(int))
        heads = <int*>malloc(65536 * sizeof(int))
        if cost == NULL or step == NULL or offsets == NULL or prev == NULL or heads == NULL:
            raise MemoryError()
        for i in range(65536):
            heads[i] = -1
        for i in range(size):
            prev[i] = -1
            if i + 4 <= size:
                h = <int>_match_hash(data + i)
                prev[i] = heads[h]
                heads[h] = <int>i
        cost[size] = 0
        for i in range(size - 1, -1, -1):
            # A literal ending at j costs 1 - i + (j + cost[j]). Keep the
            # minimum over the next 60 positions at the front of the deque.
            # Equal costs favor the newest (smallest j) for the shortest tie.
            while count and window[first] > i + 60:
                first = (first + 1) & 63
                count -= 1
            j = i + 1
            while count:
                last = (first + count - 1) & 63
                k = window[last]
                if k + cost[k] < j + cost[j]:
                    break
                count -= 1
            window[(first + count) & 63] = <int>j
            count += 1
            j = window[first]
            best = 1 + j - i + cost[j]
            step[i] = <int>(j - i)
            offsets[i] = 0
            match = prev[i]
            # The chain visits nearer matches first. At any given length a
            # farther copy cannot cost less, and the first match wins ties.
            covered = 3
            attempts = 0
            maximum = min(64, size - i)
            while match >= 0 and attempts < 8 and covered < maximum:
                attempts += 1
                # A useful match must extend beyond all covered lengths.
                if data[match + covered] != data[i + covered]:
                    match = prev[match]
                    continue
                distance = i - match
                length = 0
                while (length + 8 <= maximum and
                       memcmp(data + match + length, data + i + length, 8) == 0):
                    length += 8
                while length < maximum and data[match + length] == data[i + length]:
                    length += 1
                for j in range(covered + 1, length + 1):
                    copy_cost = 2 if distance < 2048 and j <= 11 else (3 if distance < 65536 else 5)
                    candidate = copy_cost + cost[i + j]
                    if candidate < best:
                        best = candidate
                        step[i] = <int>j
                        offsets[i] = <int>distance
                if length > covered:
                    covered = <int>length
                match = prev[match]
            cost[i] = <int>best
        # Encode a prefix in 1..60-byte literals. For a fixed prefix length,
        # every fragment count from ceil(prefix/60) to prefix is attainable.
        value = <unsigned long long>size
        width = 1
        while value >= 128:
            value >>= 7
            width += 1
        for k in range(size + 1):
            remain = target - width - cost[k] - k
            if (k == 0 and remain == 0) or (k > 0 and (k + 59) // 60 <= remain <= k):
                prefix = k
                fragments = remain
                break
        if prefix < 0:
            raise ValueError("unsupported exact-size Snappy block")
        value = <unsigned long long>size
        pos = 0
        while value >= 128:
            dest[pos] = <unsigned char>((value & 127) | 128)
            pos += 1
            value >>= 7
        dest[pos] = <unsigned char>value
        pos += 1
        i = 0
        chunks = fragments
        while chunks:
            length = min(60, prefix - i - (chunks - 1))
            dest[pos] = <unsigned char>((length - 1) << 2)
            pos += 1
            memcpy(dest + pos, data + i, length)
            pos += length
            i += length
            chunks -= 1
        while i < size:
            length = step[i]
            distance = offsets[i]
            if distance == 0:
                dest[pos] = <unsigned char>((length - 1) << 2)
                pos += 1
                memcpy(dest + pos, data + i, length)
                pos += length
            elif distance < 2048 and length <= 11:
                dest[pos] = <unsigned char>(1 | ((length - 4) << 2) | ((distance >> 8) << 5))
                dest[pos + 1] = <unsigned char>distance
                pos += 2
            elif distance < 65536:
                dest[pos] = <unsigned char>(2 | ((length - 1) << 2))
                dest[pos + 1] = <unsigned char>distance
                dest[pos + 2] = <unsigned char>(distance >> 8)
                pos += 3
            else:
                dest[pos] = <unsigned char>(3 | ((length - 1) << 2))
                dest[pos + 1] = <unsigned char>distance
                dest[pos + 2] = <unsigned char>(distance >> 8)
                dest[pos + 3] = <unsigned char>(distance >> 16)
                dest[pos + 4] = <unsigned char>(distance >> 24)
                pos += 5
            i += length
        if pos != target:
            raise ValueError("invalid Snappy fallback size")
    finally:
        free(cost)
        free(step)
        free(offsets)
        free(prev)
        free(heads)

cdef struct _Patch:
    int prev
    Py_ssize_t start, end, out, length, offset, cut
    int mode


cdef class Snappy:
    def __cinit__(self):
        self.decoded = NULL
        self.candidate = NULL
        self.decoded_cap = self.candidate_cap = 0

    def __dealloc__(self):
        free(self.decoded)
        free(self.candidate)

    cdef unsigned char* decode(
        self, const unsigned char* raw, Py_ssize_t n, Py_ssize_t* size
    ) except NULL:
        cdef size_t actual
        if n < 0 or n > 128 * 1024 * 1024:
            raise ValueError("oversized Snappy block")
        _header(raw, n, size)
        self.decoded = _grow(self.decoded, &self.decoded_cap, size[0])
        actual = <size_t>size[0]
        if (
            snappy_uncompress(<const char*>raw, <size_t>n, <char*>self.decoded, &actual) != 0
            or actual != <size_t>size[0]
        ):
            raise ValueError("invalid Snappy block")
        return self.decoded

    cdef void _recompress(self, unsigned char* raw, Py_ssize_t n, Py_ssize_t size) except *:
        cdef Py_ssize_t pos, declared, out, start, width, length, offset, i, j
        cdef Py_ssize_t gap, clen, count = 0, delta, total, new, snapshot_count, opt_count, cut
        cdef Py_ssize_t cuts[11]
        cdef Py_ssize_t opts_delta[11]
        cdef Py_ssize_t opts_cut[11]
        cdef int opts_mode[11]
        cdef int states[4097]
        cdef int totals[4097]
        cdef int total_count = 1, k, q, mode, node_count = 0, idx
        cdef unsigned int tag, kind
        cdef unsigned long long value
        cdef bint duplicate
        cdef size_t actual, capacity
        cdef _Patch* nodes = NULL
        cdef unsigned char tmp[10]
        capacity = snappy_max_compressed_length(<size_t>size)
        if capacity > <size_t>PY_SSIZE_T_MAX:
            raise ValueError("oversized Snappy block")
        self.candidate = _grow(self.candidate, &self.candidate_cap, <Py_ssize_t>capacity)
        actual = capacity
        if snappy_compress(
            <const char*>self.decoded, <size_t>size, <char*>self.candidate, &actual
        ) != 0:
            raise ValueError("Snappy compression failed")
        clen = <Py_ssize_t>actual
        gap = n-clen
        if gap < 0 or gap > 4096:
            raise ValueError("unsupported exact-size Snappy block")
        if gap == 0:
            memcpy(raw, self.candidate, n)
        else:
            nodes = <_Patch*>malloc(4097 * sizeof(_Patch))
            if nodes == NULL:
                raise MemoryError()
            try:
                for i in range(4097):
                    states[i] = -1
                states[0] = -2
                totals[0] = 0
                pos = _header(self.candidate, clen, &declared)
                if declared != size:
                    raise ValueError("invalid Snappy candidate")
                out = 0
                while pos < clen and states[gap] == -1:
                    start = pos
                    tag = self.candidate[pos]
                    pos += 1
                    kind = tag & 3
                    offset = 0
                    if kind == 0:
                        length = tag >> 2
                        if length >= 60:
                            width = length-59
                            if width > clen - pos:
                                raise ValueError("truncated candidate literal length")
                            value = 0
                            for i in range(width):
                                value |= (<unsigned long long>self.candidate[pos+i]) << (8*i)
                            pos += width
                            if value >= <unsigned long long>(clen - pos):
                                raise ValueError("truncated candidate literal")
                            length = <Py_ssize_t>value
                        length += 1
                        if length > clen - pos or length > size - out:
                            raise ValueError("invalid candidate literal")
                        pos += length
                    else:
                        width = 1 if kind == 1 else (2 if kind == 2 else 4)
                        if width > clen - pos:
                            raise ValueError("truncated candidate copy")
                        if kind == 1:
                            length = 4 + ((tag >> 2) & 7)
                            offset = ((tag & 0xe0) << 3) | self.candidate[pos]
                        else:
                            length = 1 + (tag >> 2)
                            for i in range(width):
                                offset |= (<Py_ssize_t>self.candidate[pos+i]) << (8*i)
                        pos += width
                        if offset <= 0 or offset > out or length > size - out:
                            raise ValueError("invalid candidate copy")
                    opt_count = 0
                    if kind == 0:
                        cuts[0]=1
                        cuts[1]=2
                        cuts[2]=59
                        cuts[3]=60
                        cuts[4]=61
                        cuts[5]=length//2
                        cuts[6]=length-61
                        cuts[7]=length-60
                        cuts[8]=length-59
                        cuts[9]=length-2
                        cuts[10]=length-1
                        for i in range(11):
                            cut = cuts[i]
                            if cut <= 0 or cut >= length:
                                continue
                            delta = (
                                _literal_header(tmp, cut)
                                + cut
                                + _literal_header(tmp, length - cut)
                                + (length - cut)
                                - (pos - start)
                            )
                            if delta <= 0 or delta > gap:
                                continue
                            duplicate = False
                            for j in range(opt_count):
                                if opts_delta[j] == delta:
                                    duplicate = True
                            if not duplicate:
                                opts_delta[opt_count]=delta
                                opts_cut[opt_count]=cut
                                opts_mode[opt_count]=0
                                opt_count += 1
                    else:
                        for mode in range(1, 4):
                            if mode == 1:
                                delta = _literal_header(tmp, length)+length-(pos-start)
                            elif mode == 2:
                                if offset >= 65536:
                                    continue
                                delta = 3-(pos-start)
                            else:
                                delta = 5-(pos-start)
                            if delta <= 0 or delta > gap:
                                continue
                            duplicate = False
                            for j in range(opt_count):
                                if opts_delta[j] == delta:
                                    duplicate = True
                            if not duplicate:
                                opts_delta[opt_count]=delta
                                opts_cut[opt_count]=0
                                opts_mode[opt_count]=mode
                                opt_count += 1
                    if opt_count == 0:
                        out += length
                        continue
                    snapshot_count = total_count
                    for k in range(snapshot_count):
                        total = totals[k]
                        for q in range(<int>opt_count):
                            count += 1
                            if count > 8192*32:
                                raise ValueError("unsupported exact-size Snappy block")
                            new = total + opts_delta[q]
                            if new <= gap and states[new] == -1:
                                nodes[node_count].prev=states[total]
                                nodes[node_count].start=start
                                nodes[node_count].end=pos
                                nodes[node_count].out=out
                                nodes[node_count].length=length
                                nodes[node_count].offset=offset
                                nodes[node_count].cut=opts_cut[q]
                                nodes[node_count].mode=opts_mode[q]
                                states[new]=node_count
                                node_count += 1
                                totals[total_count] = <int>new
                                total_count += 1
                                if new == gap:
                                    break
                        if states[gap] != -1:
                            break
                    out += length
                if states[gap] == -1:
                    raise ValueError("unsupported exact-size Snappy block")
                # Walk backwards, writing from the end so the patch chain needs no reversal buffer.
                idx = states[gap]
                pos = clen
                out = n
                while idx >= 0:
                    start = nodes[idx].start
                    length = nodes[idx].length
                    cut = nodes[idx].cut
                    mode = nodes[idx].mode
                    if start < 0 or nodes[idx].end < start or nodes[idx].end > pos or pos > clen:
                        raise ValueError("invalid Snappy patch")
                    if nodes[idx].out < 0 or length < 0 or nodes[idx].out > size - length:
                        raise ValueError("invalid Snappy patch")
                    width = pos - nodes[idx].end
                    if width > out:
                        raise ValueError("invalid Snappy patch size")
                    out -= width
                    memcpy(raw+out, self.candidate+nodes[idx].end, width)
                    if mode == 0:
                        if cut <= 0 or cut >= length:
                            raise ValueError("invalid Snappy patch")
                        width = _literal_header(tmp, length-cut)
                        if length + width + _literal_header(tmp, cut) > out:
                            raise ValueError("invalid Snappy patch size")
                        width = _literal_header(tmp, length-cut)
                        out -= length-cut
                        memcpy(raw+out, self.decoded+nodes[idx].out+cut, length-cut)
                        out -= width
                        memcpy(raw+out, tmp, width)
                        width = _literal_header(tmp, cut)
                        out -= cut
                        memcpy(raw+out, self.decoded+nodes[idx].out, cut)
                        out -= width
                        memcpy(raw+out, tmp, width)
                    elif mode == 1:
                        width = _literal_header(tmp, length)
                        if length + width > out:
                            raise ValueError("invalid Snappy patch size")
                        out -= length
                        memcpy(raw+out, self.decoded+nodes[idx].out, length)
                        out -= width
                        memcpy(raw+out, tmp, width)
                    else:
                        if mode != 2 and mode != 3:
                            raise ValueError("invalid Snappy patch")
                        width = 2 if mode == 2 else 4
                        if width + 1 > out:
                            raise ValueError("invalid Snappy patch size")
                        out -= width+1
                        raw[out] = <unsigned char>(((length-1)<<2) | mode)
                        for i in range(width):
                            raw[out+1+i] = <unsigned char>(nodes[idx].offset >> (8*i))
                    pos = start
                    idx = nodes[idx].prev
                if out != pos:
                    raise ValueError("unsupported exact-size Snappy block")
                memcpy(raw, self.candidate, pos)
            finally:
                free(nodes)

    cdef int rewrite(
        self,
        unsigned char* raw,
        Py_ssize_t n,
        Py_ssize_t size,
        bint verify_all,
        bint identity=False
    ) except -1:
        cdef Py_ssize_t pos, declared
        cdef size_t actual
        cdef int status
        if n < 0 or n > 128 * 1024 * 1024 or size < 0 or size > self.decoded_cap:
            raise ValueError("invalid Snappy bounds")
        pos = _header(raw, n, &declared)
        if declared != size:
            raise ValueError("replacement length mismatch")
        status = _transplant(raw, raw, self.decoded, pos, n, size)
        if status == 0:
            try:
                self._recompress(raw, n, size)
            except ValueError as exc:
                if not identity or str(exc) != "unsupported exact-size Snappy block":
                    raise
                self.candidate = _grow(self.candidate, &self.candidate_cap, n)
                _identity_encode(self.decoded, size, self.candidate, n)
                memcpy(raw, self.candidate, n)
        elif status == 1 and not verify_all:
            # The original decoded successfully and every unchanged copy matches the target.
            return 0
        self.candidate = _grow(self.candidate, &self.candidate_cap, size)
        actual = <size_t>size
        if (
            snappy_uncompress(<const char*>raw, <size_t>n, <char*>self.candidate, &actual) != 0
            or actual != <size_t>size
            or memcmp(self.candidate, self.decoded, size) != 0
        ):
            raise ValueError("Snappy verification failed")

        return 0


def encode_identity_block(bytes target, Py_ssize_t size):
    """Fit a nested string-table block after ordinary recompression failed."""
    cdef bytes result
    if size <= 0 or size > 128 * 1024 * 1024:
        raise ValueError("invalid nested block size")
    result = PyBytes_FromStringAndSize(NULL, size)
    _identity_encode(<const unsigned char*>PyBytes_AS_STRING(target), len(target),
                     <unsigned char*>PyBytes_AS_STRING(result), size)
    return result
