"""LSB-first bit access for identity-bearing string tables."""


cdef class Bits:
    cdef readonly bytearray data
    cdef readonly Py_ssize_t pos

    def __init__(self, data):
        self.data = bytearray(data)
        self.pos = 0

    cdef unsigned int _read_chunk(self, unsigned int size) noexcept:
        cdef Py_ssize_t index = self.pos >> 3
        cdef unsigned int shift = self.pos & 7
        cdef unsigned int value = self.data[index] >> shift
        if shift + size > 8:
            value |= self.data[index + 1] << (8 - shift)
        self.pos += size
        return value & ((1 << size) - 1)

    cpdef unsigned int read(self, Py_ssize_t size) except? -1:
        cdef unsigned int value = 0, offset = 0, chunk
        if size < 0 or size > 32 or size > len(self.data) * 8 - self.pos:
            raise ValueError("truncated string table")
        while size:
            chunk = min(8, size)
            value |= self._read_chunk(chunk) << offset
            offset += chunk
            size -= chunk
        return value

    def varint(self):
        cdef unsigned int value = 0
        cdef unsigned int byte
        cdef int i
        for i in range(5):
            byte = self.read(8)
            if i == 4 and (byte & 127) > 15:
                # Consume this byte before reporting the invalid encoding.
                break
            value |= (byte & 127) << (7 * i)
            if not byte & 128:
                return value
        raise ValueError("invalid string table varint")

    def ubitvar(self):
        cdef unsigned int value = self.read(6)
        cdef int extra = (0, 4, 8, 28)[value >> 4]
        return (value & 15) | (self.read(extra) << 4)

    def string(self):
        cdef bytearray value = bytearray()
        cdef unsigned int char
        while len(value) <= 4096:
            char = self.read(8)
            if not char:
                return bytes(value)
            value.append(char)
        raise ValueError("string table key exceeds limit")

    def payload(self, Py_ssize_t size):
        cdef Py_ssize_t i
        cdef unsigned int chunk
        cdef bytearray value
        if size < 0 or size > len(self.data) * 8 - self.pos:
            raise ValueError("truncated string table value")
        value = bytearray((size + 7) // 8)
        for i in range(len(value)):
            # Cython can evaluate a bytearray assignment's RHS twice for
            # range checking. Advance the bit cursor exactly once.
            chunk = self._read_chunk(min(8, size - i * 8))
            value[i] = chunk
        return bytes(value)

    def put(self, Py_ssize_t start, Py_ssize_t size, bytes value):
        cdef Py_ssize_t i, index
        cdef unsigned int shift, width, mask, word
        if start < 0 or size < 0 or size > len(self.data) * 8 - start:
            raise ValueError("truncated string table value")
        if len(value) != (size + 7) // 8:
            raise ValueError("string table value length mismatch")
        if size % 8 and value[-1] >> (size % 8):
            raise ValueError("replacement exceeds string table bit width")
        index, shift = start >> 3, start & 7
        if not shift and size % 8 == 0:
            self.data[index:index + len(value)] = value
            return
        # Merge each shifted byte without disturbing adjacent entries.
        for i in range(len(value)):
            width = min(8, size - i * 8)
            mask = ((1 << width) - 1) << shift
            word = value[i] << shift
            self.data[index] = (self.data[index] & ~mask) | (word & 255)
            if shift + width > 8:
                self.data[index + 1] = (self.data[index + 1] & ~(mask >> 8)) | (word >> 8)
            index += 1
