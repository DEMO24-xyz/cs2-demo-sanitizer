"""LSB-first reader shared by the entity field-path and scalar decoders."""

from libc.stdint cimport uint64_t, int64_t
from libc.stdlib cimport realloc, free
from cpython.bytes cimport PyBytes_AS_STRING


# Field-path decoding is adapted from demoinfocs-golang; see identity_paths.py
# for the complete MIT license and copyright notice.
from .identity_paths import _TREE

# Nine bits fit in two bytes even when the first bit starts at offset seven.
cdef enum:
    PREFIX_BITS = 9
    PREFIX_SIZE = 1 << PREFIX_BITS
    PREFIX_MASK = PREFIX_SIZE - 1

cdef int _prefix_op[PREFIX_SIZE]
cdef unsigned char _prefix_length[PREFIX_SIZE]
cdef list _prefix_tail = [None] * PREFIX_SIZE

for _prefix in range(PREFIX_SIZE):
    _node = _TREE
    _length = 0
    while isinstance(_node, tuple) and _length < PREFIX_BITS:
        _node = _node[(_prefix >> _length) & 1]
        _length += 1
    _prefix_length[_prefix] = _length
    if isinstance(_node, tuple):
        _prefix_op[_prefix] = -1
        _prefix_tail[_prefix] = _node
    else:
        _prefix_op[_prefix] = _node

# Paths must all be decoded before their corresponding values can be read.
# A positive length is a path depth. The internal decoder also accepts
# -CACHE_FIXED with the bit width in parts[0], or -CACHE_VARINT.
cdef struct NativePath:
    int64_t parts[7]
    int length


cdef class PathBuffer:
    cdef NativePath* items
    cdef Py_ssize_t count, capacity

    def __cinit__(self):
        self.items = NULL
        self.count = 0
        self.capacity = 0

    def __dealloc__(self):
        free(self.items)

    cdef inline int append(
        self, int64_t* parts, int length, int op=0, Py_ssize_t width=0
    ) except -1:
        cdef NativePath* grown
        cdef Py_ssize_t capacity
        cdef int i
        if self.count >= (1 << 16):
            raise ValueError("too many field paths in an entity update")
        if self.count == self.capacity:
            capacity = 64 if self.capacity == 0 else self.capacity * 2
            grown = <NativePath*>realloc(self.items, capacity * sizeof(NativePath))
            if grown == NULL:
                raise MemoryError()
            self.items = grown
            self.capacity = capacity
        if op:
            self.items[self.count].length = -op
            self.items[self.count].parts[0] = width
        else:
            self.items[self.count].length = length
            for i in range(length):
                self.items[self.count].parts[i] = parts[i]
        self.count += 1
        return 0


cdef tuple _path_tuple(NativePath* path):
    cdef int i
    if path.length == 1:
        return (path.parts[0],)
    if path.length == 2:
        return (path.parts[0], path.parts[1])
    if path.length == 3:
        return (path.parts[0], path.parts[1], path.parts[2])
    return tuple([path.parts[i] for i in range(path.length)])

cdef enum:
    PATH_CACHE_SIZE = 4096  # Power of two for the slot mask.

cdef enum:
    CACHE_EMPTY = 0
    CACHE_OBJECT = 1
    CACHE_FIXED = 2
    CACHE_VARINT = 3
    CACHE_SCALAR = 4


cdef class NativePathCache:
    # Direct-mapped and bounded per owner. A collision only causes a miss.
    cdef NativePath entries[PATH_CACHE_SIZE]
    cdef Py_ssize_t root_ids[PATH_CACHE_SIZE]
    cdef Py_ssize_t widths[PATH_CACHE_SIZE]
    cdef unsigned char ops[PATH_CACHE_SIZE]
    cdef list decoders, roots

    def __cinit__(self):
        self.decoders = [None] * PATH_CACHE_SIZE
        self.roots = [None] * PATH_CACHE_SIZE

    cdef inline unsigned int slot(self, NativePath* path, uint64_t root_hash) noexcept:
        cdef uint64_t h = root_hash
        cdef int i
        for i in range(path.length):
            h = (h ^ <uint64_t>path.parts[i]) * <uint64_t>1099511628211
        return <unsigned int>h & (PATH_CACHE_SIZE - 1)

    cdef inline bint matches(
        self, object root, Py_ssize_t root_id, NativePath* path, unsigned int slot
    ) noexcept:
        cdef int i
        if self.ops[slot] == CACHE_EMPTY or self.root_ids[slot] != root_id:
            return False
        if root_id < 0 and self.roots[slot] is not root:
            return False
        if self.entries[slot].length != path.length:
            return False
        for i in range(path.length):
            if self.entries[slot].parts[i] != path.parts[i]:
                return False
        return True

    cdef void put(self, object root, Py_ssize_t root_id, NativePath* path,
                  unsigned int slot, int op, Py_ssize_t width, object decoder):
        self.entries[slot] = path[0]
        self.root_ids[slot] = root_id
        self.widths[slot] = width
        self.roots[slot] = root if root_id < 0 else None
        self.decoders[slot] = decoder if op == CACHE_OBJECT or op == CACHE_SCALAR else None
        self.ops[slot] = op


cdef class EntityBits:
    cdef bytes data
    cdef const unsigned char* buf
    cdef readonly Py_ssize_t pos
    cdef Py_ssize_t limit
    cdef object output
    cdef PathBuffer path_buffer

    def __init__(self, bytes data):
        self.data = data
        self.buf = <const unsigned char*>PyBytes_AS_STRING(data)
        self.limit = 8 * len(data)
        self.output = None
        self.path_buffer = PathBuffer()

    cdef inline int _skip(self, Py_ssize_t n) except -1:
        if n < 0 or n > self.limit - self.pos:
            raise ValueError("truncated entity field")
        self.pos += n
        return 0

    cpdef void skip(self, Py_ssize_t n) except *:
        self._skip(n)

    cdef inline uint64_t _read(self, unsigned int n) except? -1:
        # Keep the common small read short enough for the compiler to inline.
        cdef Py_ssize_t i
        cdef unsigned int shift
        cdef uint64_t value
        if n > 8:
            return self._read_wide(n)
        if n > self.limit - self.pos:
            return self._read_error()
        if n == 0:
            return 0
        i = self.pos >> 3
        shift = self.pos & 7
        value = self.buf[i] >> shift
        if n + shift > 8:
            value |= (<uint64_t>self.buf[i + 1]) << (8 - shift)
        self.pos += n
        return value & ((<uint64_t>1 << n) - 1)

    cdef uint64_t _read_error(self) except? -1:
        raise ValueError("truncated entity value")

    cdef uint64_t _read_wide(self, unsigned int n) except? -1:
        cdef Py_ssize_t i = self.pos >> 3
        cdef unsigned int shift = self.pos & 7
        cdef uint64_t v = 0
        cdef int j
        if n > 64 or n > self.limit - self.pos:
            return self._read_error()
        self.pos += n
        for j in range(min(8, (n + shift + 7) >> 3)):
            v |= (<uint64_t>self.buf[i+j]) << (8*j)
        v >>= shift
        if n + shift > 64:
            v |= (<uint64_t>self.buf[i+8]) << (64-shift)
        if n == 64:
            return v
        return v & ((<uint64_t>1 << n) - 1)

    cpdef uint64_t read(self, unsigned int n) except? -1:
        return self._read(n)

    cdef inline uint64_t _varint(self) except? -1:
        cdef uint64_t value = 0, b
        cdef int shift
        for shift in range(0, 70, 7):
            b = self._read(8)
            if shift == 63 and b > 1:
                break
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError("invalid entity varint")

    cpdef uint64_t varint(self) except? -1:
        return self._varint()

    cpdef int64_t signed(self) except? -1:
        cdef uint64_t value = self._varint()
        return <int64_t>(value >> 1) ^ -<int64_t>(value & 1)

    cpdef uint64_t ubitvar(self) except? -1:
        cdef unsigned int b = self._read(6)
        cdef unsigned int width = b >> 4
        if width == 0:
            return b
        if width == 1:
            width = 4
        elif width == 2:
            width = 8
        else:
            width = 28
        return (b & 15) | (self.read(width) << 4)

    cpdef uint64_t fpvar(self) except? -1:
        if self._read(1):
            return self._read(2)
        if self._read(1):
            return self._read(4)
        if self._read(1):
            return self._read(10)
        if self._read(1):
            return self._read(17)
        return self._read(31)

    cdef inline int _path_opcode(self) except -1:
        cdef unsigned int prefix
        cdef Py_ssize_t start
        cdef unsigned int shift
        if self.limit - self.pos >= PREFIX_BITS:
            start = self.pos >> 3
            shift = self.pos & 7
            prefix = (self.buf[start] | (self.buf[start + 1] << 8)) >> shift
            prefix &= PREFIX_MASK
            self.pos += _prefix_length[prefix]
            if _prefix_op[prefix] >= 0:
                return _prefix_op[prefix]
            return self._path_tail(_prefix_tail[prefix])
        return self._path_tail(_TREE)

    cdef int _path_tail(self, object node) except -1:
        while isinstance(node, tuple):
            node = node[self._read(1)]
        return node

    cdef inline int64_t _path_delta(self) except? -1:
        cdef int64_t delta = self.signed()
        if delta < -2147483648 or delta > 2147483647:
            raise ValueError("field path delta exceeds int32")
        return delta

    cdef PathBuffer _paths(self, NativePathCache fast=None, object root=None,
                           Py_ssize_t root_id=-1, uint64_t root_hash=0):
        # At most 65536 operations, each adding at most a uint32 and a
        # small constant. Signed 64-bit slots also cover negative deltas.
        cdef NativePath current
        cdef int64_t* path = current.parts
        cdef unsigned int slot
        cdef int cached_op
        cdef int i, j, last = 0, op, packed
        cdef int64_t count
        cdef PathBuffer result = self.path_buffer
        result.count = 0
        path[0] = -1
        for i in range(1, 7):
            path[i] = 0
        while True:
            op = self._path_opcode()
            if op < 4:
                path[last] += op + 1
            elif op == 4:
                path[last] += self.fpvar() + 5
            elif op <= 12:
                if last + 1 >= 7:
                    raise ValueError("field path exceeds maximum depth")
                if op == 7 or op == 8:
                    path[last] += 1
                elif op == 9:
                    path[last] += self.fpvar()
                elif op == 10:
                    path[last] += self.fpvar() + 2
                elif op == 11:
                    path[last] += self._read(3) + 2
                elif op == 12:
                    path[last] += self._read(4) + 2
                last += 1
                if op == 5 or op == 7 or op == 9:
                    path[last] = 0
                elif op == 6 or op == 8:
                    path[last] = self.fpvar()
                elif op == 10:
                    path[last] = self.fpvar() + 1
                elif op == 11:
                    path[last] = self._read(3) + 1
                else:
                    path[last] = self._read(4) + 1
            elif op <= 24:
                # Pairs alternate between field-path varints and packed 5-bit values.
                count = 2 if op in (13, 14, 17, 18, 21, 22) else 3
                if last + count >= 7:
                    raise ValueError("field path exceeds maximum depth")
                if 17 <= op <= 20:
                    path[last] += 1
                elif op >= 21:
                    path[last] += self.ubitvar() + 2
                packed = (op - 13) & 1
                for j in range(<int>count):
                    last += 1
                    path[last] += self._read(5) if packed else self.fpvar()
            elif op == 25:
                count = self.ubitvar()
                if count > 7 - 1 - last:
                    raise ValueError("field path exceeds maximum depth")
                path[last] += self.ubitvar()
                for j in range(<int>count):
                    last += 1
                    path[last] += self.fpvar()
            elif op == 26:
                for i in range(last + 1):
                    if self._read(1):
                        path[i] += self._path_delta() + 1
                count = self.ubitvar()
                if count > 7 - 1 - last:
                    raise ValueError("field path exceeds maximum depth")
                for j in range(<int>count):
                    last += 1
                    path[last] = self.fpvar()
            elif op <= 35:
                if op == 27 or op == 28:
                    count = 1
                elif op <= 32:
                    count = last
                else:
                    count = self.fpvar()
                if count > last:
                    raise ValueError("field path pop exceeds depth")
                for j in range(<int>count):
                    path[last] = 0
                    last -= 1
                if op == 27 or op == 29 or op == 33:
                    path[last] += 1
                elif op == 28 or op == 30:
                    path[last] += self.fpvar() + 1
                elif op == 31:
                    path[last] += self._read(3) + 1
                elif op == 32:
                    path[last] += self._read(6) + 1
                elif op == 34:
                    path[last] += self._path_delta()
                else:
                    for i in range(last + 1):
                        if self._read(1):
                            path[i] += self._path_delta()
            elif op == 36 or op == 38:
                for i in range(last + 1):
                    if self._read(1):
                        path[i] += self._path_delta() if op == 36 else <int>self._read(4) - 7
            elif op == 37:
                if last == 0:
                    raise ValueError("field path has no penultimate component")
                path[last - 1] += 1
            else:
                return result

            if fast is not None:
                current.length = last + 1
                slot = fast.slot(&current, root_hash)
                cached_op = fast.ops[slot]
                # These operations are independent of entity state. The copy
                # stays valid if an earlier value later evicts the cache entry.
                if ((cached_op == CACHE_FIXED or cached_op == CACHE_VARINT)
                        and fast.matches(root, root_id, &current, slot)):
                    result.append(path, current.length, cached_op, fast.widths[slot])
                    continue
            result.append(path, last + 1)

    def paths(self):
        cdef PathBuffer paths = self._paths()
        cdef Py_ssize_t i
        return [_path_tuple(&paths.items[i]) for i in range(paths.count)]

    def replace(self, Py_ssize_t start, bytes value):
        cdef Py_ssize_t i = start >> 3
        cdef unsigned int shift = start & 7, mask = (1 << shift) - 1
        cdef unsigned char b
        if start < 0 or self.pos - start != len(value)*8:
            raise ValueError("entity identity width changed")
        if self.output is None:
            self.output = bytearray(self.data)
        for b in value:
            self.output[i] = (self.output[i] & mask) | ((b << shift) & 255)
            if shift:
                self.output[i+1] = (self.output[i+1] & ~mask) | (b >> (8-shift))
            i += 1

    def result(self):
        return bytes(self.output) if self.output is not None else self.data


cpdef enum ValueKind:
    FIXED
    VARINT
    STRING
    BINARY
    COORD
    NORMAL
    QUANTIZED
    VECTOR
    PRECISE_ANGLE
    ANGLE


cdef class ValueDecoder:
    """A compact, reusable scalar bit-consumption operation."""
    cdef int kind
    cdef Py_ssize_t bits
    cdef unsigned int flags
    cdef ValueDecoder child
    cdef readonly object width

    def __init__(self, int kind, Py_ssize_t bits=0, unsigned int flags=0, child=None):
        if not FIXED <= kind <= ANGLE or (kind == VECTOR and not isinstance(child, ValueDecoder)):
            raise ValueError("invalid value decoder")
        self.kind = kind
        self.bits = bits
        self.flags = flags
        self.child = child
        self.width = bits if kind == FIXED else None

    cdef void consume(self, EntityBits reader) except *:
        cdef unsigned int x, y, present
        cdef Py_ssize_t i
        cdef uint64_t length
        if self.kind == FIXED:
            reader._skip(self.bits)
        elif self.kind == VARINT:
            reader._varint()
        elif self.kind == STRING:
            if reader.pos & 7:
                while reader._read(8):
                    pass
            else:
                while reader.pos < reader.limit:
                    i = reader.pos >> 3
                    reader.pos += 8
                    if reader.buf[i] == 0:
                        return
                raise ValueError("truncated entity value")
        elif self.kind == BINARY:
            length = reader._varint()
            if length > <uint64_t>((reader.limit - reader.pos) >> 3):
                raise ValueError("truncated entity field")
            reader._skip(<Py_ssize_t>length * 8)
        elif self.kind == COORD:
            x = reader._read(1)
            y = reader._read(1)
            if x or y:
                reader._skip(1 + 14*x + 5*y)
        elif self.kind == NORMAL:
            x = reader._read(1)
            y = reader._read(1)
            reader._skip(12*(x+y)+1)
        elif self.kind == QUANTIZED:
            if self.flags & 1 and reader._read(1):
                return
            if self.flags & 2 and reader._read(1):
                return
            if self.flags & 4 and reader._read(1):
                return
            reader._skip(self.bits)
        elif self.kind == VECTOR:
            for i in range(self.bits):
                self.child.consume(reader)
        elif self.kind == PRECISE_ANGLE:
            present = reader._read(3)
            reader._skip(20 * ((present & 1) + ((present >> 1) & 1) + ((present >> 2) & 1)))
        elif self.kind == ANGLE:
            present = reader._read(3)
            for i in range(3):
                if present & (1 << i):
                    x = reader._read(1)
                    y = reader._read(1)
                    if x or y:
                        reader._skip(1 + 14*x + 5*y)

    def __call__(self, EntityBits reader):
        self.consume(reader)


cdef class PolyDecoder:
    cdef object state, alternatives, target, index

    def __init__(self, state, alternatives, target, index):
        self.state = state
        self.alternatives = alternatives
        self.target = target
        self.index = index

    def __call__(self, EntityBits reader):
        cdef uint64_t choice
        if reader._read(1):
            choice = reader.ubitvar()
            self.state[self.index] = self.alternatives[choice-1] if choice else self.target
        else:
            self.state.pop(self.index, None)


cdef inline NativePathCache _get_cache(owner):
    cdef NativePathCache fast = owner._native_cache
    if fast is None:
        fast = owner._native_cache = NativePathCache()
    return fast


cpdef void entity_values(
    owner, EntityBits reader, root, state, attribute, attribute_value, Py_ssize_t root_id=-1
) except *:
    _entity_values(
        owner, reader, root, state, attribute, attribute_value, root_id, _get_cache(owner)
    )


cdef int _entity_values(owner, EntityBits reader, root, state, attribute, attribute_value,
                        Py_ssize_t root_id, NativePathCache fast) except -1:
    cdef dict cache = None
    cdef PathBuffer paths
    cdef NativePath* native_path
    cdef unsigned int slot
    cdef uint64_t root_hash
    cdef int op
    cdef Py_ssize_t width
    cdef object path, decoder, key, alias
    cdef Py_ssize_t start, i
    if root_id < 0:
        root_hash = <uint64_t>hash(root)
    else:
        # Mix dense handles before using their low bits for a direct-mapped slot.
        root_hash = <uint64_t>root_id + <uint64_t>0x9e3779b97f4a7c15
        root_hash = (root_hash ^ (root_hash >> 30)) * <uint64_t>0xbf58476d1ce4e5b9
        root_hash = (root_hash ^ (root_hash >> 27)) * <uint64_t>0x94d049bb133111eb
        root_hash ^= root_hash >> 31
    paths = reader._paths(fast, root, root_id, root_hash)
    for i in range(paths.count):
        native_path = &paths.items[i]
        if native_path.length == -CACHE_FIXED:
            reader._skip(<Py_ssize_t>native_path.parts[0])
            continue
        if native_path.length == -CACHE_VARINT:
            reader._varint()
            continue
        slot = fast.slot(native_path, root_hash)
        if fast.matches(root, root_id, native_path, slot):
            op = fast.ops[slot]
            if op == CACHE_FIXED:
                width = fast.widths[slot]
                reader._skip(width)
                continue
            if op == CACHE_VARINT:
                reader._varint()
                continue
            decoder = fast.decoders[slot]
            if op == CACHE_SCALAR:
                (<ValueDecoder>decoder).consume(reader)
                continue
            path = None
        else:
            if cache is None:
                cache = owner.cache.get(root)
                if cache is None:
                    cache = owner.cache[root] = {}
            path = _path_tuple(native_path)
            decoder = cache.get(path)
            if decoder is None:
                try:
                    decoder = owner._resolve(root, path, state, cache)
                except (KeyError, IndexError) as exc:
                    raise ValueError("invalid entity field path") from exc
            # The resolver only caches state-independent decoders.
            if cache.get(path) is decoder:
                op = CACHE_OBJECT
                width = 0
                if (
                    decoder is not attribute
                    and decoder is not attribute_value
                    and isinstance(decoder, ValueDecoder)
                ):
                    if (<ValueDecoder>decoder).kind == FIXED:
                        op = CACHE_FIXED
                        width = (<ValueDecoder>decoder).bits
                    elif (<ValueDecoder>decoder).kind == VARINT:
                        op = CACHE_VARINT
                    else:
                        op = CACHE_SCALAR
                fast.put(root, root_id, native_path, slot, op, width, decoder)
        # Attribute 317 carries the original account as raw bits in both float slots.
        if decoder is attribute:
            if path is None:
                path = _path_tuple(native_path)
            key = path[:-1]
            if reader._varint() == 317:
                if len(state) >= 4096:
                    raise ValueError("entity attribute limit exceeded")
                state[key] = True
            else:
                state.pop(key, None)
        elif decoder is attribute_value:
            if path is None:
                path = _path_tuple(native_path)
            if state.get(path[:-1]):
                start = reader.pos
                alias = owner.ids.owner(reader._read(32))
                if alias is not None:
                    reader.replace(start, alias.to_bytes(4, "little"))
            else:
                decoder(reader)
        elif isinstance(decoder, ValueDecoder):
            (<ValueDecoder>decoder).consume(reader)
        else:
            decoder(reader)

    return 0


cdef class ActiveEntities:
    cdef Py_ssize_t handles[16384]
    cdef list roots, states

    def __cinit__(self):
        cdef int i
        self.roots = [None] * 16384
        self.states = [None] * 16384
        for i in range(16384):
            self.handles[i] = -1


def entity_updates(
    owner, EntityBits reader, Py_ssize_t count, bint vis, attribute, attribute_value
):
    cdef Py_ssize_t index = -1, i
    cdef Py_ssize_t handle
    cdef uint64_t op, class_id, delta
    cdef object root, state
    cdef ActiveEntities active = owner.active
    cdef NativePathCache fast = None
    if active is None:
        active = owner.active = ActiveEntities()
    for i in range(count):
        delta = reader.ubitvar()
        if delta >= <uint64_t>(16383 - index):
            raise ValueError("entity index exceeds limit")
        index += delta + 1
        op = reader._read(2)
        if op & 1:
            if op == 3:
                active.handles[index] = -1
                active.roots[index] = None
                active.states[index] = None
            continue
        if op == 2:
            class_id = reader.read(owner.max_classes.bit_length())
            reader._skip(17)
            reader._varint()
            root = owner.classes[class_id]
            state = owner.defaults.get(class_id, {}).copy()
            handle = owner._root_handle(root)
            active.roots[index] = root
            active.states[index] = state
            active.handles[index] = handle
        else:
            if vis and reader._read(2) & 1:
                continue
            handle = active.handles[index]
            if handle < 0:
                raise KeyError(index)
            root = active.roots[index]
            state = active.states[index]
        if fast is None:
            fast = _get_cache(owner)
        _entity_values(owner, reader, root, state, attribute, attribute_value, handle, fast)
