"""Bounded native Zstandard streaming for browser archives."""

from libc.stdlib cimport malloc, free
from libc.string cimport memcpy
from libc.stddef cimport size_t
from libc.stdint cimport uint64_t
from cpython.bytes cimport PyBytes_AS_STRING, PyBytes_GET_SIZE
from cpython.bytearray cimport PyByteArray_AS_STRING

cdef extern from *:
    """
    #define ZSTD_STATIC_LINKING_ONLY
    #include <zstd.h>
    """
    ctypedef struct ZSTD_DCtx: pass
    ctypedef struct ZSTD_CCtx: pass
    ctypedef struct ZSTD_inBuffer:
        const void* src
        size_t size
        size_t pos
    ctypedef struct ZSTD_outBuffer:
        void* dst
        size_t size
        size_t pos
    ctypedef struct ZSTD_frameHeader:
        unsigned long long frameContentSize
        unsigned long long windowSize
        unsigned blockSizeMax
        int frameType
        unsigned headerSize
        unsigned dictID
        unsigned checksumFlag
    ZSTD_DCtx* ZSTD_createDCtx()
    size_t ZSTD_freeDCtx(ZSTD_DCtx*)
    ZSTD_CCtx* ZSTD_createCCtx()
    size_t ZSTD_freeCCtx(ZSTD_CCtx*)
    size_t ZSTD_getFrameHeader(ZSTD_frameHeader*, const void*, size_t)
    size_t ZSTD_decompressStream(ZSTD_DCtx*, ZSTD_outBuffer*, ZSTD_inBuffer*)
    size_t ZSTD_compressStream2(ZSTD_CCtx*, ZSTD_outBuffer*, ZSTD_inBuffer*, int)
    size_t ZSTD_CCtx_setParameter(ZSTD_CCtx*, int, int)
    size_t ZSTD_CCtx_setPledgedSrcSize(ZSTD_CCtx*, unsigned long long)
    int ZSTD_c_compressionLevel
    int ZSTD_c_strategy
    int ZSTD_c_checksumFlag
    int ZSTD_fast
    int ZSTD_e_continue
    int ZSTD_e_flush
    int ZSTD_e_end
    unsigned ZSTD_isError(size_t)

cdef uint64_t LIMIT = (<uint64_t>4) * 1024 * 1024 * 1024
cdef size_t CHUNK = 65536
cdef size_t OUTPUT_CHUNK = 262144
cdef unsigned long long UNKNOWN = <unsigned long long>-1


cdef class Archive:
    def __cinit__(self):
        self.decoder = NULL
        self.encoder = NULL
        self.decoded = NULL
        self.output = NULL

    def __init__(self, source, sink, raw=False):
        cdef ZSTD_frameHeader header
        cdef size_t status
        cdef object part
        self.raw_output = bool(raw)
        self.source = source
        self.read1 = getattr(source, "read1", None)
        self.sink = sink
        self.write_buffer = getattr(sink, "write_buffer", None)
        self.input_data = b""
        self.decoded = <unsigned char*>malloc(CHUNK)
        self.output_owner = bytearray(OUTPUT_CHUNK)
        self.output_view = memoryview(self.output_owner).toreadonly()
        self.output = <unsigned char*>PyByteArray_AS_STRING(self.output_owner)
        self.decoder = <void*>ZSTD_createDCtx()
        if self.decoded == NULL or self.output == NULL or self.decoder == NULL:
            raise MemoryError()
        # Frame headers are at most 18 bytes; preserve short reads.
        while len(self.input_data) < 18:
            part = source.read(18 - len(self.input_data))
            if not isinstance(part, bytes):
                raise TypeError("source.read must return bytes")
            if len(part) > 18 - len(self.input_data):
                raise ValueError("source returned too much data")
            if not part:
                break
            self.input_data += part
            self.source_total += len(part)
        status = ZSTD_getFrameHeader(
            &header, PyBytes_AS_STRING(self.input_data), len(self.input_data)
        )
        if ZSTD_isError(status) or status != 0 or header.frameType != 0:
            raise ValueError("invalid Zstandard frame")
        if header.dictID:
            raise ValueError("Zstandard dictionaries are not supported")
        if header.windowSize > 64 * 1024 * 1024:
            raise ValueError("Zstandard window exceeds limit")
        self.content_size = header.frameContentSize
        self.known_size = header.frameContentSize != UNKNOWN
        if self.known_size and self.content_size > LIMIT:
            raise ValueError("decoded archive exceeds limit")
        if self.raw_output:
            return
        self.encoder = <void*>ZSTD_createCCtx()
        if self.encoder == NULL:
            raise MemoryError()
        if ZSTD_isError(
            ZSTD_CCtx_setParameter(<ZSTD_CCtx*>self.encoder, ZSTD_c_compressionLevel, 3)
        ):
            raise ValueError("could not initialize Zstandard encoder")
        if ZSTD_isError(
            ZSTD_CCtx_setParameter(<ZSTD_CCtx*>self.encoder, ZSTD_c_strategy, ZSTD_fast)
        ):
            raise ValueError("could not initialize Zstandard encoder")
        if ZSTD_isError(ZSTD_CCtx_setParameter(<ZSTD_CCtx*>self.encoder, ZSTD_c_checksumFlag, 1)):
            raise ValueError("could not initialize Zstandard encoder")
        if (
            self.known_size
            and ZSTD_isError(
                ZSTD_CCtx_setPledgedSrcSize(<ZSTD_CCtx*>self.encoder, self.content_size)
            )
        ):
            raise ValueError("could not initialize Zstandard encoder")

    def __dealloc__(self):
        if self.decoder != NULL:
            ZSTD_freeDCtx(<ZSTD_DCtx*>self.decoder)
        if self.encoder != NULL:
            ZSTD_freeCCtx(<ZSTD_CCtx*>self.encoder)
        free(self.decoded)

    cdef void _refill(self) except *:
        cdef object part
        cdef uint64_t available = LIMIT - self.source_total + 1
        cdef Py_ssize_t request = 65536 if self.read1 is not None else 1024
        if available < <uint64_t>request:
            request = <Py_ssize_t>available
        part = self.read1(request) if self.read1 is not None else self.source.read(request)
        if not isinstance(part, bytes):
            raise TypeError("source.read must return bytes")
        if len(part) > request:
            raise ValueError("source returned too much data")
        self.source_total += len(part)
        if self.source_total > LIMIT:
            raise ValueError("source exceeds limit")
        self.input_data = part
        self.input_pos = 0

    cdef void _decode(self) except *:
        cdef ZSTD_inBuffer inp
        cdef ZSTD_outBuffer out
        cdef size_t status
        while True:
            if (
                self.input_pos == <size_t>PyBytes_GET_SIZE(self.input_data)
                and not self.drain_decoder
            ):
                self._refill()
                if not self.input_data:
                    raise ValueError("truncated Zstandard frame")
            inp.src = PyBytes_AS_STRING(self.input_data)
            inp.size = PyBytes_GET_SIZE(self.input_data)
            inp.pos = self.input_pos
            out.dst = self.decoded
            out.size = CHUNK
            out.pos = 0
            status = ZSTD_decompressStream(<ZSTD_DCtx*>self.decoder, &out, &inp)
            if ZSTD_isError(status):
                raise ValueError("invalid Zstandard frame")
            if self.drain_decoder and inp.pos == self.input_pos and out.pos == 0 and status != 0:
                self.drain_decoder = False
                continue
            break
        self.drain_decoder = out.pos == CHUNK
        self.input_pos = inp.pos
        self.decoded_pos = 0
        self.decoded_len = out.pos
        self.decoded_total += out.pos
        if self.decoded_total > LIMIT:
            raise ValueError("decoded archive exceeds limit")
        if status == 0:
            if inp.pos != inp.size:
                raise ValueError("trailing data after Zstandard frame")
            self._refill()
            if self.input_data:
                raise ValueError("trailing data after Zstandard frame")
            self.input_finished = True

    cdef Py_ssize_t read(self, unsigned char* dest, Py_ssize_t n) except -1:
        cdef Py_ssize_t total = 0
        cdef size_t take
        if n < 0:
            raise ValueError("a bounded read size is required")
        while total < n:
            if self.decoded_pos == self.decoded_len:
                if self.input_finished:
                    break
                self._decode()
                continue
            take = min(<size_t>(n - total), self.decoded_len - self.decoded_pos)
            memcpy(dest + total, self.decoded + self.decoded_pos, take)
            self.decoded_pos += take
            total += take
        return total

    cdef int _emit(self, size_t n) except -1:
        cdef object data, written
        if self.output_total + n > LIMIT:
            raise ValueError("output exceeds limit")
        if self.write_buffer is not None:
            # The sink consumes this view synchronously; its owner stays alive.
            data = self.output_view[:n]
            try:
                written = self.write_buffer(data)
            finally:
                data.release()
        else:
            data = (<char*>self.output)[:n]
            written = self.sink.write(data)
        if written != n:
            raise OSError("short write to output")
        self.output_total += n
        return 0

    cdef int _compress(self, const unsigned char* data, size_t n, int directive) except -1:
        cdef ZSTD_inBuffer inp
        cdef ZSTD_outBuffer out
        cdef size_t status
        inp.src = data
        inp.size = n
        inp.pos = 0
        while True:
            out.dst = self.output
            out.size = OUTPUT_CHUNK
            out.pos = self.output_pos
            status = ZSTD_compressStream2(<ZSTD_CCtx*>self.encoder, &out, &inp, directive)
            if ZSTD_isError(status):
                raise ValueError("could not encode Zstandard frame")
            self.output_pos = out.pos
            if self.output_pos == OUTPUT_CHUNK:
                self._emit(self.output_pos)
                self.output_pos = 0
            if inp.pos == inp.size and (directive == ZSTD_e_continue or status == 0):
                if directive == ZSTD_e_end and self.output_pos:
                    self._emit(self.output_pos)
                    self.output_pos = 0
                break
        return 0

    cdef int write(self, const unsigned char* data, Py_ssize_t n, bint force) except -1:
        cdef size_t take, pos = 0
        if n < 0 or self.output_finished:
            raise ValueError("invalid archive write")
        if (
            <uint64_t>n > LIMIT - self.written_total
            or (self.known_size and <uint64_t>n > self.content_size - self.written_total)
        ):
            raise ValueError("encoded data exceeds declared size")
        self.written_total += n
        if self.raw_output:
            while pos < <size_t>n:
                take = min(OUTPUT_CHUNK - self.output_pos, <size_t>n - pos)
                memcpy(self.output + self.output_pos, data + pos, take)
                self.output_pos += take
                pos += take
                if self.output_pos == OUTPUT_CHUNK:
                    self._emit(self.output_pos)
                    self.output_pos = 0
            if force and self.output_pos:
                self._emit(self.output_pos)
                self.output_pos = 0
            return 0
        if n:
            self._compress(data, n, ZSTD_e_continue)
        self.since_flush += n
        # Keep Zstandard's block boundaries independent of delivery batches.
        # Only forced writes (including the demo header) need immediate delivery.
        if force or self.since_flush >= 65536:
            self._compress(NULL, 0, ZSTD_e_flush)
            self.since_flush = 0
            if force and self.output_pos:
                self._emit(self.output_pos)
                self.output_pos = 0
        return 0

    cdef void finish(self) except *:
        if self.output_finished:
            raise ValueError("archive already finished")
        if self.known_size and self.written_total != self.content_size:
            raise ValueError("encoded data does not match declared size")
        if self.decoded_pos != self.decoded_len:
            raise ValueError("unconsumed decoded data")
        while not self.input_finished:
            self._decode()
            if self.decoded_len:
                raise ValueError("unconsumed decoded data")
        if self.raw_output:
            if self.output_pos:
                self._emit(self.output_pos)
                self.output_pos = 0
        else:
            self._compress(NULL, 0, ZSTD_e_end)
        self.output_finished = True
