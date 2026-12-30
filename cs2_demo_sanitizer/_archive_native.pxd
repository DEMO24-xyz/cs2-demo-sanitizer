from libc.stddef cimport size_t
from libc.stdint cimport uint64_t

cdef class Archive:
    cdef object source, sink, input_data, read1, write_buffer
    cdef object output_owner, output_view
    cdef void* decoder
    cdef void* encoder
    cdef unsigned char* decoded
    cdef unsigned char* output
    cdef size_t input_pos, decoded_pos, decoded_len, output_pos
    cdef uint64_t source_total, decoded_total, written_total, output_total
    cdef uint64_t content_size, since_flush
    cdef bint known_size, input_finished, output_finished, drain_decoder, raw_output
    cdef void _refill(self) except *
    cdef void _decode(self) except *
    cdef int _emit(self, size_t n) except -1
    cdef int _compress(self, const unsigned char* data, size_t n, int directive) except -1
    cdef Py_ssize_t read(self, unsigned char* dest, Py_ssize_t n) except -1
    cdef int write(self, const unsigned char* data, Py_ssize_t n, bint force) except -1
    cdef void finish(self) except *
