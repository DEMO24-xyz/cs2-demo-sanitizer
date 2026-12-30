cdef class Snappy:
    cdef unsigned char* decoded
    cdef unsigned char* candidate
    cdef Py_ssize_t decoded_cap, candidate_cap
    cdef unsigned char* decode(
        self, const unsigned char* raw, Py_ssize_t n, Py_ssize_t* size
    ) except NULL
    cdef void _recompress(self, unsigned char* raw, Py_ssize_t n, Py_ssize_t size) except *
    cdef int rewrite(
        self, unsigned char* raw, Py_ssize_t n, Py_ssize_t size, bint verify_all, bint identity=*
    ) except -1
