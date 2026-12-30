cdef class Replacement:
    cdef bytes packets
    cdef dict positions
    cdef public long long replaced, silenced
    cdef int edit(
        self, unsigned char* data, Py_ssize_t length, unsigned int shift, Py_ssize_t* xuid
    ) except -1
