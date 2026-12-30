cdef Py_ssize_t edit_packet(
    unsigned char* data, Py_ssize_t size, unsigned int kind, object ids=*, object edits=*
) except -1

cdef Py_ssize_t edit_chat(
    unsigned char* data, Py_ssize_t size, unsigned int shift, unsigned int kind
) except -1

cdef Py_ssize_t edit_identity(
    unsigned char* data,
    Py_ssize_t size,
    unsigned int shift,
    unsigned int kind,
    object ids,
    object edits,
    Py_ssize_t bit_offset
) except -1

cdef Py_ssize_t finish_tables(unsigned char* base, object ids, object edits) except -1
