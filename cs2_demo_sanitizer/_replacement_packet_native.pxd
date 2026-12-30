from ._replacement_native cimport Replacement

cdef Py_ssize_t edit_replacement_packet(
    unsigned char* data,
    Py_ssize_t size,
    unsigned int kind,
    Replacement state,
    object ids=*,
    object edits=*
) except -1
