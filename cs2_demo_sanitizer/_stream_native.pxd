from libc.stdint cimport uint64_t
from ._archive_native cimport Archive
from ._snappy_native cimport Snappy

cdef list identity_lookahead(Archive archive, Snappy snappy, object ids, uint64_t offset)
