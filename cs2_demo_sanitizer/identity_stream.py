"""One identity mapping and one set of protocol state per browser download."""

from .identity import IdentityMap, fields
from ._identity_proto_native import handles
from .identity_entities import IdentityEntities
from .identity_tables import IdentityTables


class IdentityStream:
    def __init__(self):
        self.pending_offset = None
        self.ids = IdentityMap()
        self.entities = IdentityEntities(self.ids)
        self.tables = IdentityTables(self.ids, self.entities)

    def command(self, kind, data):
        if kind in (4, 5):
            return self.entities.command(kind, data)
        if kind == 6:
            return self.tables.snapshot(data)
        # CDemoFullPacket also carries a packet in field 2. The native packet
        # walker handles it after applying the table snapshot in field 1.
        output = None
        for number, wire, start, end in fields(data):
            if number == 1:
                if wire != 2:
                    raise ValueError("invalid full packet string tables")
                snapshot = self.tables.snapshot(data[start:end])
                if output is None:
                    output = bytearray(data)
                output[start:end] = snapshot
        return bytes(output) if output is not None else data

    @staticmethod
    def handles(kind):
        return handles(kind)

    def message(self, kind, data):
        if self.pending_offset is not None and kind in (45, 51, 55):
            raise ValueError("entity update before sign-on tables completed")
        if kind in (40, 41, 42, 55):
            return self.entities.message(kind, data)
        if kind in (44, 45, 51):
            return self.tables.message(kind, data)
        if kind in (70, 78):
            raise ValueError("unsupported split or encrypted identity payload")
        return self.ids.message(kind, data)
