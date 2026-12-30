"""Decode Source 2 entity field paths and edit identity values in place.

Serializer models follow demoinfocs-golang (see identity_paths for license).
Delta packets retain class, polymorphic pointer and item attribute state.
"""

from ._identity_native import (
    EntityBits,
    PolyDecoder,
    ValueDecoder,
    ValueKind,
    entity_values,
    entity_updates,
)
from ._identity_proto_native import entity_packet_header
from .identity_values import make_decoder
from .identity import _encode, fields, varint

_MAX_MESSAGE = 16 * 1024 * 1024
_MAX_SYMBOLS = 131072
_MAX_FIELDS = 131072
_MAX_SERIALIZERS = 16384
_MAX_CLASSES = 16384


def _items(data):
    if len(data) > _MAX_MESSAGE:
        raise ValueError("entity metadata exceeds size limit")
    return fields(data)


def _number(data, wire, start, end):
    if wire != 0:
        raise ValueError("invalid entity metadata integer")
    value, pos = varint(data, start)
    if pos != end or value > 0x7FFFFFFF:
        raise ValueError("invalid entity metadata integer")
    return value


def _bytes(data, wire, start, end):
    if wire != 2:
        raise ValueError("invalid entity metadata bytes")
    return data[start:end]


def _text(data, wire, start, end):
    try:
        return _bytes(data, wire, start, end).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid entity metadata text") from exc


def _indices(data):
    pos = 0
    while pos < len(data):
        value, next_pos = varint(data, pos)
        if next_pos <= pos or next_pos > len(data) or value > 0x7FFFFFFF:
            raise ValueError("invalid serializer field index")
        yield value
        pos = next_pos


def _flattened(data):
    symbols, raw_fields, raw_serializers = [], [], []
    for number, wire, start, end in _items(data):
        if number == 1:
            raw_serializers.append(_bytes(data, wire, start, end))
            if len(raw_serializers) > _MAX_SERIALIZERS:
                raise ValueError("too many serializers")
        elif number == 2:
            symbols.append(_text(data, wire, start, end))
            if len(symbols) > _MAX_SYMBOLS:
                raise ValueError("too many serializer symbols")
        elif number == 3:
            raw_fields.append(_bytes(data, wire, start, end))
            if len(raw_fields) > _MAX_FIELDS:
                raise ValueError("too many serializer fields")
    if not symbols or not raw_fields or not raw_serializers:
        raise ValueError("incomplete flattened serializer")

    def symbol(index):
        if index >= len(symbols):
            raise ValueError("invalid serializer symbol index")
        return symbols[index]

    # Scalar decoders also need the encoded flags and numeric ranges.
    descriptors = []
    for encoded in raw_fields:
        refs = {}
        alternatives = []
        for number, wire, start, end in _items(encoded):
            if number == 8:
                refs[8] = _number(encoded, wire, start, end)
            if number == 11:
                nested = _bytes(encoded, wire, start, end)
                name, version = None, 0
                for n, w, a, b in fields(nested):
                    if n == 1:
                        name = symbol(_number(nested, w, a, b))
                    elif n == 2:
                        version = _number(nested, w, a, b)
                if name is None:
                    raise ValueError("missing polymorphic serializer")
                alternatives.append((name, version))
            if number in (1, 2, 7, 9, 10, 12):
                if number in refs:
                    raise ValueError("duplicate serializer field symbol")
                refs[number] = symbol(_number(encoded, wire, start, end))
        if alternatives:
            refs[11] = tuple(alternatives)
        descriptors.append((refs, encoded))

    serializers = {}
    for encoded in raw_serializers:
        name_index = None
        version = 0
        indexes = []
        seen_version = False
        for number, wire, start, end in _items(encoded):
            if number == 1:
                if name_index is not None:
                    raise ValueError("duplicate serializer name")
                name_index = _number(encoded, wire, start, end)
            elif number == 2:
                if seen_version:
                    raise ValueError("duplicate serializer version")
                seen_version = True
                version = _number(encoded, wire, start, end)
            elif number == 3:
                if wire == 0:
                    indexes.append(_number(encoded, wire, start, end))
                elif wire == 2:
                    indexes.extend(_indices(_bytes(encoded, wire, start, end)))
                else:
                    raise ValueError("invalid serializer fields")
                if len(indexes) > _MAX_FIELDS:
                    raise ValueError("too many serializer field references")
        if name_index is None or any(index >= len(descriptors) for index in indexes):
            raise ValueError("invalid serializer description")
        key = (symbol(name_index), version)
        if key in serializers:
            raise ValueError("duplicate serializer description")
        serializers[key] = tuple(indexes)
    return tuple(descriptors), serializers


def _class_info(data, field_number, name_number):
    classes = {}
    for number, wire, start, end in _items(data):
        if number != field_number:
            continue
        encoded = _bytes(data, wire, start, end)
        class_id = None
        name = None
        for subnumber, subwire, substart, subend in _items(encoded):
            if subnumber == 1:
                if class_id is not None:
                    raise ValueError("duplicate entity class id")
                class_id = _number(encoded, subwire, substart, subend)
            elif subnumber == name_number:
                if name is not None:
                    raise ValueError("duplicate entity class name")
                name = _text(encoded, subwire, substart, subend)
        if class_id is None or not name or class_id >= _MAX_CLASSES or class_id in classes:
            raise ValueError("invalid entity class")
        classes[class_id] = name
        if len(classes) > _MAX_CLASSES:
            raise ValueError("too many entity classes")
    if not classes:
        raise ValueError("missing entity classes")
    return classes


class IdentityEntities:
    def __init__(self, ids):
        self.ids = ids
        self.descriptors = ()
        self.serializers = {}
        self.classes = {}
        self.max_classes = None
        self.active = None
        self._root_handles = {}
        self._next_root_handle = 0
        self.defaults = {}
        self.cache = {}
        self._native_cache = None
        self._cache_size = 0

    def _schema(self, data):
        descriptors, serializers = _flattened(data)
        self._root_handles.clear()
        self.cache.clear()
        self._native_cache = None
        self._cache_size = 0
        self.serializers = serializers
        self.descriptors = [self._field(refs, encoded) for refs, encoded in descriptors]

    def _root_handle(self, root):
        handle = self._root_handles.get(root)
        if handle is None:
            handle = self._next_root_handle
            self._next_root_handle += 1
            self._root_handles[root] = handle
        return handle

    def _field(self, refs, encoded):
        name, typename = refs[2], refs[1]
        base = typename.split("<")[0].split("[")[0].rstrip(" *")
        nested = refs.get(7)
        poly = refs.get(11)
        if nested:
            pointer = (
                poly
                or "*" in typename
                or base.startswith("CBodyComponent")
                or base in ("CLightComponent", "CRenderComponent", "CPhysicsComponent")
            )
            return ("pointer" if pointer else "table", (nested, refs.get(8, 0)), poly)
        vector = base in ("CUtlVector", "CNetworkUtlVectorBase")
        if vector:
            base = typename.split("<", 1)[1].split(">")[0].strip().split("<")[0]
        if name in ("m_steamID", "m_xuid", "m_DamagerXuid", "m_RecipientXuid"):
            if base != "uint64" or refs.get(10) not in (None, "fixed64"):
                raise ValueError("unsupported player ID encoding")
            decoder = self._fixed_id if refs.get(10) == "fixed64" else self._steam_id
        elif name in ("m_iAccountID", "m_unAccountID", "m_OriginalOwnerXuidLow"):
            if base != "uint32" or refs.get(10):
                raise ValueError("unsupported item owner encoding")
            decoder = self._owner
        elif name == "m_iAttributeDefinitionIndex":
            decoder = _attribute
        elif name in ("m_iRawValue32", "m_flInitialValue"):
            decoder = _attribute_value
        elif name == "m_nAccountIDs":
            decoder = self._signed_account
        else:
            decoder = make_decoder(refs, encoded, base)
        return ("vector" if vector else "scalar", decoder, None)

    def _fixed_id(self, reader):
        start = reader.pos
        value = reader.read(64)
        alias = self.ids.steam(value)
        if value != alias:
            reader.replace(start, alias.to_bytes(8, "little"))

    def _steam_id(self, reader):
        start = reader.pos
        value = reader.varint()
        alias = self.ids.steam(value)
        if value != alias:
            reader.replace(start, _encode(alias))

    def _owner(self, reader):
        start = reader.pos
        value = reader.varint()
        alias = self.ids.owner(value)
        if alias is not None:
            reader.replace(start, _encode(alias))

    def _signed_account(self, reader):
        start = reader.pos
        value = reader.signed()
        if value:
            alias = self.ids.account(value & 0xFFFFFFFF)
            if alias >= 1 << 31:
                alias -= 1 << 32
            reader.replace(start, _encode((alias << 1) ^ (alias >> 31)))

    def _resolve(self, root, path, poly_state, cache):
        name = (root, 0)
        pos = 0
        cacheable = True
        serializers = self.serializers
        descriptors = self.descriptors
        path_len = len(path)
        while True:
            if path[pos] < 0:
                raise ValueError("negative entity field index")
            index = serializers[name][path[pos]]
            model, target, alternatives = descriptors[index]
            pos += 1
            if model == "pointer":
                if alternatives:
                    cacheable = False
                    if pos == path_len:
                        return PolyDecoder(poly_state, alternatives, target, index)
                    name = poly_state.get(index, target)
                elif pos == path_len:
                    decoder = _presence
                    break
                else:
                    name = target
            elif model == "table" and path_len > pos + 1:
                pos += 1
                name = target
            else:
                decoder = (
                    _length
                    if model == "table" or (model == "vector" and pos == path_len)
                    else target
                )
                break
        if cacheable and self._cache_size < 65536:
            cache[path] = decoder
            self._cache_size += 1
        return decoder

    def _values(self, reader, root, state):
        entity_values(
            self, reader, root, state, _attribute, _attribute_value, self._root_handle(root)
        )

    def _packet(self, data):
        count, vis, a, b = entity_packet_header(data)
        if a < 0 and not count:
            return data
        if a < 0 or count > 16384 or not self.max_classes:
            raise ValueError("invalid entity packet")
        raw = data[a:b]
        reader = EntityBits(raw)
        entity_updates(self, reader, count, bool(vis), _attribute, _attribute_value)
        changed = reader.result()
        return data if changed is raw else data[:a] + changed + data[b:]

    def command(self, kind: int, data: bytes) -> bytes:
        if kind == 4:
            payload = None
            for number, wire, start, end in _items(data):
                if number == 1:
                    if payload is not None:
                        raise ValueError("duplicate demo send table")
                    payload = _bytes(data, wire, start, end)
            if payload is None:
                raise ValueError("missing demo send table")
            size, pos = varint(payload, 0)
            if pos > len(payload) or size != len(payload) - pos:
                raise ValueError("invalid demo send table length")
            self._schema(payload[pos:])
        elif kind == 5:
            self.classes = _class_info(data, 1, 2)
            self._root_handles.clear()
        else:
            raise ValueError("unsupported entity demo command")
        return data

    def message(self, kind: int, data: bytes) -> bytes:
        if kind == 40:
            maximum = None
            for number, wire, start, end in _items(data):
                if number == 11:
                    if maximum is not None:
                        raise ValueError("duplicate maximum entity classes")
                    maximum = _number(data, wire, start, end)
            if maximum is None or not 0 < maximum <= _MAX_CLASSES:
                raise ValueError("invalid maximum entity classes")
            self.max_classes = maximum
        elif kind == 41:
            self._schema(data)
        elif kind == 42:
            if any(n == 2 for n, *_ in fields(data)):
                self.classes = _class_info(data, 2, 3)
                self._root_handles.clear()
        elif kind == 55:
            return self._packet(data)
        else:
            raise ValueError("unsupported entity message")
        return data

    def baseline(self, key: str, data: bytes) -> bytes:
        if not data:
            return data
        class_id = int(key.split(":", 1)[0])
        reader = EntityBits(data)
        state = {}
        self._values(reader, self.classes[class_id], state)
        if ":" not in key:
            self.defaults[class_id] = state
        return reader.result()


_presence = ValueDecoder(ValueKind.FIXED, 1)
_length = ValueDecoder(ValueKind.VARINT)


def _attribute(reader):
    reader.varint()


def _attribute_value(reader):
    reader.skip(32)
