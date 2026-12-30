"""Width-preserving edits to Source 2 identity-bearing string tables."""

from cramjam import snappy

from . import exact_snappy
from .identity import fields, varint
from ._identity_tables_native import Bits as _Bits


_MAX_BYTES = 128 * 1024 * 1024
_MAX_TABLES = 4096
_MAX_ENTRIES = 1 << 20
_MAX_KEY = 4096
_MAX_KEY_BYTES = 16 * 1024 * 1024
_MAX_KEYS = 65536
_TARGETS = {"userinfo", "instancebaseline"}


def _parts(data):
    parts = []
    for field in fields(data):
        if len(parts) >= _MAX_ENTRIES:
            raise ValueError("too many string table fields")
        parts.append(field)
    return parts


def _one(parts, number, wire, *, required=False):
    matches = [(start, end) for n, w, start, end in parts if n == number and w == wire]
    if any(n == number and w != wire for n, w, _, _ in parts) or len(matches) > 1:
        raise ValueError("invalid string table protobuf field")
    if not matches:
        if required:
            raise ValueError("missing string table protobuf field")
        return None
    return matches[0]


def _number(data, parts, number, default=0):
    span = _one(parts, number, 0)
    if span is None:
        return default
    value, end = varint(data, span[0])
    if end != span[1] or value > 0x7FFFFFFF:
        raise ValueError("invalid string table integer")
    return value


def _replace(out, start, end, value):
    if len(value) != end - start:
        raise ValueError("string table replacement length mismatch")
    out[start:end] = value


def _uncompress(data):
    try:
        if snappy.decompress_raw_len(data) > _MAX_BYTES:
            raise ValueError("string table exceeds size limit")
        return bytes(snappy.decompress_raw(data))
    except Exception as exc:
        raise ValueError("invalid compressed string table") from exc


def _recompress(original, decoded, changed):
    if decoded == changed:
        return original
    try:
        return exact_snappy.rewrite(original, changed, previously_decoded=True)
    except ValueError as error:
        if str(error) != "unsupported exact-size Snappy block":
            raise
        from ._snappy_native import encode_identity_block

        result = encode_identity_block(changed, len(original))
        if _uncompress(result) != changed:
            raise ValueError("Snappy verification failed")
        return result


class IdentityTables:
    def __init__(self, ids, entities):
        self.ids = ids
        self.entities = entities
        self.tables = []
        self.pending = None
        self.key_bytes = 0
        self.key_count = 0

    def _player(self, data):
        parts = _parts(data)
        fake = _number(data, parts, 5)
        tv = _number(data, parts, 6)
        spans = [_one(parts, n, 1) for n in (2, 4)]
        if fake or tv:
            return data
        out = bytearray(data)
        for span in spans:
            if span is not None:
                start, end = span
                if end - start != 8:
                    raise ValueError("invalid player identity")
                original = int.from_bytes(data[start:end], "little")
                if original:
                    alias = self.ids.steam(original)
                    _replace(out, start, end, alias.to_bytes(8, "little"))
        return bytes(out)

    def _value(self, name, key, value):
        if name == "userinfo":
            return self._player(value) if value else value
        if name == "instancebaseline":
            if key is None:
                raise ValueError("instance baseline has no key")
            try:
                result = self.entities.baseline(key.decode("utf-8"), value)
            except UnicodeDecodeError as exc:
                raise ValueError("invalid instance baseline key") from exc
            if len(result) != len(value):
                raise ValueError("instance baseline length mismatch")
            return result
        return value

    def _entries(self, table, data, count):
        if count > _MAX_ENTRIES:
            raise ValueError("too many string table entries")
        bits = _Bits(data)
        history = []
        index = -1
        for _ in range(count):
            index += 1 if bits.read(1) else bits.varint() + 2
            if index >= _MAX_ENTRIES:
                raise ValueError("string table index exceeds limit")
            key = table["keys"].get(index)
            if bits.read(1):
                prefix = b""
                if bits.read(1):
                    position, length = bits.read(5), bits.read(5)
                    if position >= len(history) or length > len(history[position]):
                        raise ValueError("invalid string table key history")
                    prefix = history[position][:length]
                key = prefix + bits.string()
                if len(key) > _MAX_KEY:
                    raise ValueError("string table key exceeds limit")
                history.append(key)
                if len(history) > 32:
                    history.pop(0)
                if table["name"] in _TARGETS:
                    previous = table["keys"].get(index)
                    key_bytes = (
                        self.key_bytes - (len(previous) if previous is not None else 0) + len(key)
                    )
                    key_count = self.key_count + (previous is None)
                    if key_bytes > _MAX_KEY_BYTES or key_count > _MAX_KEYS:
                        raise ValueError("string table key state exceeds limit")
                    self.key_bytes, self.key_count = key_bytes, key_count
                    table["keys"][index] = key
            if not bits.read(1):
                continue
            compressed = False
            if table["fixed"]:
                size = table["size_bits"]
            else:
                if table["flags"] & 1:
                    compressed = bool(bits.read(1))
                size = (bits.ubitvar() if table["varint"] else bits.read(17)) * 8
            start = bits.pos
            value = bits.payload(size)
            if size % 8:
                raise ValueError("unaligned string table value length")
            decoded = _uncompress(value) if compressed else value
            changed = self._value(table["name"], key, decoded)
            result = _recompress(value, decoded, changed) if compressed else changed
            if result != value:
                bits.put(start, size, result)
        return bytes(bits.data)

    def message(self, kind, data):
        if kind == 51:
            self.tables.clear()
            self.key_bytes = self.key_count = 0
            return data
        if kind not in (44, 45):
            raise ValueError("unsupported string table message")
        parts = _parts(data)
        if kind == 44:
            if len(self.tables) >= _MAX_TABLES:
                raise ValueError("too many string tables")
            name_span = _one(parts, 1, 2, required=True)
            try:
                name = data[slice(*name_span)].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("invalid string table name") from exc
            table = {
                "name": name,
                "fixed": bool(_number(data, parts, 3)),
                "size_bits": _number(data, parts, 5),
                "flags": _number(data, parts, 6),
                "varint": bool(_number(data, parts, 10)),
                "keys": {},
            }
            count = _number(data, parts, 2)
            span = _one(parts, 7, 2)
            compressed = bool(_number(data, parts, 9))
        else:
            table_id = _number(data, parts, 1)
            if table_id >= len(self.tables):
                raise ValueError("unknown string table")
            table = self.tables[table_id]
            count = _number(data, parts, 2)
            span = _one(parts, 3, 2)
            compressed = False
        if kind == 44:
            self.tables.append(table)
            if name == "instancebaseline" and not self.ids._forward:
                # Sign-on can place weapon owners before userinfo. Reserve the
                # table index now and decode its entries at the packet boundary.
                if self.pending is not None:
                    raise ValueError("duplicate pending baseline table")
                self.pending = data, table, count, span, compressed, parts
                return None
        if table["name"] not in _TARGETS:
            return data
        return self._edit(data, table, count, span, compressed, parts)

    def _edit(self, data, table, count, span, compressed, parts):
        if span is None:
            if count:
                raise ValueError("missing string table data")
            result = data
        else:
            start, end = span
            raw = data[start:end]
            decoded = _uncompress(raw) if compressed else raw
            if compressed:
                expected = _number(data, parts, 8)
                if expected and expected != len(decoded):
                    raise ValueError("string table uncompressed size mismatch")
            changed = self._entries(table, decoded, count)
            replacement = _recompress(raw, decoded, changed) if compressed else changed
            out = bytearray(data)
            _replace(out, start, end, replacement)
            result = bytes(out)
        return result

    def snapshot(self, data: bytes) -> bytes:
        out = bytearray(data)
        for number, wire, start, end in _parts(data):
            if number != 1:
                continue
            if wire != 2:
                raise ValueError("invalid snapshot table")
            table_data = data[start:end]
            table_parts = _parts(table_data)
            name_span = _one(table_parts, 1, 2, required=True)
            try:
                name = table_data[slice(*name_span)].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("invalid snapshot table name") from exc
            if name not in _TARGETS:
                continue
            for field, item_wire, item_start, item_end in table_parts:
                if field not in (2, 3):
                    continue
                if item_wire != 2:
                    raise ValueError("invalid snapshot item")
                item = table_data[item_start:item_end]
                item_parts = _parts(item)
                key_span = _one(item_parts, 1, 2)
                value_span = _one(item_parts, 2, 2)
                if value_span is None:
                    continue
                key = item[slice(*key_span)] if key_span is not None else None
                a, b = value_span
                changed = self._value(name, key, item[a:b])
                _replace(out, start + item_start + a, start + item_start + b, changed)
        return bytes(out)
