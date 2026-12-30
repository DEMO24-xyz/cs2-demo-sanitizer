"""Length-preserving player identity edits for known packet protobufs.

String tables and entities share this mapping through IdentityStream.
"""

import re
import secrets

from ._identity_proto_native import encode as _encode, fields, varint, rewrite

_STEAM_BASE = 0x0110000100000000
_ACCOUNT_MAX = 0xFFFFFFFF
_MAX_IDENTITIES = 4096
_MAX_DESCRIPTORS = 4096


def _one(data, number, wire, required=False):
    found = None
    for n, w, start, end in fields(data):
        if n == number:
            if w != wire or found is not None:
                raise ValueError("unexpected or duplicate protobuf field")
            found = data[start:end]
    if required and found is None:
        raise ValueError("missing protobuf field")
    return found


def _number(data):
    value, end = varint(data, 0)
    if end != len(data):
        raise ValueError("invalid protobuf integer")
    return value


def _bounds(value, base):
    low = 1
    while low * base <= value:
        low *= base
    return low, low * base - 1


class IdentityMap:
    def __init__(self):
        self._forward = {}
        self._reverse = {}
        self._other_owners = set()
        self._descriptors = {}

    def owner(self, value):
        """Preserve unrelated item owners. A later roster conflict must stop the job."""
        if value in self._forward:
            return self._forward[value]
        if value:
            if len(self._other_owners) >= _MAX_IDENTITIES:
                raise ValueError("item owner limit exceeded")
            self._other_owners.add(value)
        return None

    def account(self, value):
        if not isinstance(value, int) or value < 0 or value > _ACCOUNT_MAX:
            raise ValueError("invalid account ID")
        if not value:
            return value
        if value in self._forward:
            return self._forward[value]
        if value in self._other_owners:
            raise ValueError("player first appeared as an unresolved item owner")
        if value in self._reverse:
            raise ValueError("original account collides with an emitted alias")
        if len(self._forward) >= _MAX_IDENTITIES:
            raise ValueError("identity limit exceeded")
        decimal = _bounds(value, 10)
        binary = _bounds(value, 2)
        half = _bounds(value // 2, 10) if value // 2 else (0, 0)
        # Equal bit lengths imply equal unsigned varint widths. For signed
        # int32 zigzag, negative values instead encode the complemented bits.
        lo = max(1, decimal[0], binary[0], half[0] * 2)
        hi = min(_ACCOUNT_MAX - 1, decimal[1], binary[1], half[1] * 2 + 1)
        if value >= 1 << 31:
            low, high = _bounds(((_ACCOUNT_MAX - value) << 1) | 1, 128)
            lo = max(lo, _ACCOUNT_MAX - (high >> 1))
            hi = min(hi, _ACCOUNT_MAX - (low >> 1))
        lo += (value - lo) & 1
        count = (hi - lo) // 2 + 1
        if count <= 0:
            raise ValueError("no compatible identity aliases")
        # Random cyclic traversal avoids falsely declaring a small domain full.
        start = secrets.randbelow(count)
        for offset in range(min(count, _MAX_IDENTITIES * 3 + 1)):
            candidate = lo + 2 * ((start + offset) % count)
            if (
                candidate != value
                and candidate not in self._forward
                and candidate not in self._reverse
                and candidate not in self._other_owners
            ):
                self._forward[value] = candidate
                self._reverse[candidate] = value
                return candidate
        raise ValueError("compatible identity aliases exhausted")

    def steam(self, value):
        if not isinstance(value, int) or value < 0 or value >= 1 << 64:
            raise ValueError("invalid Steam ID")
        if value & ~_ACCOUNT_MAX != _STEAM_BASE:
            return value
        return _STEAM_BASE | self.account(value & _ACCOUNT_MAX)

    def _text(self, value):
        match = re.fullmatch(rb"STEAM_([01]):([01]):([0-9]+)", value)
        if match:
            half = int(match.group(3))
            account = half * 2 + int(match.group(2))
            replacement = self.account(account)
            result = (
                b"STEAM_"
                + match.group(1)
                + b":"
                + str(replacement & 1).encode()
                + b":"
                + str(replacement // 2).encode().zfill(len(match.group(3)))
            )
        else:
            match = re.fullmatch(rb"\[U:1:([0-9]+)\]", value)
            if match:
                digits = match.group(1)
                result = (
                    b"[U:1:" + str(self.account(int(digits))).encode().zfill(len(digits)) + b"]"
                )
            elif re.fullmatch(rb"[0-9]+", value):
                number = int(value)
                alias = self.steam(number) if number > _ACCOUNT_MAX else self.account(number)
                result = str(alias).encode().zfill(len(value))
            elif value in (b"", b"BOT", b"HLTV", b"STEAM_ID_PENDING", b"UNKNOWN"):
                return value
            else:
                raise ValueError("unsupported player network ID string")
        if len(result) != len(value):
            raise ValueError("network ID string width changed")
        return result

    def _rewrite(self, data, rules):
        return rewrite(self, data, rules)

    def _item(self, data):
        def known_account(value):
            account = _number(value)
            if account > _ACCOUNT_MAX:
                raise ValueError("invalid item owner account ID")
            alias = self.owner(account)
            return _encode(alias) if alias is not None else value

        return self._rewrite(data, {1: (0, known_account)})

    def _reservation(self, data):
        team = lambda x: self._rewrite(x, {5: (2, lambda y: self._rewrite(y, {1: (0, "account")}))})
        return self._rewrite(
            data,
            {
                1: ((0, 2), "accounts"),
                5: (2, lambda x: self._rewrite(x, {1: (0, "account")})),
                12: (2, team),
                13: ((0, 2), "accounts"),
            },
        )

    def _deep_stats(self, data):
        def player(value):
            return self._rewrite(value, {1: (0, "account"), 34: ((0, 2), "accounts")})

        match = lambda x: self._rewrite(
            x, {1: (2, player), 2: (2, lambda y: self._rewrite(y, {1: (0, "account")}))}
        )
        return self._rewrite(data, {1: (0, "account"), 3: (2, match)})

    def _wrapped(self, data):
        kind = _number(_one(data, 1, 0, True))
        if kind == 72:
            raise ValueError("recursive wrapped user message")
        _one(data, 2, 2, True)
        return self._rewrite(data, {2: (2, lambda x: self.message(kind, x))})

    def _descriptors_message(self, data):
        descriptors = {}
        for number, wire, start, end in fields(data):
            if number != 1:
                continue
            if wire != 2:
                raise ValueError("invalid event descriptor")
            entry = data[start:end]
            event_id = _number(_one(entry, 1, 0, True))
            name = _one(entry, 2, 2, True)
            keys = []
            for n, w, s, e in fields(entry):
                if n == 3:
                    if w != 2:
                        raise ValueError("invalid event descriptor key")
                    key = entry[s:e]
                    keys.append((_one(key, 2, 2, True), _number(_one(key, 1, 0, True))))
            if event_id in descriptors or len(keys) > 256:
                raise ValueError("duplicate or oversized event descriptor")
            descriptors[event_id] = (name, keys)
            if len(descriptors) > _MAX_DESCRIPTORS:
                raise ValueError("event descriptor limit exceeded")
        self._descriptors = descriptors
        return data

    def _event(self, data):
        event_id = supplied_name = None
        spans = []
        for number, wire, start, end in fields(data):
            if number == 2:
                if wire != 0 or event_id is not None:
                    raise ValueError("invalid event ID")
                event_id = _number(data[start:end])
            elif number == 1:
                supplied_name = data[start:end]
            elif number == 3:
                if wire != 2 or len(spans) >= 256:
                    raise ValueError("invalid event keys")
                spans.append((start, end))
        if event_id not in self._descriptors:
            raise ValueError("event descriptor unavailable")
        name, keys = self._descriptors[event_id]
        if supplied_name is not None and supplied_name != name:
            raise ValueError("event descriptor name mismatch")
        if len(spans) != len(keys):
            raise ValueError("event keys do not match descriptor")
        result = None
        for (start, end), (key_name, key_type) in zip(spans, keys):
            if key_name.lower() not in (b"xuid", b"steamid", b"networkid"):
                continue
            if key_type not in (1, 7):
                raise ValueError("unsupported identity event key type")
            key = data[start:end]
            target, expected = (8, 0) if key_type == 7 else (2, 2)
            found = False
            for n, wire, a, b in fields(key):
                if n == 1 and (wire != 0 or _number(key[a:b]) != key_type):
                    raise ValueError("event key type mismatch")
                if n != target:
                    continue
                if found or wire != expected:
                    raise ValueError("invalid identity event key")
                found = True
                value = key[a:b]
                alias = self._text(value) if expected == 2 else _encode(self.steam(_number(value)))
                if len(alias) != len(value):
                    raise ValueError("event ID width changed")
                if result is None:
                    result = bytearray(data)
                result[start + a : start + b] = alias
            if not found:
                raise ValueError("missing event identity")
        return data if result is None else bytes(result)

    def message(self, kind, data):
        if kind == 7:
            return self._rewrite(data, {4: (2, self._text)})
        if kind == 72:
            return self._wrapped(data)
        if kind == 205:
            return self._descriptors_message(data)
        if kind == 207:
            return self._event(data)
        if kind == 47:
            return self._rewrite(data, {4: (1, "fixed")})
        if kind == 60:
            return self._rewrite(data, {1: (2, lambda x: self._rewrite(x, {2: (1, "fixed")}))})
        if kind == 350:
            return self._rewrite(data, {2: (2, self._reservation)})
        if kind == 352:
            return self._rewrite(data, {1: (2, lambda x: self._rewrite(x, {1: (0, "account")}))})
        if kind in (361, 363):
            return self._rewrite(data, {1: (2, self._item)})
        if kind == 365:
            return self._rewrite(data, {1: (2, lambda x: self._rewrite(x, {2: (0, "account")}))})
        if kind == 367:
            entries = lambda x: self._rewrite(
                x, {3: (2, lambda y: self._rewrite(y, {1: (0, "account")}))}
            )
            return self._rewrite(data, {1: (2, entries)})
        if kind == 368:
            return self._rewrite(data, {1: (2, lambda x: self._rewrite(x, {2: (0, "account")}))})
        if kind == 373:
            inner = lambda x: self._rewrite(x, {1: (0, "steam")})
            return self._rewrite(data, {1: (0, "steam"), 3: (2, inner), 5: (2, inner)})
        if kind == 375:
            return self._rewrite(
                data, {1: (2, lambda x: self._rewrite(x, {2: (0, "steam"), 6: (2, self._item)}))}
            )
        if kind == 376:
            return self._rewrite(data, {1: (0, "steam")})
        if kind == 381:
            return self._rewrite(data, {1: (2, self._deep_stats)})
        if kind == 388:
            return self._rewrite(data, {1: (2, lambda x: self._rewrite(x, {1: (2, self._item)}))})
        if kind == 379:
            victim = lambda x: self._rewrite(x, {3: (0, "steam")})
            damage = lambda x: self._rewrite(x, {2: (0, "steam")})
            event = lambda x: self._rewrite(x, {5: (2, victim), 7: (2, damage)})
            return self._rewrite(data, {2: (2, event)})
        return data
