"""Strict CBAP-1 Core Deterministic CBOR (draft-pinto-cbap-1-01, Section 5.1).

Written from the draft text alone. Each decode is one independent boundary:
the root has depth 0, and a byte string is opaque at the boundary that decodes it.
"""

MAX_BUNDLE_BYTES = 8388608
MAX_BSTR_BYTES = 1048576
MAX_TSTR_UTF8_BYTES = 4096
MAX_COLLECTION_MEMBERS = 64
MAX_NESTING_DEPTH = 32
MAX_POLICY_PAIRS = 5
U64_MAX = 2**64 - 1


class DecodeError(Exception):
    pass


class Tag:
    __slots__ = ("number", "value")

    def __init__(self, number, value):
        self.number, self.value = number, value

    def __eq__(self, o):
        return isinstance(o, Tag) and o.number == self.number and o.value == self.value

    def __repr__(self):
        return f"Tag({self.number}, {self.value!r})"


class CMap:
    """A decoded map, kept as ordered (key, value) pairs so that Python's
    1 == True equality cannot merge or confuse keys."""

    __slots__ = ("items",)

    def __init__(self, items):
        self.items = list(items)

    def __eq__(self, o):
        return isinstance(o, CMap) and [(type(k), k, v) for k, v in self.items] == [
            (type(k), k, v) for k, v in o.items
        ]

    def __repr__(self):
        return "CMap(%r)" % self.items


def is_uint(x):
    return type(x) is int and 0 <= x <= U64_MAX


class _Decoder:
    def __init__(self, data, allow_tags):
        self.d = data
        self.i = 0
        self.allow_tags = allow_tags  # None = reject all tags; otherwise list collecting tags
        self.tags = []

    def need(self, n):
        # checked cursor arithmetic before slicing/allocating
        if n < 0 or n > len(self.d) - self.i:
            raise DecodeError("declared length exceeds remaining input")

    def byte(self):
        self.need(1)
        b = self.d[self.i]
        self.i += 1
        return b

    def arg(self, ai):
        if ai < 24:
            return ai
        if ai in (24, 25, 26, 27):
            n = 1 << (ai - 24)
            self.need(n)
            v = int.from_bytes(self.d[self.i : self.i + n], "big")
            self.i += n
            minimum = {24: 24, 25: 0x100, 26: 0x10000, 27: 0x100000000}[ai]
            if v < minimum:
                raise DecodeError("non-shortest argument")
            return v
        if ai == 31:
            raise DecodeError("indefinite length")
        raise DecodeError("reserved additional information")

    def item(self, depth):
        ib = self.byte()
        mt, ai = ib >> 5, ib & 0x1F
        if mt == 7:
            if ai in (20, 21, 22):
                return {20: False, 21: True, 22: None}[ai]
            if ai == 31:
                raise DecodeError("break / indefinite")
            raise DecodeError("float or disallowed simple value")
        v = self.arg(ai)
        if mt == 0:
            return v
        if mt == 1:
            return -1 - v
        if mt == 2:
            if v > MAX_BSTR_BYTES:
                raise DecodeError("bstr exceeds MAX_BSTR_BYTES")
            self.need(v)
            b = bytes(self.d[self.i : self.i + v])
            self.i += v
            return b
        if mt == 3:
            if v > MAX_TSTR_UTF8_BYTES:
                raise DecodeError("tstr exceeds MAX_TSTR_UTF8_BYTES")
            self.need(v)
            raw = bytes(self.d[self.i : self.i + v])
            self.i += v
            try:
                return raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                raise DecodeError("invalid UTF-8")
        if mt == 4:
            if v > MAX_COLLECTION_MEMBERS:
                raise DecodeError("array exceeds MAX_COLLECTION_MEMBERS")
            # each member needs at least one byte: cheap pre-check before iterating
            self.need(v)
            if v and depth + 1 > MAX_NESTING_DEPTH:
                raise DecodeError("nesting depth")
            return [self.item(depth + 1) for _ in range(v)]
        if mt == 5:
            if v > MAX_COLLECTION_MEMBERS:
                raise DecodeError("map exceeds MAX_COLLECTION_MEMBERS")
            self.need(2 * v)
            if v and depth + 1 > MAX_NESTING_DEPTH:
                raise DecodeError("nesting depth")
            items, prev, seen = [], None, set()
            for _ in range(v):
                k0 = self.i
                k = self.item(depth + 1)
                kenc = bytes(self.d[k0 : self.i])
                if kenc in seen:
                    raise DecodeError("duplicate map key")
                if prev is not None and not (prev < kenc):
                    raise DecodeError("map keys not in bytewise lexicographic order")
                seen.add(kenc)
                prev = kenc
                items.append((k, self.item(depth + 1)))
            return CMap(items)
        if mt == 6:
            if self.allow_tags is None:
                raise DecodeError("tag not permitted at this boundary")
            if depth + 1 > MAX_NESTING_DEPTH:
                raise DecodeError("nesting depth")
            self.tags.append(v)
            return Tag(v, self.item(depth + 1))
        raise DecodeError("unreachable major type")


def decode(data, allow_tags=False):
    """Decode exactly one item consuming all of data. Returns (item, tags_seen)."""
    dec = _Decoder(data, [] if allow_tags else None)
    item = dec.item(0)
    if dec.i != len(data):
        raise DecodeError("trailing bytes")
    out = encode(item)
    if out != bytes(data):
        # Section 7.1 step 3 says this cannot be the first failure; reaching it is a bug.
        raise AssertionError("re-encoding differs after all deterministic checks passed")
    return item, dec.tags


def _head(mt, v):
    if v < 24:
        return bytes([(mt << 5) | v])
    for ai, n in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if v < (1 << (8 * n)):
            return bytes([(mt << 5) | ai]) + v.to_bytes(n, "big")
    raise ValueError("argument too large")


def encode(x):
    if x is False:
        return b"\xf4"
    if x is True:
        return b"\xf5"
    if x is None:
        return b"\xf6"
    if type(x) is int:
        return _head(0, x) if x >= 0 else _head(1, -1 - x)
    if isinstance(x, (bytes, bytearray)):
        return _head(2, len(x)) + bytes(x)
    if isinstance(x, str):
        b = x.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(x, (list, tuple)):
        return _head(4, len(x)) + b"".join(encode(e) for e in x)
    if isinstance(x, CMap):
        pairs = sorted(((encode(k), encode(v)) for k, v in x.items), key=lambda p: p[0])
        return _head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    if isinstance(x, dict):
        return encode(CMap(x.items()))
    if isinstance(x, Tag):
        return _head(6, x.number) + encode(x.value)
    raise TypeError("not encodable in CBAP-1: %r" % (x,))
