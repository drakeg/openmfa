"""Minimal, strict BER codec for LDAP (definite lengths only, single-octet identifiers only)."""
from dataclasses import dataclass

MAX_DEPTH = 32


class BerError(ValueError):
    pass


@dataclass(frozen=True)
class Tlv:
    tag: int  # single identifier octet (class | constructed | number < 31)
    value: bytes

    @property
    def constructed(self) -> bool:
        return bool(self.tag & 0x20)

    def children(self, depth: int = 0) -> list["Tlv"]:
        if depth > MAX_DEPTH:
            raise BerError("nesting too deep")
        if not self.constructed:
            raise BerError("primitive value has no children")
        out: list[Tlv] = []
        off = 0
        while off < len(self.value):
            tlv, off = read_tlv(self.value, off)
            out.append(tlv)
        return out

    def encode(self) -> bytes:
        return encode(self.tag, self.value)


def _length_octets(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def frame_length(buf: bytes | bytearray, max_len: int) -> int | None:
    """Total byte length of the first TLV in buf, or None if more bytes are needed.

    Raises BerError on a multi-byte tag, indefinite length (0x80), more than 4 length octets or a total size over max_len.
    A non-minimal long-form length is tolerated.
    """
    if len(buf) >= 1 and (buf[0] & 0x1F) == 0x1F:
        raise BerError("multi-byte tags are not supported")
    if len(buf) < 2:
        return None
    first = buf[1]
    if first == 0x80:
        raise BerError("indefinite length is not supported")
    if first < 0x80:
        total = 2 + first
    else:
        n = first & 0x7F
        if n > 4:
            raise BerError("length is too long")
        if len(buf) < 2 + n:
            return None
        total = 2 + n + int.from_bytes(bytes(buf[2:2 + n]), "big")
    if total > max_len:
        raise BerError("message is too large")
    if len(buf) < total:
        return None
    return total


def read_tlv(buf: bytes, offset: int = 0) -> tuple[Tlv, int]:
    """Parse one TLV starting at offset. Returns (tlv, next_offset)."""
    end = len(buf)
    if offset >= end:
        raise BerError("truncated")
    tag = buf[offset]
    if (tag & 0x1F) == 0x1F:
        raise BerError("multi-byte tags are not supported")
    pos = offset + 1
    if pos >= end:
        raise BerError("truncated")
    first = buf[pos]
    pos += 1
    if first == 0x80:
        raise BerError("indefinite length is not supported")
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        if n > 4:
            raise BerError("length is too long")
        if pos + n > end:
            raise BerError("truncated")
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + length > end:
        raise BerError("truncated")
    return Tlv(tag, bytes(buf[pos:pos + length])), pos + length


def encode(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _length_octets(len(value)) + value


def enc_int(n: int, tag: int = 0x02) -> bytes:
    """Minimal two's-complement INTEGER / ENUMERATED."""
    magnitude = n if n >= 0 else ~n
    size = (magnitude.bit_length() + 8) // 8
    return encode(tag, n.to_bytes(size, "big", signed=True))


def dec_int(value: bytes, max_octets: int = 4) -> int:
    if not value or len(value) > max_octets:
        raise BerError("bad integer")
    return int.from_bytes(value, "big", signed=True)


def enc_bool(b: bool, tag: int = 0x01) -> bytes:
    return encode(tag, b"\xff" if b else b"\x00")


def dec_bool(value: bytes) -> bool:
    if len(value) != 1:
        raise BerError("bad boolean")
    return value != b"\x00"


def enc_str(s: str | bytes, tag: int = 0x04) -> bytes:
    return encode(tag, s.encode("utf-8") if isinstance(s, str) else bytes(s))


def enc_seq(*parts: bytes, tag: int = 0x30) -> bytes:
    return encode(tag, b"".join(parts))


def enc_set(*parts: bytes, tag: int = 0x31) -> bytes:
    return encode(tag, b"".join(parts))


def check_nesting(data: bytes, depth: int = 0) -> None:
    """Walk every constructed element and fail if nesting exceeds MAX_DEPTH or any element is malformed."""
    off = 0
    while off < len(data):
        tlv, off = read_tlv(data, off)
        if tlv.constructed:
            if depth + 1 > MAX_DEPTH:
                raise BerError("nesting too deep")
            check_nesting(tlv.value, depth + 1)
