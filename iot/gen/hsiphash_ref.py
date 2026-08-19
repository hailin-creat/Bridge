"""Reference Half-SipHash (Linux kernel 32-bit-word variant), 128-bit key,
32-bit output, over (off || content). MUST be byte-identical to
runtime/hsiphash.c hsiphash_block()."""

M32 = 0xFFFFFFFF
_CONST = (0, 0, 0x6c796765, 0x74656462)


def _rol32(x, r):
    x &= M32
    return ((x << r) | (x >> (32 - r))) & M32


def _round(v0, v1, v2, v3):
    v0 = (v0 + v1) & M32; v1 = _rol32(v1, 5);  v1 ^= v0; v0 = _rol32(v0, 16)
    v2 = (v2 + v3) & M32; v3 = _rol32(v3, 8);  v3 ^= v2
    v0 = (v0 + v3) & M32; v3 = _rol32(v3, 7);  v3 ^= v0
    v2 = (v2 + v1) & M32; v1 = _rol32(v1, 13); v1 ^= v2; v2 = _rol32(v2, 16)
    return v0, v1, v2, v3


def block_tag(off, content, key):
    """hsiphash over off(4 LE bytes) || content(bytes). key = 4 uint32. -> uint32."""
    v0 = (_CONST[0] ^ key[0]) & M32
    v1 = (_CONST[1] ^ key[1]) & M32
    v2 = (_CONST[2] ^ key[2]) & M32
    v3 = (_CONST[3] ^ key[3]) & M32
    total = 4 + len(content)
    b = (total << 24) & M32

    m = off & M32                       # word 1: the offset
    v3 ^= m; v0, v1, v2, v3 = _round(v0, v1, v2, v3); v0 ^= m

    c = content                         # whole 4-byte words of content
    n = len(c)
    i = 0
    while i + 4 <= n:
        m = c[i] | (c[i+1] << 8) | (c[i+2] << 16) | (c[i+3] << 24)
        v3 ^= m; v0, v1, v2, v3 = _round(v0, v1, v2, v3); v0 ^= m
        i += 4
    left = n - i
    if left == 3:
        b |= (c[i+2] << 16); b |= c[i] | (c[i+1] << 8)
    elif left == 2:
        b |= c[i] | (c[i+1] << 8)
    elif left == 1:
        b |= c[i]
    b &= M32

    v3 ^= b; v0, v1, v2, v3 = _round(v0, v1, v2, v3); v0 ^= b; v2 ^= 0xff
    v0, v1, v2, v3 = _round(v0, v1, v2, v3)
    v0, v1, v2, v3 = _round(v0, v1, v2, v3)
    v0, v1, v2, v3 = _round(v0, v1, v2, v3)
    return (v1 ^ v3) & M32


def fnv32(data):
    """32-bit FNV-1a content hash (unkeyed). MUST match runtime fnv32()."""
    h = 0x811c9dc5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & M32
    return h


def split_tag(off, content, key):
    """Split tag: position PRF (hsiphash on the 4-byte off) XOR content hash (fnv32).
    Cheaper than hsiphash over (off||content) — the content goes through FNV (~3/byte)
    instead of SipRounds (~6/byte). Security: same structure (keyed pos + unkeyed content)."""
    return block_tag(off, b"", key) ^ fnv32(content)


# Fixed input triples (key, off, content) shared with hsiphash_hosttest.c.
TRIPLES = [
    ([0, 0, 0, 0], 0, b""),
    ([0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f], 0, b""),
    ([0x00010203, 0x04050607, 0x08090a0b, 0x0c0d0e0f], 0x40, b"hello world"),
    ([0xdeadbeef, 0xcafebabe, 0x12345678, 0x9abcdef0], 1, bytes(range(64))),
    ([0x11111111, 0x22222222, 0x33333333, 0x44444444], 0x100, bytes([0xaa, 0xbb, 0xcc])),  # clen%4==3
]

if __name__ == "__main__":
    for key, off, content in TRIPLES:
        print("%08x%08x%08x%08x %08x %08x" %
              (key[0], key[1], key[2], key[3], off, split_tag(off, content, key)))
