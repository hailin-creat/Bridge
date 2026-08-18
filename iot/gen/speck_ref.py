"""Reference Speck64/128 -- MUST be byte-identical to runtime/speck.c."""


def _ror(x, r, n=32):
    return ((x >> r) | (x << (n - r))) & ((1 << n) - 1)


def _rol(x, r, n=32):
    return ((x << r) | (x >> (n - r))) & ((1 << n) - 1)


def speck_ks(key):
    """key: list/tuple of 4 uint32 -> 27 round keys."""
    M = 0xFFFFFFFF
    k = [0] * 27
    l = [0] * 29
    k[0] = key[0] & M
    l[0] = key[1] & M
    l[1] = key[2] & M
    l[2] = key[3] & M
    for i in range(26):
        l[i + 3] = ((_ror(l[i], 8) + k[i]) & M) ^ (i & M)
        k[i + 1] = l[i + 3]
    return k


def speck_enc(rk, plain):
    M = 0xFFFFFFFF
    x = (plain >> 32) & M
    y = plain & M
    for i in range(27):
        x = ((_ror(x, 8) + y) & M) ^ rk[i]
        y = _rol(y, 3) ^ x
        y &= M
        x &= M
    return ((x << 32) | y) & 0xFFFFFFFFFFFFFFFF


# Fixed input triples (key4, counter, offset) shared with speck_hosttest.c.
TRIPLES = [
    ([0, 0, 0, 0], 0, 0),
    ([0x00010203, 0x04050607, 0x08090A0B, 0x0C0D0E0F], 0, 0),
    ([0x00010203, 0x04050607, 0x08090A0B, 0x0C0D0E0F], 0x1122334455667788, 0x40),
    ([0xdeadbeef, 0xcafebabe, 0x12345678, 0x9abcdef0], 1, 100),
]

if __name__ == "__main__":
    for key, counter, off in TRIPLES:
        rk = speck_ks(key)
        plain = (counter + off) & 0xFFFFFFFFFFFFFFFF
        print(
            "%08x%08x%08x%08x %016x %016x"
            % (key[0], key[1], key[2], key[3], counter, speck_enc(rk, plain))
        )
