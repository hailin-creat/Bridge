"""Minimal byte-exact LZSS codec (Broker-side compress + reference decompress).

Format (the contract both sides implement):
  stream = groups; each group = 1 flag byte + up to 8 items.
  flag bit i (i=0..7, LSB first): 0 -> literal (1 byte); 1 -> match (2 LE bytes m).
  match: offset = (m & 0xFFF) + 1 (1..4096); length = ((m >> 12) & 0xF) + 3 (3..18);
         copy `length` bytes from output[dst - offset ..].
  last group may have <8 items; stop when src exhausted.
Compressor is greedy, min-match 3, window 4095 (compressor determinism is
irrelevant to the decompressor -- only format conformance matters).
"""


def compress(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        flag_pos = len(out)
        out.append(0)                                  # placeholder flag byte
        for bit in range(8):
            if i >= n:
                break
            best_len = 0
            best_off = 0
            start = i - 4095 if i > 4095 else 0        # earliest candidate source pos
            for cand in range(i - 1, start - 1, -1):    # cand < i  =>  off = i - cand >= 1
                off = i - cand
                l = 0
                while l < 18 and i + l < n and data[cand + l] == data[i + l]:
                    l += 1                              # overlapping matches (off < l) are valid
                if l >= 3 and l > best_len:
                    best_len, best_off = l, off
                    if l == 18:
                        break
            if best_len >= 3:
                out[flag_pos] |= (1 << bit)
                m = (best_off - 1) | (((best_len - 3) & 0xF) << 12)
                out.append(m & 0xFF)
                out.append((m >> 8) & 0xFF)
                i += best_len
            else:
                out.append(data[i])
                i += 1
    return bytes(out)


def decompress(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        flag = data[i]
        i += 1
        for bit in range(8):
            if i >= n:
                break
            if flag & (1 << bit):                      # match
                if i + 1 >= n:                         # truncated trailing match -- stop
                    break
                m = data[i] | (data[i + 1] << 8)
                i += 2
                off = (m & 0xFFF) + 1
                ln = ((m >> 12) & 0xF) + 3
                base = len(out) - off
                if base < 0:                            # invalid offset (never from our compressor)
                    break
                for k in range(ln):
                    out.append(out[base + k])
            else:                                      # literal
                out.append(data[i])
                i += 1
    return bytes(out)


def _roundtrip(x):
    assert decompress(compress(x)) == x


if __name__ == "__main__":
    import os
    _roundtrip(b"")
    _roundtrip(b"a")
    _roundtrip(b"abcdefgh")                  # no matches (all literals)
    _roundtrip(b"aaaaaaaaaaaaaaaa")          # one long match
    _roundtrip(b"abcabcabcabcabcabc")         # repeats
    _roundtrip(b"the quick brown fox " * 50)  # repetitive
    _roundtrip(os.urandom(512))              # incompressible binary
    _roundtrip(bytes(range(256)) * 4)        # structured binary
    print("lzss self-roundtrip OK")
