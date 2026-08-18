#!/usr/bin/env python3
"""Block-granular BRIDGE ledger generator (EMBEDDED variant).

For each __bb_verify[_ret] call site in .text:
  off  = call_addr - text_base
  clen = next_call_addr - call_addr - 4   (content = bytes after the 4-byte verify call)
  tag  = XORfold_n( Speck(counter+off) ^ FNV1a64(content) )

Then PATCH the binary ledger image into the reserved .ledger section of the
ELF (in place), so the runtime reads it straight from SRAM -- no Ledger.txt /
parameter.txt, no semihosting file I/O at startup.

Binary image layout (must match runtime ledger.h `struct bridge_image`):
  header:  struct.pack("<IIQ4I", magic, nblocks, counter, k0,k1,k2,k3)   # 32 bytes
  entries: struct.pack("<IHHI", off, clen, 0, tag) per block             # 12 bytes
"""
import sys, re, subprocess, random, argparse, struct
from speck_ref import speck_ks, speck_enc

MASK64 = (1 << 64) - 1
BRIDGE_MAGIC = 0x42524944


def fnv1a64(b):
    h = 0xcbf29ce484222325
    for x in b:
        h ^= x
        h = (h * 0x100000001b3) & MASK64
    return h


def xorfold(v, n):
    mask = (1 << n) - 1 if n < 64 else MASK64
    r = 0
    x = v
    while x:
        r ^= (x & mask)
        x >>= n
    return r


def readelf_section(path, name):
    """Return (vma_addr, file_offset, size) of a named PROGBITS section."""
    out = subprocess.run(["llvm-readelf", "-S", "-W", path],
                         capture_output=True, text=True).stdout
    pat = r"\.%s\s+PROGBITS\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)" % name
    for line in out.splitlines():
        m = re.search(pat, line)
        if m:
            return int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)
    raise RuntimeError(".%s section not found in ELF" % name)


def disasm(path):
    return subprocess.run(["llvm-objdump", "-d", path],
                          capture_output=True, text=True).stdout


ADDR_RE = re.compile(r"^\s*([0-9a-fA-F]+):")
MOV_RE = re.compile(r"mov[\w.]*\s+r0,\s+#0x([0-9a-fA-F]+)")
CALL_RE = re.compile(r"bl\s+(?:0x)?[0-9a-fA-F]+\s+<__bb_verify(?:_ret)?>")


def find_blocks(dis, text_base, text_end):
    """Return [(call_addr, id)] for each __bb_verify[_ret] call in .text."""
    blocks = []
    last_id = None
    for line in dis.splitlines():
        m = ADDR_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if not (text_base <= addr < text_end):
            continue
        if CALL_RE.search(line):
            if last_id is None:
                raise RuntimeError("verify call without preceding mov r0,#id @ %x" % addr)
            blocks.append((addr, last_id))
            last_id = None
            continue
        mv = MOV_RE.search(line)
        if mv:
            last_id = int(mv.group(1), 16)
    return blocks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("exe", help="path to linked ELF (patched in place)")
    ap.add_argument("--bit", type=int, default=32, help="tag bit width (default 32)")
    a = ap.parse_args()
    n = a.bit

    text_base, text_off, text_size = readelf_section(a.exe, "text")
    text_end = text_base + text_size
    with open(a.exe, "rb") as f:
        blob = bytearray(f.read())

    def content(call_addr, clen):
        start = text_off + (call_addr - text_base) + 4
        return bytes(blob[start:start + clen])

    blocks = find_blocks(disasm(a.exe), text_base, text_end)
    # NOTE: the backend reorders blocks for layout, so address order != id order.
    # Key the ledger by id (parsed from the movw); bounds (clen) use address
    # neighbours. Verify ids are dense 0..N-1 as a SET, not in address order.
    ledger = {}   # id -> (off, clen, tag)
    for k, (call_addr, bid) in enumerate(blocks):
        nxt = blocks[k + 1][0] if k + 1 < len(blocks) else text_end
        clen = nxt - call_addr - 4
        off = call_addr - text_base
        c = content(call_addr, clen)
        ledger.setdefault(bid, (off, clen, None))   # tag filled below

    counter = random.getrandbits(64)
    key = [random.getrandbits(32) for _ in range(4)]
    rk = speck_ks(key)

    # compute tags (needs key/counter, which are random per build)
    for bid in list(ledger):
        off, clen, _ = ledger[bid]
        c = content(text_base + off, clen)   # re-fetch by off for safety
        prf = speck_enc(rk, (counter + off) & MASK64)
        tag = xorfold(prf ^ fnv1a64(c), n)
        ledger[bid] = (off, clen, tag)

    ids_sorted = sorted(ledger.keys())
    if ids_sorted != list(range(len(ids_sorted))):
        raise RuntimeError("ids not dense 0..N-1: %s..." % ids_sorted[:20])

    # binary image: header + entries in ID order 0..N-1 (runtime indexes by id)
    nblocks = len(ledger)
    img = struct.pack("<IIQ4I", BRIDGE_MAGIC, nblocks, counter,
                      key[0], key[1], key[2], key[3])
    for bid in range(nblocks):
        off, clen, tag = ledger[bid]
        img += struct.pack("<IHHI", off, clen, 0, tag)   # 12 bytes: off,clen,pad,tag

    # patch the .ledger section in place
    led_vma, led_off, led_size = readelf_section(a.exe, "ledger")
    if len(img) > led_size:
        raise RuntimeError("ledger image (%d) larger than .ledger section (%d)"
                           % (len(img), led_size))
    blob[led_off:led_off + len(img)] = img
    with open(a.exe, "wb") as f:
        f.write(blob)
    print("patched %d blocks into %s .ledger (0x%x bytes @ file 0x%x, vma 0x%x, %d-bit tags)"
          % (len(blocks), a.exe, len(img), led_off, led_vma, n))


if __name__ == "__main__":
    main()
