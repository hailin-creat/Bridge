#!/usr/bin/env python3
"""Block-granular BRIDGE ledger generator (EMBEDDED, LR-based variant).

__bb_verify is LR-based (no arg): the generator finds `bl __bb_verify` sites by
address (no id). __bb_verify_ret has a `cont` arg (mov r0,#cont before it); the
generator pairs it with the block's offset to build the id2off[] map. __cfi_call
is ignored (it sits in the caller block's hashed content).

For each block (bb_verify or bb_verify_ret call site):
  off  = call_addr - text_base
  clen = next_call_addr - call_addr - 4   (content = bytes after the 4-byte call)
  tag  = XORfold_n( Speck(counter+off) ^ FNV1a64(content) )

Then PATCH the binary image into the reserved .ledger section of the ELF.
Image layout (matches runtime struct bridge_image):
  header  : struct.pack("<IIIIQ4I", magic, nblocks, nid, 0, counter, k0..k3)  # 40B
  entries : struct.pack("<IHHI", off, clen, 0, tag) each, sorted by off          # 12B
  id2off  : struct.pack("<I", idx) each, in cont order 0..nid-1                 # 4B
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
CALL_BBV_RE  = re.compile(r"bl\s+(?:0x)?[0-9a-fA-F]+\s+<__bb_verify>")      # exact
CALL_BBVR_RE = re.compile(r"bl\s+(?:0x)?[0-9a-fA-F]+\s+<__bb_verify_ret>")
# __cfi_call is ignored (part of caller block content).


def find_blocks(dis, text_base, text_end):
    """Return [(addr, kind, cont)] in address order. kind: 'bbv' (cont=None) or
    'bbvr' (cont=int from the preceding mov r0,#cont). __cfi_call ignored."""
    blocks = []
    last_mov = None
    for line in dis.splitlines():
        m = ADDR_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        if not (text_base <= addr < text_end):
            continue
        if CALL_BBVR_RE.search(line):
            if last_mov is None:
                raise RuntimeError("__bb_verify_ret without preceding mov r0,#cont @ %x" % addr)
            blocks.append((addr, "bbvr", last_mov))
            last_mov = None
            continue
        if CALL_BBV_RE.search(line):
            blocks.append((addr, "bbv", None))   # no arg
            continue
        mv = MOV_RE.search(line)
        if mv:
            last_mov = int(mv.group(1), 16)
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

    counter = random.getrandbits(64)
    key = [random.getrandbits(32) for _ in range(4)]
    rk = speck_ks(key)

    # per-block: off, clen (by address neighbour), tag; collect bbvr cont->off
    entries = []            # (off, clen, tag) for ALL blocks (bbv + bbvr)
    bbvr_cont_off = {}      # cont -> off
    for k, (call_addr, kind, cont) in enumerate(blocks):
        nxt = blocks[k + 1][0] if k + 1 < len(blocks) else text_end
        clen = nxt - call_addr - 4
        off = call_addr - text_base
        c = content(call_addr, clen)
        prf = speck_enc(rk, (counter + off) & MASK64)
        tag = xorfold(prf ^ fnv1a64(c), n)
        entries.append((off, clen, tag))
        if kind == "bbvr":
            bbvr_cont_off[cont] = off

    # entries sorted by off (runtime binary-searches by off)
    entries.sort(key=lambda e: e[0])
    off_to_idx = {off: i for i, (off, _, _) in enumerate(entries)}

    # id2off: cont (dense 0..nid-1) -> entries index
    nid = len(bbvr_cont_off)
    if sorted(bbvr_cont_off.keys()) != list(range(nid)):
        raise RuntimeError("bbvr cont ids not dense 0..%d: %s" % (nid, sorted(bbvr_cont_off.keys())[:20]))
    id2off = [0] * nid
    for cont, off in bbvr_cont_off.items():
        id2off[cont] = off_to_idx[off]

    # image: must match runtime struct bridge_image exactly -- entries[BRIDGE_N_MAX]
    # is a FIXED-SIZE array, so id2off lives at a fixed offset (40 + N_MAX*12),
    # NOT right after the nblocks entries.
    BRIDGE_N_MAX = 1024
    ENTRIES_OFF = 40
    ID2OFF_OFF = ENTRIES_OFF + BRIDGE_N_MAX * 12          # 4112
    img = bytearray(ID2OFF_OFF + nid * 4)
    struct.pack_into("<IIIIQ4I", img, 0, BRIDGE_MAGIC, len(entries), nid, 0,
                     counter, key[0], key[1], key[2], key[3])
    for i, (off, clen, tag) in enumerate(entries):
        struct.pack_into("<IHHI", img, ENTRIES_OFF + i*12, off, clen, 0, tag)   # 12B
    for cont in range(nid):
        struct.pack_into("<I", img, ID2OFF_OFF + cont*4, id2off[cont])           # 4B

    # patch the .ledger section in place
    led_vma, led_off, led_size = readelf_section(a.exe, "ledger")
    if len(img) > led_size:
        raise RuntimeError("ledger image (%d) larger than .ledger section (%d)"
                           % (len(img), led_size))
    blob[led_off:led_off + len(img)] = img
    with open(a.exe, "wb") as f:
        f.write(blob)
    print("patched %d blocks (%d bb_verify_ret), nid=%d into %s .ledger "
          "(0x%x bytes @ file 0x%x, %d-bit tags)"
          % (len(entries), nid, nid, a.exe, len(img), led_off, n))


if __name__ == "__main__":
    main()
